from __future__ import annotations

import json
import os
import re
import statistics
import time
from pathlib import Path
from typing import Any

import torch

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config, resolve_path
from prototype.src.proposed_bpf.graph_builder.k8s_metadata import get_metadata_provider
from prototype.src.proposed_bpf.local_model_service.neural_model import (
    load_neural_artifacts,
    model_metadata_path as neural_metadata_path,
    score_sequence_with_aux,
)
from prototype.src.proposed_bpf.local_model_service.pipeline import (
    behavioral_reason_tags,
)

CONFIG = load_runtime_config()
LOCAL_CFG = CONFIG.get("local_agent", {})
TRAINING_CFG = CONFIG.get("training", {})
RUNTIME_DIRS = ensure_runtime_dirs(CONFIG)
NEURAL_RUNTIME: tuple[Any, dict] | None = None


def neural_calibration_path() -> Path:
    calibration_dir = resolve_path(TRAINING_CFG.get("calibration_dir", "artifacts/calibration"))
    return neural_metadata_path(calibration_dir)


def recalibration_journal_path() -> Path:
    return RUNTIME_DIRS["raw_results_dir"] / "recalibration_journal.jsonl"


def neural_recalibration_state_path() -> Path:
    return RUNTIME_DIRS["raw_results_dir"] / "local_neural_recalibration_state.json"


def append_recalibration_journal(record: dict) -> None:
    path = recalibration_journal_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def load_neural_recalibration_state() -> dict[str, Any]:
    path = neural_recalibration_state_path()
    if not path.exists():
        return {"workloads": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"workloads": {}}
    workloads = data.get("workloads")
    if not isinstance(workloads, dict):
        data["workloads"] = {}
    return data


def save_neural_recalibration_state(state: dict[str, Any]) -> None:
    path = neural_recalibration_state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def _normalize_pod_stem(pod_name: str) -> str:
    stem = re.sub(r"-\d+$", "", str(pod_name or "").strip().lower())
    for _ in range(2):
        updated = re.sub(r"-[a-z0-9]{5,10}$", "", stem)
        if updated == stem:
            break
        stem = updated
    return stem or "unknown-pod"


def _pod_workload_identity(namespace: str, pod_name: str) -> dict[str, str]:
    identity = {
        "namespace": str(namespace or "default").strip().lower(),
        "pod_stem": _normalize_pod_stem(pod_name),
        "role": "",
        "lifecycle": "",
        "workload": "",
        "expected_control_plane": "",
        "expected_k8s_credentials": "",
    }
    try:
        provider = get_metadata_provider()
        pod = provider.get_pod(identity["namespace"], pod_name)
    except Exception:
        pod = None
    if not isinstance(pod, dict):
        return identity

    metadata = pod.get("metadata", {}) if isinstance(pod.get("metadata"), dict) else {}
    labels = metadata.get("labels", {}) if isinstance(metadata.get("labels"), dict) else {}
    owners = metadata.get("owner_references", []) if isinstance(metadata.get("owner_references"), list) else []

    workload_name = ""
    if owners:
        owner = owners[0] if isinstance(owners[0], dict) else {}
        workload_name = str(owner.get("name", "")).strip().lower()
    if not workload_name:
        workload_name = str(
            labels.get("app.kubernetes.io/instance")
            or labels.get("app.kubernetes.io/name")
            or labels.get("app")
            or ""
        ).strip().lower()

    identity.update(
        {
            "role": str(labels.get("thesis.role", "")).strip().lower(),
            "lifecycle": str(labels.get("thesis.lifecycle", "")).strip().lower(),
            "workload": workload_name,
            "expected_control_plane": str(labels.get("thesis.expected_control_plane_access", "")).strip().lower(),
            "expected_k8s_credentials": str(labels.get("thesis.expected_k8s_credentials_access", "")).strip().lower(),
        }
    )
    return identity


def workload_recalibration_key(namespace: str, pod_name: str) -> str:
    identity = _pod_workload_identity(namespace, pod_name)
    components = [
        identity["namespace"],
        identity["workload"] or identity["pod_stem"],
        identity["role"] or "unknown-role",
        identity["lifecycle"] or "unknown-lifecycle",
        identity["expected_control_plane"] or "control-plane-unspecified",
        identity["expected_k8s_credentials"] or "k8s-creds-unspecified",
    ]
    return "::".join(components)


def neural_workload_state(namespace: str, pod_name: str) -> dict[str, Any]:
    state = load_neural_recalibration_state()
    workloads = state.get("workloads", {})
    return dict(workloads.get(workload_recalibration_key(namespace, pod_name), {}))


def neural_threshold_multiplier(namespace: str, pod_name: str) -> float:
    state = neural_workload_state(namespace, pod_name)
    return max(float(state.get("effective_threshold", 1.0)), 1.0)


def neural_drift_band_upper(namespace: str, pod_name: str, default_value: float) -> float:
    state = neural_workload_state(namespace, pod_name)
    return max(1.05, float(state.get("drift_band_upper", default_value)))


def load_neural_runtime() -> tuple[Any, dict]:
    global NEURAL_RUNTIME
    metadata_path = neural_calibration_path()
    if NEURAL_RUNTIME is None:
        NEURAL_RUNTIME = load_neural_artifacts(metadata_path)
    return NEURAL_RUNTIME


def configured_model_type() -> str:
    return str(os.environ.get("PROTO_LOCAL_MODEL_TYPE", TRAINING_CFG.get("local_model_type", "syscall2vec_1dcnn_deepsvdd")))


def configured_runtime_mode() -> str:
    raw_mode = str(os.environ.get("PROTO_LOCAL_RUNTIME_MODE", LOCAL_CFG.get("runtime_mode", "local"))).strip().lower()
    aliases = {
        "local": "local",
        "local-neural": "local",
        "neural-primary": "local",
    }
    return aliases.get(raw_mode, raw_mode)


def neural_artifact_available() -> bool:
    return neural_calibration_path().exists()


def resolve_runtime_state() -> dict[str, Any]:
    runtime_mode = configured_runtime_mode()
    model_type = configured_model_type()
    neural_requested = model_type in {"syscall2vec_1dcnn_deepsvdd", "syscall2vec-1dcnn-deepsvdd"}
    neural_available = neural_requested and neural_artifact_available()

    if runtime_mode != "local":
        raise RuntimeError(
            f"unsupported local runtime mode '{runtime_mode}'; expected 'local'"
        )
    if not neural_requested:
        raise RuntimeError("local runtime requires syscall2vec_1dcnn_deepsvdd model type")
    if not neural_available:
        raise RuntimeError(f"local runtime requires neural artifact at {neural_calibration_path()}")
    active_mode = "syscall2vec-1dcnn-deepsvdd"

    return {
        "runtime_mode": runtime_mode,
        "configured_model_type": model_type,
        "neural_requested": neural_requested,
        "neural_artifact_available": neural_available,
        "active_mode": active_mode,
    }


def load_calibration() -> dict:
    _, metadata = load_neural_runtime()
    return metadata


def resolve_risk_band(
    score: float,
    threshold: float,
    calibration: dict[str, Any],
    drift_score: float = 0.0,
    anomaly_score: float = 0.0,
) -> str:
    del drift_score, anomaly_score
    normalized_boundary = 1.0 if calibration.get("mode") == "syscall2vec-1dcnn-deepsvdd" else threshold
    drift_band_upper = float(calibration.get("drift_band_upper", 1.25 if normalized_boundary == 1.0 else threshold + 0.2))
    if score < normalized_boundary:
        return "steady_benign"
    if score <= drift_band_upper:
        return "drift_candidate"
    return "hard_anomaly"


def health_payload() -> dict[str, Any]:
    calibration = load_calibration()
    runtime_state = resolve_runtime_state()
    return {
        "status": "ok",
        "mode": calibration.get("mode", runtime_state["active_mode"]),
        "runtime_mode": runtime_state["runtime_mode"],
        "active_mode": runtime_state["active_mode"],
        "configured_model_type": runtime_state["configured_model_type"],
        "neural_artifact_available": runtime_state["neural_artifact_available"],
        "drift_band_upper": calibration.get("drift_band_upper"),
        "model_version": calibration.get("model_version", "syscall2vec-cnn-deepsvdd-v1"),
        "calibration_path": str(neural_calibration_path()),
        "neural_recalibration_state_path": str(neural_recalibration_state_path()),
    }


def predict_window(
    pod_name: str,
    namespace: str,
    syscall_ids: list[int],
    timestamps_ms: list[int],
    binary: str | None = None,
    binaries: list[str] | None = None,
    commands: list[str] | None = None,
    exe_path: str | None = None,
    cwd: str | None = None,
    exe_inode: str | None = None,
    parent_exe: str | None = None,
    parent_exe_path: str | None = None,
    file_target_templates: list[str] | None = None,
    network_target_templates: list[str] | None = None,
) -> dict[str, Any]:
    del cwd, exe_inode
    calibration = load_calibration()
    runtime_state = resolve_runtime_state()
    resolved_binaries = binaries or ([binary] * len(syscall_ids) if binary else [])
    resolved_commands = commands or resolved_binaries
    reason_tags = behavioral_reason_tags(syscall_ids, resolved_binaries, resolved_commands)
    mode = str(calibration.get("mode", runtime_state["active_mode"]))
    model, metadata = load_neural_runtime()
    raw_threshold = float(metadata.get("effective_threshold", metadata.get("threshold", 1e-6)))
    neural_scores = score_sequence_with_aux(
        model,
        center=torch.tensor(metadata.get("center", []), dtype=torch.float32),
        threshold=raw_threshold,
        syscall_ids=syscall_ids,
        binaries=resolved_binaries,
        timestamps_ms=timestamps_ms,
        commands=resolved_commands,
        binary=binary,
        exe_path=exe_path,
        parent_exe=parent_exe,
        parent_exe_path=parent_exe_path,
        file_target_templates=file_target_templates,
        network_target_templates=network_target_templates,
        seq_length=int(metadata.get("architecture", {}).get("seq_length", 64)),
        token_vocab=metadata.get("token_vocab", {}),
    )
    raw_score = float(neural_scores["svdd_score"])
    threshold_multiplier = neural_threshold_multiplier(namespace, pod_name)
    score = raw_score / threshold_multiplier
    drift_band_upper = neural_drift_band_upper(namespace, pod_name, float(metadata.get("drift_band_upper", 1.25)))
    risk_band = resolve_risk_band(score, 1.0, {"mode": mode, "drift_band_upper": drift_band_upper})
    return {
        "score": score,
        "svdd_score": raw_score,
        "drift_score": 0.0,
        "anomaly_score": 0.0,
        "threshold": threshold_multiplier,
        "is_anomaly": risk_band in {"drift_candidate", "hard_anomaly"},
        "risk_band": risk_band,
        "is_drift_candidate": risk_band == "drift_candidate",
        "drift_band_upper": drift_band_upper,
        "model_version": str(metadata.get("model_version", "syscall2vec-cnn-deepsvdd-v1")),
        "mode": mode,
        "reason_tags": reason_tags,
        "pod_name": pod_name,
        "namespace": namespace,
        "runtime_mode": runtime_state["runtime_mode"],
    }


def recalibrate_window(
    pod_name: str,
    namespace: str,
    syscall_ids: list[int],
    timestamps_ms: list[int],
    reason: str,
    macro_action: str,
    previous_score: float,
    binary: str | None = None,
    binaries: list[str] | None = None,
    commands: list[str] | None = None,
    exe_path: str | None = None,
    cwd: str | None = None,
    exe_inode: str | None = None,
    parent_exe: str | None = None,
    parent_exe_path: str | None = None,
    file_target_templates: list[str] | None = None,
    network_target_templates: list[str] | None = None,
) -> dict[str, Any]:
    del cwd, exe_inode
    calibration = load_calibration()
    if str(calibration.get("mode", "")) == "syscall2vec-1dcnn-deepsvdd":
        model, metadata = load_neural_runtime()
        resolved_binaries = binaries or ([binary] * len(syscall_ids) if binary else [])
        resolved_commands = commands or resolved_binaries
        raw_score = float(
            score_sequence_with_aux(
                model,
                center=torch.tensor(metadata.get("center", []), dtype=torch.float32),
                threshold=float(metadata.get("effective_threshold", metadata.get("threshold", 1e-6))),
                syscall_ids=syscall_ids,
                binaries=resolved_binaries,
                timestamps_ms=timestamps_ms,
                commands=resolved_commands,
                binary=binary,
                exe_path=exe_path,
                parent_exe=parent_exe,
                parent_exe_path=parent_exe_path,
                file_target_templates=file_target_templates,
                network_target_templates=network_target_templates,
                seq_length=int(metadata.get("architecture", {}).get("seq_length", 64)),
                token_vocab=metadata.get("token_vocab", {}),
            )["svdd_score"]
        )
        workload_key = workload_recalibration_key(namespace, pod_name)
        state = load_neural_recalibration_state()
        workloads = state.setdefault("workloads", {})
        current = dict(workloads.get(workload_key, {}))
        recent_scores = [
            float(value)
            for value in current.get("recent_scores", [])
            if isinstance(value, (int, float))
        ]
        recent_scores.append(raw_score)
        recent_scores = recent_scores[-8:]
        old_effective_threshold = max(float(current.get("effective_threshold", 1.0)), 1.0)
        mean_score = statistics.fmean(recent_scores) if recent_scores else raw_score
        std_score = statistics.pstdev(recent_scores) if len(recent_scores) > 1 else 0.0
        target_threshold = max(1.0, raw_score, mean_score + std_score)
        new_effective_threshold = min(128.0, max(old_effective_threshold, target_threshold * 1.05))
        adjusted_recent_max = max(value / new_effective_threshold for value in recent_scores)
        drift_band_upper = min(
            2.5,
            max(
                1.1,
                float(current.get("drift_band_upper", 1.25)),
                adjusted_recent_max * 1.15,
            ),
        )
        recalibration_count = int(current.get("recalibration_count", 0)) + 1
        workloads[workload_key] = {
            "workload_key": workload_key,
            "namespace": namespace,
            "pod_stem": _normalize_pod_stem(pod_name),
            "effective_threshold": new_effective_threshold,
            "drift_band_upper": drift_band_upper,
            "recent_scores": recent_scores,
            "last_raw_score": raw_score,
            "last_adjusted_score": raw_score / new_effective_threshold,
            "last_recalibration_reason": reason,
            "last_macro_action": macro_action,
            "last_pod_name": pod_name,
            "recalibration_count": recalibration_count,
            "last_recalibration_ts": int(time.time()),
        }
        save_neural_recalibration_state(state)
        append_recalibration_journal(
            {
                "timestamp": int(time.time()),
                "reason": reason,
                "macro_action": macro_action,
                "pod_name": pod_name,
                "namespace": namespace,
                "binary": binary,
                "previous_score": previous_score,
                "workload_key": workload_key,
                "raw_score": raw_score,
                "old_effective_threshold": old_effective_threshold,
                "new_effective_threshold": new_effective_threshold,
                "new_adjusted_score": raw_score / new_effective_threshold,
                "new_drift_band_upper": drift_band_upper,
                "recalibration_count": recalibration_count,
            }
        )
        return {
            "status": "recalibrated",
            "model_version": str(metadata.get("model_version", "syscall2vec-cnn-deepsvdd-v1")),
            "effective_threshold": new_effective_threshold,
            "recalibration_count": recalibration_count,
            "journal_path": str(recalibration_journal_path()),
        }

    raise RuntimeError("unsupported local model recalibration path")
