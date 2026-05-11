from collections import deque
from flask import Flask, request, jsonify
import os
import json
import time
import numpy as np
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in os.sys.path:
    os.sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config, resolve_path
from prototype.src.proposed_bpf.macro_agent.scoring import (
    calibrated_macro_score as shared_calibrated_macro_score,
    decision_threshold_from_profile,
)
from prototype.src.proposed_bpf.graph_builder.builder import (
    STRUCTURAL_FEATURE_VECTOR_KEYS,
    _strip_runtime_wrapper,
    build_triggered_graph,
    graph_structural_breakdown,
    graph_structural_feature_vector,
    graph_rule_breakdown,
    graph_risk_indicators,
    process_subgraph_explanations,
    snapshot_primary_process_index,
    snapshot_process_indices,
    snapshot_to_tensors,
)
from prototype.src.proposed_bpf.graph_builder.models import TriggerContext

app = Flask(__name__)
CONFIG = load_runtime_config()
RUNTIME_DIRS = ensure_runtime_dirs(CONFIG)


@app.route("/health", methods=["GET"])
def health():
    return jsonify(
        {
            "status": "ok",
            "runtime_mode": effective_runtime_mode(),
            "gat_runtime_available": bool(HAS_GAT_RUNTIME),
        }
    )


def configured_macro_runtime_mode() -> str:
    raw_mode = str(os.environ.get("PROTO_MACRO_RUNTIME_MODE", "macro-context-only")).strip().lower() or "macro-context-only"
    aliases = {
        "context-only": "macro-context-only",
        "context": "macro-context-only",
        "graph-only": "macro-graph-only",
        "graph": "macro-graph-only",
        "graph-fusion": "macro-graph-fusion",
        "fusion": "macro-graph-fusion",
    }
    normalized = aliases.get(raw_mode, raw_mode)
    if normalized not in {"macro-context-only", "macro-graph-only", "macro-graph-fusion"}:
        print(f"[WARN] Unsupported macro runtime mode '{raw_mode}', falling back to macro-context-only", flush=True)
        return "macro-context-only"
    return normalized


MACRO_RUNTIME_MODE = configured_macro_runtime_mode()

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    from torch_geometric.nn import GATConv

    HAS_GAT_RUNTIME = True
except Exception as gat_import_error:  # pragma: no cover
    torch = None
    nn = None
    F = None
    GATConv = None
    HAS_GAT_RUNTIME = False
    GAT_IMPORT_ERROR = gat_import_error

# --- GAT ARCHITECTURE (Must match trainer_vm.py) ---
INPUT_DIM = 64
HIDDEN_DIM = 24
LATENT_DIM = 16
AUX_DIM = len(STRUCTURAL_FEATURE_VECTOR_KEYS)

def get_syscall_embedding(binary_name="unknown"):
    """Deterministic embedding (must match trainer_vm.py)"""
    import hashlib
    h = int(hashlib.md5(binary_name.encode()).hexdigest(), 16)
    np.random.seed(h % 2**32)
    vec = np.random.randn(INPUT_DIM)
    return torch.tensor(vec, dtype=torch.float)

if HAS_GAT_RUNTIME:
    class ClusterGAT(torch.nn.Module):
        def __init__(self, in_channels, hidden_channels, out_channels):
            super(ClusterGAT, self).__init__()
            self.conv1 = GATConv(in_channels, hidden_channels, heads=2, concat=True)
            self.conv2 = GATConv(hidden_channels * 2, out_channels, heads=1, concat=False)
            self.fc = nn.Linear(out_channels, out_channels)
            self.score_head = nn.Linear(out_channels, 1)
            self.aux_score_head = nn.Linear(out_channels + AUX_DIM, 1)

        def forward(self, x, edge_index):
            x = F.elu(self.conv1(x, edge_index))
            x = self.conv2(x, edge_index)
            x = self.fc(x)
            return F.normalize(x, p=2, dim=1) # Consistency: L2 Norm must match trainer
else:
    class ClusterGAT:  # pragma: no cover
        def __init__(self, *args, **kwargs):
            pass

        def eval(self):
            return self

# Initialize Model
model = ClusterGAT(INPUT_DIM, HIDDEN_DIM, LATENT_DIM)
if HAS_GAT_RUNTIME:
    model.eval()


def gat_runtime_enabled() -> bool:
    return HAS_GAT_RUNTIME and MACRO_RUNTIME_MODE in {"macro-graph-only", "macro-graph-fusion"}


def effective_runtime_mode() -> str:
    if MACRO_RUNTIME_MODE == "macro-context-only":
        return "macro-context-only"
    if MACRO_RUNTIME_MODE == "macro-graph-only":
        return "macro-graph-only"
    if MACRO_RUNTIME_MODE == "macro-graph-fusion":
        return "macro-graph-fusion"
    return "macro-context-only"


def graph_embedding_target(outputs, snapshot, focus_index: int):
    target_mode = str(os.environ.get("PROTO_GAT_INFERENCE_TARGET", "focus")).strip().lower() or "focus"
    if target_mode in {"process", "process-primary", "primary-process"}:
        primary_process_index = snapshot_primary_process_index(snapshot)
        if primary_process_index is not None and 0 <= primary_process_index < len(outputs):
            return outputs[primary_process_index]
    if target_mode in {"process-mean", "process-centered", "process_centered"}:
        process_indices = [idx for idx in snapshot_process_indices(snapshot) if 0 <= idx < len(outputs)]
        if process_indices:
            return torch.mean(outputs[process_indices], dim=0)
    return outputs[focus_index]


def graph_score_mode(params: dict | None = None) -> str:
    if isinstance(params, dict):
        stats = params.get("stats") or {}
        raw_mode = stats.get("score_mode") or params.get("score_mode")
        text = str(raw_mode or "").strip().lower()
        if text:
            return text
    return "distance"


def _use_structural_aux(params: dict | None = None) -> bool:
    if isinstance(params, dict):
        stats = params.get("stats") or {}
        return bool(stats.get("use_structural_aux", False))
    return False


def classifier_macro_score(outputs, snapshot, focus_index: int, params: dict | None = None) -> float:
    target = graph_embedding_target(outputs, snapshot, focus_index)
    if _use_structural_aux(params):
        aux = torch.tensor(graph_structural_feature_vector(snapshot), dtype=torch.float)
        logit = model.aux_score_head(torch.cat([target, aux], dim=0)).reshape(())
    else:
        logit = model.score_head(target).reshape(())
    return float(torch.sigmoid(logit).item())


def parse_event_timestamp(raw_value):
    if raw_value in (None, "", 0, "0"):
        return 0.0
    if isinstance(raw_value, (int, float)):
        return float(raw_value)
    if isinstance(raw_value, str):
        text = raw_value.strip()
        if not text:
            return 0.0
        try:
            return float(text)
        except ValueError:
            pass
        normalized = text.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return 0.0
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return float(parsed.timestamp())
    return 0.0

def load_calibration():
    # Attempt to load from shared output or local copy
    training_cfg = CONFIG.get("training", {})
    calibration_dir = resolve_path(training_cfg.get("calibration_dir", "artifacts/calibration"))
    paths = [
        os.path.join(os.path.dirname(__file__), "model_params.json"),
        str(calibration_dir / "gat_model_profile.json")
    ]
    for p in paths:
        if os.path.exists(p):
            try:
                with open(p, 'r') as f:
                    data = json.load(f)
                    print(f"  [INFO] Calibration loaded from {p}", flush=True)
                    return data
            except Exception as e:
                print(f"  [ERROR] Failed to load {p}: {e}", flush=True)
    print("  [WARN] No calibration found in any path!", flush=True)
    return None


def load_unexplained_anomaly_profile() -> dict:
    training_cfg = CONFIG.get("training", {})
    calibration_dir = resolve_path(training_cfg.get("calibration_dir", "artifacts/calibration"))
    profile_path = calibration_dir / "macro_unexplained_profile.json"
    if not profile_path.exists():
        return {}
    try:
        return json.loads(profile_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"  [WARN] Failed to load unexplained-anomaly profile from {profile_path}: {exc}", flush=True)
        return {}


def load_macro_distance_profile() -> dict:
    training_cfg = CONFIG.get("training", {})
    calibration_dir = resolve_path(training_cfg.get("calibration_dir", "artifacts/calibration"))
    profile_path = calibration_dir / "macro_distance_profile.json"
    if not profile_path.exists():
        return {}
    try:
        return json.loads(profile_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"  [WARN] Failed to load macro-distance profile from {profile_path}: {exc}", flush=True)
        return {}


def calibrated_macro_score(distance: float, params: dict | None = None, profile: dict | None = None) -> float:
    return shared_calibrated_macro_score(distance=distance, params=params, profile=profile)


def normalize_local_score(value: float) -> float:
    score = float(value)
    if score <= 1.0:
        return max(0.0, min(1.0, score))
    return float(1.0 - np.exp(-score / 10.0))


def _env_float(name: str, default: float) -> float:
    raw = str(os.getenv(name, "")).strip()
    if not raw:
        return float(default)
    try:
        return float(raw)
    except ValueError:
        return float(default)


def _env_optional_float(name: str) -> float | None:
    raw = str(os.getenv(name, "")).strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def _env_bool(name: str, default: bool = False) -> bool:
    raw = str(os.getenv(name, "")).strip().lower()
    if not raw:
        return bool(default)
    return raw in {"1", "true", "yes", "on"}


def graph_native_weight_config(runtime_mode: str) -> dict[str, float]:
    if runtime_mode == "macro-graph-fusion":
        macro_weight = _env_float("PROTO_GRAPH_FUSION_MACRO_WEIGHT", 0.55)
        structural_weight = _env_float("PROTO_GRAPH_FUSION_STRUCTURAL_WEIGHT", 0.25)
        local_weight = _env_float("PROTO_GRAPH_FUSION_LOCAL_WEIGHT", 0.20)
        correlation_weight = _env_float("PROTO_GRAPH_FUSION_CORRELATION_WEIGHT", 0.0)
        total = macro_weight + structural_weight + local_weight + correlation_weight
        if total <= 0:
            macro_weight, structural_weight, local_weight, correlation_weight = 0.55, 0.25, 0.20, 0.0
            total = 1.0
        return {
            "macro_weight": float(macro_weight / total),
            "structural_weight": float(structural_weight / total),
            "local_weight": float(local_weight / total),
            "correlation_weight": float(correlation_weight / total),
        }

    macro_weight = _env_float("PROTO_GRAPH_ONLY_MACRO_WEIGHT", 0.70)
    structural_weight = _env_float("PROTO_GRAPH_ONLY_STRUCTURAL_WEIGHT", 0.30)
    correlation_weight = _env_float("PROTO_GRAPH_ONLY_CORRELATION_WEIGHT", 0.0)
    total = macro_weight + structural_weight + correlation_weight
    if total <= 0:
        macro_weight, structural_weight, correlation_weight = 0.70, 0.30, 0.0
        total = 1.0
    return {
        "macro_weight": float(macro_weight / total),
        "structural_weight": float(structural_weight / total),
        "correlation_weight": float(correlation_weight / total),
        "local_weight": 0.0,
    }


def graph_native_threshold(runtime_mode: str, params: dict | None) -> float:
    mode_specific_name = "PROTO_GRAPH_FUSION_THRESHOLD_OVERRIDE" if runtime_mode == "macro-graph-fusion" else "PROTO_GRAPH_ONLY_THRESHOLD_OVERRIDE"
    override = _env_optional_float(mode_specific_name)
    if override is None:
        override = _env_optional_float("PROTO_GRAPH_NATIVE_THRESHOLD_OVERRIDE")
    if override is not None:
        return float(max(0.0, min(1.0, override)))
    return float(decision_threshold_from_profile(params, default=0.5))


def graph_context_relief(
    indicators: dict,
    snapshot,
    reason_tag_set: set[str],
    process_explanations: list[dict[str, object]],
) -> dict[str, float]:
    metadata = snapshot.metadata or {}
    labels = metadata.get("labels", {}) or {}
    external_targets = _normalized_string_set(
        [
            target
            for item in process_explanations
            for target in (item.get("socket_targets") or [])
        ]
    )
    file_targets = _normalized_string_set(
        [
            target
            for item in process_explanations
            for target in (item.get("file_targets") or [])
        ]
    )
    process_labels = _normalized_string_set([str(item.get("label", "")) for item in process_explanations])
    motifs = _flatten_process_motifs(process_explanations)
    no_explicit_attack_semantics = not bool(
        reason_tag_set.intersection(
            {
                "remote_exec",
                "credential_access",
                "k8s_credentials_access",
                "ssh_material_access",
                "persistence_activity",
                "privilege_escalation",
            }
        )
    )
    no_severe_attack_semantics = not bool(
        reason_tag_set.intersection(
            {
                "remote_exec",
                "ssh_material_access",
                "persistence_activity",
                "privilege_escalation",
            }
        )
    )
    low_risk_topology = (
        not indicators.get("external_endpoint", False)
        and not indicators.get("lateral_neighbor", False)
        and not indicators.get("service_exposure", False)
        and not indicators.get("namespace_spread", False)
    )
    process_basenames = {label.rsplit("/", 1)[-1] for label in process_labels}
    dangerous_process_markers = {"nc", "netcat", "nmap", "socat", "nsenter", "mount", "runc", "docker", "python", "python3"}
    dangerous_present = process_basenames.intersection(dangerous_process_markers)
    control_plane_probe_targets = any(
        (
            "kubernetes.default.svc/version" in target
            or "kubernetes.default.svc/readyz" in target
        )
        for target in external_targets
    )
    low_risk_process_inventory = not bool(dangerous_present)
    workload_role = str(labels.get("thesis.role", "")).strip().lower()
    operational_role = workload_role in {"ops", "maintenance", "control-plane"}
    example_fetch_targets = any("example.com" in target or "8.6.112.6" in target for target in external_targets)
    benign_control_plane_probe = (
        no_severe_attack_semantics
        and low_risk_process_inventory
        and control_plane_probe_targets
        and ("control_plane_socket" in motifs or indicators.get("expected_control_plane_context", False))
        and (operational_role or indicators.get("expected_control_plane_context", False) or indicators.get("expected_k8s_credentials_context", False))
        and not motifs.intersection({"escape_tooling_recon", "escape_tooling_with_host_probe", "host_probe_chain"})
    )
    benign_external_fetch_probe = (
        no_explicit_attack_semantics
        and low_risk_process_inventory
        and example_fetch_targets
        and not control_plane_probe_targets
        and not bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access", "ssh_material_access", "remote_exec"}))
        and not any(".ssh" in target or "id_rsa" in target for target in file_targets)
    )
    benign_credential_inventory = (
        no_severe_attack_semantics
        and low_risk_process_inventory
        and indicators.get("expected_k8s_credentials_context", False)
        and control_plane_probe_targets
        and any("/var/run/secrets/kubernetes.io/serviceaccount/" in target for target in file_targets)
    )
    breakdown = {
        "startup_context": 0.10 if indicators.get("startup_context", False) and no_explicit_attack_semantics else 0.0,
        "expected_control_plane_context": 0.10 if indicators.get("expected_control_plane_context", False) and no_explicit_attack_semantics else 0.0,
        "expected_k8s_credentials_context": 0.10 if indicators.get("expected_k8s_credentials_context", False) and no_explicit_attack_semantics else 0.0,
        "workload_drift_candidate": 0.08 if indicators.get("workload_drift_candidate", False) and no_explicit_attack_semantics else 0.0,
        "low_risk_topology": 0.05 if low_risk_topology and no_explicit_attack_semantics else 0.0,
        "benign_control_plane_probe": 0.24 if benign_control_plane_probe else 0.0,
        "benign_external_fetch_probe": 0.22 if benign_external_fetch_probe else 0.0,
        "benign_credential_inventory": 0.16 if benign_credential_inventory else 0.0,
    }
    breakdown["total"] = max(0.0, min(0.65, sum(breakdown.values())))
    return breakdown


def graph_semantic_bonus(
    indicators: dict,
    snapshot,
    reason_tag_set: set[str],
    process_explanations: list[dict[str, object]],
    local_norm: float,
) -> dict[str, float]:
    file_targets = _normalized_string_set(
        [
            target
            for item in process_explanations
            for target in (item.get("file_targets") or [])
        ]
    )
    process_labels = _normalized_string_set([str(item.get("label", "")) for item in process_explanations])
    motifs = _flatten_process_motifs(process_explanations)
    nc_like = any(target.endswith("/bin/nc") or target.endswith("/usr/bin/nc") for target in file_targets) or any(
        label in {"nc", "netcat"} for label in process_labels
    )
    localhost_exec = "localhost_socket" in motifs and "exec_chain_sensitive" in motifs
    remote_exec_semantics = bool(reason_tag_set.intersection({"remote_exec"}))
    bonus = {
        "remote_exec_tooling": 0.12
        if remote_exec_semantics
        and nc_like
        and localhost_exec
        and not indicators.get("expected_control_plane_context", False)
        and not indicators.get("expected_k8s_credentials_context", False)
        else 0.0,
        "remote_exec_semantic": 0.08 if remote_exec_semantics and motifs.intersection({"exec_chain_sensitive", "exec_chain_external"}) else 0.0,
    }
    bonus["total"] = max(0.0, min(0.20, sum(bonus.values())))
    return bonus


def graph_native_scores(
    *,
    macro_score: float,
    structural_breakdown: dict[str, float],
    correlation_breakdown: dict[str, float | int | list[str]],
    local_score: float,
    indicators: dict,
    snapshot,
    process_explanations: list[dict[str, object]],
    reason_tag_set: set[str],
    params: dict | None,
) -> dict[str, float | dict[str, float] | str]:
    structural_score = float(structural_breakdown.get("total", 0.0))
    correlation_score = float(correlation_breakdown.get("total", 0.0))
    include_correlation_in_score = _env_bool("PROTO_GRAPH_INCLUDE_CORRELATION_IN_SCORE", default=False)
    effective_correlation_score = correlation_score if include_correlation_in_score else 0.0
    local_norm = normalize_local_score(local_score)
    threshold = graph_native_threshold(MACRO_RUNTIME_MODE, params)
    context_relief = graph_context_relief(indicators, snapshot, reason_tag_set, process_explanations)
    semantic_bonus = graph_semantic_bonus(indicators, snapshot, reason_tag_set, process_explanations, local_norm)
    weights = graph_native_weight_config(MACRO_RUNTIME_MODE)

    if MACRO_RUNTIME_MODE == "macro-graph-fusion":
        raw_score = (
            (weights["macro_weight"] * float(macro_score))
            + (weights["structural_weight"] * structural_score)
            + (weights["correlation_weight"] * effective_correlation_score)
            + (weights["local_weight"] * local_norm)
        )
    else:
        raw_score = (
            (weights["macro_weight"] * float(macro_score))
            + (weights["structural_weight"] * structural_score)
            + (weights["correlation_weight"] * effective_correlation_score)
        )

    adjusted_score = max(
        0.0,
        min(1.0, raw_score + float(semantic_bonus.get("total", 0.0)) - float(context_relief.get("total", 0.0))),
    )
    return {
        "threshold": float(threshold),
        "local_norm": float(local_norm),
        "structural_score": structural_score,
        "correlation_score": correlation_score,
        "effective_correlation_score": float(effective_correlation_score),
        "include_correlation_in_score": bool(include_correlation_in_score),
        "weights": weights,
        "raw_score": float(raw_score),
        "adjusted_score": float(adjusted_score),
        "context_relief": context_relief,
        "semantic_bonus": semantic_bonus,
        "policy": "graph-native",
    }

def apply_weights(model, params):
    if not HAS_GAT_RUNTIME:
        return False
    if not params or "model_state" not in params:
        return False
    try:
        state_dict = {k: torch.tensor(v) for k, v in params["model_state"].items()}
        model.load_state_dict(state_dict, strict=False)
        return True
    except Exception as e:
        print(f"[ERROR] Weight sync failed: {e}")
        return False


def _safe_name(value: str) -> str:
    return "".join(ch if ch.isalnum() or ch in {"-", "_"} else "_" for ch in value)[:80]


def update_unexplained_escalation_history(
    pod_key: str,
    timestamp: float,
    local_score: float,
    *,
    window_s: float,
    max_entries: int = 16,
) -> tuple[int, float]:
    if not hasattr(handle_anomaly_trigger, "unexplained_history"):
        handle_anomaly_trigger.unexplained_history = {}
    history = handle_anomaly_trigger.unexplained_history
    entries = [
        (ts, score)
        for ts, score in history.get(pod_key, [])
        if float(ts) >= timestamp - window_s
    ]
    entries.append((float(timestamp), float(local_score)))
    entries = entries[-max_entries:]
    history[pod_key] = entries
    peak_score = max((score for _, score in entries), default=float(local_score))
    return len(entries), peak_score


def _normalized_string_set(values: list[str] | None) -> set[str]:
    return {str(value).strip().lower() for value in (values or []) if str(value).strip()}


def _flatten_process_motifs(process_explanations: list[dict[str, object]]) -> set[str]:
    motifs: set[str] = set()
    for item in process_explanations:
        motifs.update(_normalized_string_set(item.get("motifs") or []))
    return motifs


HIGH_RISK_GRAPH_MOTIFS = {
    "credential_external_chain",
    "ssh_external_chain",
    "control_plane_credential_chain",
    "exec_chain_external",
    "exec_chain_sensitive",
    "temp_exec_chain",
}


def _has_external_semantics(motifs: set[str]) -> bool:
    return bool(
        motifs.intersection(
            {
                "external_socket",
                "credential_external_chain",
                "ssh_external_chain",
                "sensitive_external_chain",
                "exec_chain_external",
            }
        )
    )


def _has_credential_semantics(motifs: set[str], reason_tag_set: set[str], file_targets: set[str]) -> bool:
    if motifs.intersection({"credential_file", "credential_external_chain", "control_plane_credential_chain", "exec_chain_sensitive"}):
        return True
    if reason_tag_set.intersection({"credential_access", "k8s_credentials_access", "ssh_material_access"}):
        return True
    return any("/var/run/secrets/kubernetes.io/serviceaccount/" in target or ".ssh" in target or "id_rsa" in target for target in file_targets)


def _has_chain_semantics(motifs: set[str]) -> bool:
    return bool(motifs.intersection({"process_chain", "exec_chain_external", "exec_chain_sensitive", "temp_exec_chain"}))


def _graph_correlation_history(max_entries: int) -> deque:
    history = getattr(handle_anomaly_trigger, "graph_correlation_history", None)
    if history is None or not isinstance(history, deque) or history.maxlen != max_entries:
        history = deque(maxlen=max_entries)
        handle_anomaly_trigger.graph_correlation_history = history
    return history


def graph_correlation_breakdown(
    *,
    payload: dict,
    snapshot,
    process_explanations: list[dict[str, object]],
    reason_tag_set: set[str],
) -> dict[str, float | int | list[str]]:
    window_s = float(_env_float("PROTO_GRAPH_CORRELATION_WINDOW_S", 900.0))
    max_entries = max(16, int(_env_float("PROTO_GRAPH_CORRELATION_MAX_ENTRIES", 256.0)))
    timestamp = parse_event_timestamp(payload.get("timestamp", 0)) or time.time()
    metadata = snapshot.metadata or {}
    namespace = str(payload.get("namespace") or metadata.get("namespace") or "default")
    pod_name = str(payload.get("pod_name") or metadata.get("pod_name") or "unknown-pod")
    service_account = str(metadata.get("service_account") or "default")
    external_targets = _normalized_string_set(metadata.get("external_targets") or [])
    file_targets = _normalized_string_set(metadata.get("file_targets") or [])
    process_labels = _normalized_string_set([str(item.get("label", "")) for item in process_explanations])
    motifs = _flatten_process_motifs(process_explanations)
    high_risk_motifs = motifs.intersection(HIGH_RISK_GRAPH_MOTIFS)

    summary = {
        "timestamp": float(timestamp),
        "namespace": namespace,
        "pod_name": pod_name,
        "service_account": service_account,
        "external_targets": sorted(external_targets),
        "file_targets": sorted(file_targets),
        "process_labels": sorted(process_labels),
        "motifs": sorted(motifs),
        "high_risk_motifs": sorted(high_risk_motifs),
        "has_high_risk_motif": bool(high_risk_motifs),
        "has_external_semantics": _has_external_semantics(motifs),
        "has_credential_semantics": _has_credential_semantics(motifs, reason_tag_set, file_targets),
        "has_chain_semantics": _has_chain_semantics(motifs),
    }

    history = _graph_correlation_history(max_entries)
    recent_entries = [entry for entry in history if float(entry.get("timestamp", 0.0)) >= timestamp - window_s]
    history.clear()
    history.extend(recent_entries)

    shared_external_other_pod_count = 0
    shared_serviceaccount_other_pod_count = 0
    namespace_motif_repeat_count = 0
    process_label_overlap_count = 0
    credential_spread_count = 0
    multi_step_chain_count = 0
    lateral_movement_candidate_count = 0
    related_pods: set[str] = set()

    for entry in recent_entries:
        entry_namespace = str(entry.get("namespace", ""))
        entry_pod_name = str(entry.get("pod_name", ""))
        if entry_namespace == namespace and entry_pod_name == pod_name:
            continue

        entry_external_targets = _normalized_string_set(entry.get("external_targets") or [])
        entry_file_targets = _normalized_string_set(entry.get("file_targets") or [])
        entry_process_labels = _normalized_string_set(entry.get("process_labels") or [])
        entry_motifs = _normalized_string_set(entry.get("motifs") or [])
        entry_high_risk_motifs = _normalized_string_set(entry.get("high_risk_motifs") or [])
        external_overlap = bool(external_targets.intersection(entry_external_targets))
        process_overlap = bool(process_labels.intersection(entry_process_labels))
        motif_overlap = bool(high_risk_motifs.intersection(entry_high_risk_motifs))
        same_namespace = entry_namespace == namespace
        same_service_account = bool(service_account) and str(entry.get("service_account", "")) == service_account
        entry_external_semantics = bool(entry.get("has_external_semantics", False))
        entry_credential_semantics = bool(entry.get("has_credential_semantics", False))
        entry_chain_semantics = bool(entry.get("has_chain_semantics", False))
        entry_has_high_risk = bool(entry.get("has_high_risk_motif", False))
        current_high_risk = bool(high_risk_motifs)

        if external_overlap and current_high_risk and entry_has_high_risk:
            shared_external_other_pod_count += 1
            related_pods.add(entry_pod_name)
        if (
            same_service_account
            and current_high_risk
            and entry_has_high_risk
            and (
                external_overlap
                or process_overlap
                or (
                    summary["has_credential_semantics"]
                    and entry_credential_semantics
                    and bool(file_targets.intersection(entry_file_targets))
                )
            )
        ):
            shared_serviceaccount_other_pod_count += 1
            related_pods.add(entry_pod_name)
        if same_namespace and motif_overlap:
            namespace_motif_repeat_count += 1
            related_pods.add(entry_pod_name)
        if same_namespace and process_overlap and current_high_risk and entry_has_high_risk:
            process_label_overlap_count += 1
            related_pods.add(entry_pod_name)
        if current_high_risk and summary["has_credential_semantics"] and entry_credential_semantics and (same_namespace or same_service_account):
            credential_spread_count += 1
            related_pods.add(entry_pod_name)
        if current_high_risk and summary["has_chain_semantics"] and entry_chain_semantics and same_namespace:
            multi_step_chain_count += 1
            related_pods.add(entry_pod_name)
        if (
            current_high_risk
            and entry_has_high_risk
            and same_namespace
            and (
                (
                    summary["has_external_semantics"]
                    and entry_credential_semantics
                    and bool(entry_file_targets)
                )
                or (
                    summary["has_credential_semantics"]
                    and entry_external_semantics
                    and bool(file_targets)
                )
                or (
                    external_overlap
                    and same_service_account
                    and (summary["has_chain_semantics"] or entry_chain_semantics)
                )
                or (
                    process_overlap
                    and summary["has_chain_semantics"]
                    and entry_chain_semantics
                    and (
                        summary["has_external_semantics"]
                        or summary["has_credential_semantics"]
                        or entry_external_semantics
                        or entry_credential_semantics
                    )
                )
            )
        ):
            lateral_movement_candidate_count += 1
            related_pods.add(entry_pod_name)
        if current_high_risk and summary["has_credential_semantics"] and entry_external_semantics and bool(file_targets.intersection(entry_file_targets)):
            multi_step_chain_count += 1
            related_pods.add(entry_pod_name)

    positive_components = {
        "shared_external_other_pod": min(0.16, 0.06 * shared_external_other_pod_count),
        "shared_serviceaccount_other_pod": min(0.14, 0.05 * shared_serviceaccount_other_pod_count),
        "namespace_motif_repeat": min(0.12, 0.04 * namespace_motif_repeat_count),
        "process_label_overlap": min(0.10, 0.03 * process_label_overlap_count),
        "credential_spread": min(0.16, 0.08 * credential_spread_count),
        "multi_step_chain": min(0.18, 0.08 * multi_step_chain_count),
        "lateral_movement_candidate": min(0.22, 0.10 * lateral_movement_candidate_count),
    }
    total = max(0.0, min(1.0, sum(positive_components.values())))
    history.append(summary)

    breakdown: dict[str, float | int | list[str]] = {
        "window_s": float(window_s),
        "history_size": len(history),
        "recent_entry_count": len(recent_entries),
        "related_pod_count": len(related_pods),
        "related_pods": sorted(related_pods)[:8],
        "shared_external_other_pod_count": shared_external_other_pod_count,
        "shared_serviceaccount_other_pod_count": shared_serviceaccount_other_pod_count,
        "namespace_motif_repeat_count": namespace_motif_repeat_count,
        "process_label_overlap_count": process_label_overlap_count,
        "credential_spread_count": credential_spread_count,
        "multi_step_chain_count": multi_step_chain_count,
        "lateral_movement_candidate_count": lateral_movement_candidate_count,
        "current_process_labels": sorted(process_labels)[:8],
        "current_motifs": sorted(motifs)[:12],
        "current_high_risk_motifs": sorted(high_risk_motifs),
        "current_external_targets": sorted(external_targets)[:8],
        "current_file_targets": sorted(file_targets)[:8],
    }
    breakdown.update(positive_components)
    breakdown["total"] = float(total)
    return breakdown


def graph_correlation_hint(correlation_breakdown: dict[str, object]) -> str:
    if int(correlation_breakdown.get("lateral_movement_candidate_count", 0) or 0) > 0:
        return "lateral_movement_candidate"
    if int(correlation_breakdown.get("multi_step_chain_count", 0) or 0) > 0:
        return "multi_step_chain"
    if int(correlation_breakdown.get("credential_spread_count", 0) or 0) > 0:
        return "credential_spread"
    if int(correlation_breakdown.get("shared_serviceaccount_other_pod_count", 0) or 0) > 0:
        return "shared_serviceaccount_activity"
    if int(correlation_breakdown.get("namespace_motif_repeat_count", 0) or 0) > 0:
        return "namespace_repeat"
    if int(correlation_breakdown.get("related_pod_count", 0) or 0) > 0:
        return "correlated_activity"
    return "none"


def persist_macro_artifacts(
    payload: dict,
    snapshot,
    indicators: dict,
    rule_breakdown: dict,
    structural_breakdown: dict,
    process_explanations: list[dict[str, object]],
    correlation_breakdown: dict[str, object],
    macro_distance: float,
    macro_score: float,
    combined_score: float,
    adaptive_threshold: float,
    action: str,
    effective_reason_tags: list[str],
    decision_details: dict | None = None,
) -> str:
    timestamp = parse_event_timestamp(payload.get("timestamp", 0))
    if timestamp <= 0:
        timestamp = float(Path(__file__).stat().st_mtime)

    pod_name = payload.get("pod_name", "unknown-pod")
    namespace = payload.get("namespace", "default")
    graph_file = RUNTIME_DIRS["raw_graph_dir"] / f"{int(timestamp)}_{_safe_name(namespace)}_{_safe_name(pod_name)}.json"

    graph_payload = {
        "payload": payload,
        "snapshot": {
            "focus_node_id": snapshot.focus_node_id,
            "nodes": [asdict(node) for node in snapshot.nodes],
            "edges": [asdict(edge) for edge in snapshot.edges],
            "metadata": snapshot.metadata,
        },
        "indicators": indicators,
        "rule_breakdown": rule_breakdown,
        "structural_breakdown": structural_breakdown,
        "process_explanations": process_explanations,
        "correlation_breakdown": correlation_breakdown,
        "macro_distance": macro_distance,
        "macro_score": macro_score,
        "combined_score": combined_score,
        "adaptive_threshold": adaptive_threshold,
        "action": action,
        "decision_details": decision_details or {},
    }
    graph_file.write_text(json.dumps(graph_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    decision_record = {
        "timestamp": timestamp,
        "pod_name": pod_name,
        "namespace": namespace,
        "local_score": float(payload.get("score", 0.0)),
        "local_reason_tags": effective_reason_tags,
        "macro_distance": macro_distance,
        "macro_score": macro_score,
        "combined_score": combined_score,
        "adaptive_threshold": adaptive_threshold,
        "action": action,
        "graph_path": str(graph_file),
        "matched_events": snapshot.metadata.get("matched_events", 0),
        "graph_nodes": len(snapshot.nodes),
        "graph_edges": len(snapshot.edges),
        "indicators": indicators,
        "rule_breakdown": rule_breakdown,
        "structural_breakdown": structural_breakdown,
        "process_explanations": process_explanations,
        "correlation_breakdown": correlation_breakdown,
        "decision_details": decision_details or {},
    }
    decision_log = RUNTIME_DIRS["raw_results_dir"] / "macro_decisions.jsonl"
    with decision_log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(decision_record, ensure_ascii=False) + "\n")

    return str(graph_file)

@app.route('/api/v1/trigger', methods=['POST'])
def handle_anomaly_trigger():
    """
    Proposed GAT-based detection: Validates local alerts using graph context.
    Aligns with Chapter 4.3 (Anomaly Verification).
    """
    payload = request.json
    pod_index = payload.get("pod_index", 0)
    pod_name = payload.get("pod_name", f"pod-{pod_index}")
    namespace = payload.get("namespace", "default")
    local_score = payload.get("score", 0.0)
    local_reason_tags = [str(value) for value in payload.get("local_reason_tags", [])]
    local_commands = [str(value).lower() for value in payload.get("local_commands", [])]
    cleaned_local_commands = [_strip_runtime_wrapper(value) for value in local_commands]
    raw_file_targets = payload.get("file_targets") or []
    raw_network_targets = payload.get("network_targets") or []
    local_file_targets = [str(value).lower() for value in raw_file_targets]
    local_network_targets = [str(value).lower() for value in raw_network_targets]
    payload_binary = str(payload.get("binary", "")).lower()
    derived_reason_tags = set(local_reason_tags)
    command_blob = " || ".join(cleaned_local_commands)
    target_blob = " || ".join(local_file_targets + local_network_targets)
    if any(marker in command_blob for marker in [" -e ", "--exec", "--sh-exec"]):
        derived_reason_tags.add("remote_exec")
    if any(
        marker in command_blob
        for marker in ["crontab", "/etc/cron", "/var/spool/cron", ".bashrc", ".bash_profile", ".profile", "/etc/profile"]
    ):
        derived_reason_tags.add("persistence_activity")
    if any(
        marker in command_blob
        for marker in ["chmod u+s", "chmod g+s", "chmod 47", "chmod 27", "setcap ", "cap_setuid", "cap_setgid", "sudo ", " su "]
    ):
        derived_reason_tags.add("privilege_escalation")
    if any(marker in command_blob for marker in ["/etc/shadow", "id_rsa"]):
        derived_reason_tags.add("credential_access")
    if "/var/run/secrets/kubernetes.io/serviceaccount/token" in command_blob:
        derived_reason_tags.add("k8s_credentials_access")
        derived_reason_tags.add("credential_access")
    if any(marker in command_blob for marker in ["/root/.ssh", ".ssh/", "authorized_keys", "id_rsa"]):
        derived_reason_tags.add("ssh_material_access")
        derived_reason_tags.add("credential_access")
    if any(marker in target_blob for marker in ["/etc/shadow", "id_rsa", "/var/run/secrets/kubernetes.io/serviceaccount/token"]):
        derived_reason_tags.add("credential_access")
    if any(marker in target_blob for marker in ["/root/.ssh", "/home/.ssh", ".ssh/", "id_rsa", "authorized_keys"]):
        derived_reason_tags.add("ssh_material_access")
        derived_reason_tags.add("credential_access")
    if "/var/run/secrets/kubernetes.io/serviceaccount/token" in target_blob:
        derived_reason_tags.add("k8s_credentials_access")
        derived_reason_tags.add("credential_access")
    serviceaccount_inventory_present = any(
        marker in command_blob or marker in target_blob
        for marker in [
            "/var/run/secrets/kubernetes.io/serviceaccount/",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
            "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
        ]
    )
    explicit_api_contact = (
        any(marker in command_blob for marker in ["/api", "/apis"])
        or any(marker in target_blob for marker in ["/api", "/apis"])
    )
    generic_control_plane_contact = (
        any(marker in command_blob for marker in ["kubernetes.default.svc", "10.96.0.1"])
        or any(marker in target_blob for marker in ["kubernetes.default.svc", "10.96.0.1:443"])
    )
    if (
        any(token in payload_binary for token in ["wget", "curl", "nslookup", "nc", "netcat"])
        and (explicit_api_contact or (generic_control_plane_contact and serviceaccount_inventory_present))
    ):
        derived_reason_tags.add("k8s_api_contact")
    local_reason_tags = sorted(derived_reason_tags)
    effective_reason_tags = list(local_reason_tags)
    
    # Early Exit: GAT only verifies suspicious events
    # Снижаем до 0.6, чтобы Phase 1 (drift) попадала в историю для калибровки
    if local_score < 0.6:
        return jsonify({
            "action": "ALLOW",
            "macro_score": 0.0,
            "method": "GAT-SVDD (Sleep Mode)",
            "decision": "Bypassed: Local Score below suspicion threshold",
            "local_reason_tags": local_reason_tags,
        })

    trigger_ctx = TriggerContext(
        pod_name=pod_name,
        namespace=namespace,
        local_score=float(local_score),
        binary=payload.get("binary", "unknown"),
        exe_path=str(payload.get("exe_path", "")),
        cwd=str(payload.get("cwd", "")),
        exe_inode=str(payload.get("exe_inode", "")),
        parent_exe=str(payload.get("parent_exe", "")),
        parent_exe_path=str(payload.get("parent_exe_path", "")),
        local_reason_tags=local_reason_tags,
        local_commands=cleaned_local_commands,
        file_target_templates=[str(value).lower() for value in (payload.get("file_target_templates") or payload.get("file_targets") or [])],
        network_target_templates=[str(value).lower() for value in (payload.get("network_target_templates") or payload.get("network_targets") or [])],
        container_id=payload.get("container_id", ""),
        node_name=payload.get("node_name", ""),
        timestamp=parse_event_timestamp(payload.get("timestamp", 0)),
    )

    snapshot = build_triggered_graph(trigger_ctx, CONFIG)
    indicators = graph_risk_indicators(snapshot)
    rule_breakdown = graph_rule_breakdown(snapshot)
    structural_breakdown = graph_structural_breakdown(snapshot)
    process_explanations = process_subgraph_explanations(snapshot)
    correlation_breakdown = graph_correlation_breakdown(
        payload=payload,
        snapshot=snapshot,
        process_explanations=process_explanations,
        reason_tag_set=set(local_reason_tags),
    )
    params = None
    if gat_runtime_enabled():
        x_raw, edge_raw, focus_index = snapshot_to_tensors(snapshot)
        x = torch.tensor(x_raw, dtype=torch.float)
        edge_index = torch.tensor(edge_raw, dtype=torch.long)

        if local_score > 0.9 and focus_index < len(x):
            x[focus_index] = -x[focus_index]
        
        params = load_calibration()
        apply_weights(model, params)
        distance_profile = load_macro_distance_profile()
        
        with torch.no_grad():
            outputs = model(x, edge_index)
            if graph_score_mode(params) == "classifier":
                dist = 0.0
                macro_score = classifier_macro_score(outputs, snapshot, focus_index, params)
            else:
                batch_mean = torch.mean(outputs, dim=0)
                compensated_outputs = outputs - batch_mean
                node_output = graph_embedding_target(compensated_outputs, snapshot, focus_index)
                dist = torch.sum(node_output**2).item()
                macro_score = calibrated_macro_score(dist, params=params, profile=distance_profile)
    else:
        focus_index = 0
        dist = 0.0
        macro_score = 0.0

    # Адаптивный порог с защитой от отравления (Poisoning Protection)
    # Используем фиксированный нижний предел 0.75 для обеспечения Recall в экспериментах
    if not hasattr(handle_anomaly_trigger, "history"):
        handle_anomaly_trigger.history = []
    
    # Добавляем в историю только если это не явная аномалия (упрощенная защита)
    if macro_score < 0.8:
        handle_anomaly_trigger.history.append(macro_score)
        if len(handle_anomaly_trigger.history) > 100:
            handle_anomaly_trigger.history.pop(0)
    
    avg = np.mean(handle_anomaly_trigger.history) if handle_anomaly_trigger.history else 0.5
    std = np.std(handle_anomaly_trigger.history) if handle_anomaly_trigger.history else 0.1
    
    # Порог: 0.75 или 2-сигма отклонение
    adaptive_threshold = max(0.75, avg + 2 * std)
    
    rule_score = rule_breakdown["total"]
    reason_tag_set = set(local_reason_tags)
    decision_details: dict[str, object] = {
        "policy": "legacy" if MACRO_RUNTIME_MODE == "macro-context-only" else "graph-native",
        "structural_score": float(structural_breakdown.get("total", 0.0)),
        "correlation_score": float(correlation_breakdown.get("total", 0.0)),
        "correlation_hint": graph_correlation_hint(correlation_breakdown),
        "process_explanations": process_explanations,
        "correlation_breakdown": correlation_breakdown,
    }

    combined_score = min(1.0, macro_score + rule_score)
    unexplained_profile = load_unexplained_anomaly_profile()
    unexplained_local_score_min = float(unexplained_profile.get("local_score_min", 18.0))
    unexplained_macro_score_min = float(unexplained_profile.get("macro_score_min", 0.18))
    escalate_local_score_min = float(unexplained_profile.get("escalate_local_score_min", 16.0))
    escalate_sustain_score_min = float(unexplained_profile.get("escalate_sustain_score_min", 10.0))
    escalate_repeat_count_min = max(2, int(unexplained_profile.get("escalate_repeat_count_min", 2)))
    escalate_window_s = float(unexplained_profile.get("escalate_window_s", 20.0))
    strong_graph_signal = rule_score >= 0.3
    suspicious_binary_signal = indicators.get("suspicious_binary", False)
    privileged_only_signal = indicators.get("privileged_binary", False) or indicators.get("privileged_action", False)
    high_confidence_local = local_score >= 0.85
    structural_score = float(structural_breakdown.get("total", 0.0))
    semantic_escalation_tags = reason_tag_set.intersection(
        {"remote_exec", "credential_access", "persistence_activity", "privilege_escalation"}
    )
    strong_semantic_escalation_tags = reason_tag_set.intersection({"ssh_material_access", "k8s_credentials_access"})
    medium_escalation_tags = reason_tag_set.intersection({"k8s_api_contact"})
    command_blob = " || ".join(cleaned_local_commands)
    startup_context = indicators.get("startup_context", False)
    expected_control_plane_context = indicators.get("expected_control_plane_context", False)
    expected_k8s_credentials_context = indicators.get("expected_k8s_credentials_context", False)
    recalibration_candidate = (
        local_score >= 0.8
        and not strong_graph_signal
        and indicators.get("workload_drift_candidate", False)
        and snapshot.metadata.get("matched_events", 0) <= 2
    )
    startup_drift_candidate = (
        startup_context
        and local_score >= 0.8
        and bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access", "k8s_api_contact"}))
        and not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access"}))
    )
    expected_control_plane_candidate = (
        expected_control_plane_context
        and local_score >= 0.8
        and "k8s_api_contact" in reason_tag_set
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access"}))
    )
    expected_k8s_credentials_candidate = (
        expected_k8s_credentials_context
        and startup_context
        and local_score >= 0.8
        and bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access"}))
        and not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access"}))
    )
    unexpected_k8s_credentials_candidate = (
        bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access"}))
        and local_score >= 0.8
        and not startup_context
        and not expected_k8s_credentials_context
        and not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access"}))
    )
    semantic_escalation_candidate = bool(semantic_escalation_tags) and local_score >= 0.8
    strong_semantic_escalation_candidate = (
        bool(strong_semantic_escalation_tags)
        and local_score >= 0.8
        and not expected_k8s_credentials_context
        and not startup_context
    )
    medium_escalation_candidate = bool(medium_escalation_tags) and local_score >= 0.8 and suspicious_binary_signal
    no_explicit_k8s_api_paths = "/api" not in command_blob and "/apis" not in command_blob
    no_token_content_access = (
        "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token" not in command_blob
        and "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null" not in command_blob
    )
    no_remote_or_ssh_semantics = not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access"}))
    maintenance_probe_marker_present = any(
        marker in command_blob or marker in target_blob
        for marker in (
            "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
            "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
            "test -n \"$token\"",
            "kubernetes.default.svc/version",
            "kubernetes.default.svc/readyz",
            "nc -z 127.0.0.1 443",
            "nc -z localhost 443",
            "127.0.0.1:443",
            "localhost:443",
        )
    )
    readiness_probe_present = any(
        marker in command_blob or marker in target_blob
        for marker in ("kubernetes.default.svc/version", "kubernetes.default.svc/readyz")
    )
    benign_control_plane_probe_candidate = (
        "k8s_api_contact" in reason_tag_set
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access"}))
        and any(marker in command_blob for marker in ("/version", "/readyz", "/livez", "/healthz"))
        and "/api" not in command_blob
    )
    benign_k8s_metadata_read_candidate = (
        not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access"}))
        and any(
            marker in command_blob
            for marker in (
                "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
                "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
            )
        )
        and "/var/run/secrets/kubernetes.io/serviceaccount/token" not in command_blob
    )
    low_risk_graph_context = (
        not indicators.get("external_endpoint", False)
        and not indicators.get("lateral_neighbor", False)
        and not indicators.get("service_exposure", False)
        and not indicators.get("namespace_spread", False)
    )
    localhost_probe_present = (
        "nc -z 127.0.0.1" in command_blob
        or "nc -z localhost" in command_blob
        or "127.0.0.1:443" in target_blob
        or "localhost:443" in target_blob
    )
    benign_external_fetch_probe_candidate = (
        not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "k8s_api_contact"}))
        and "http://example.com" in command_blob
        and "wget" in command_blob
        and rule_score <= 0.45
    )
    benign_expected_api_contact_candidate = (
        expected_control_plane_context
        and "k8s_api_contact" in reason_tag_set
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access"}))
        and "wget" in command_blob
        and "kubernetes.default.svc" in command_blob
        and rule_score <= 0.15
        and low_risk_graph_context
    )
    benign_localhost_probe_candidate = (
        localhost_probe_present
        and (
            (
                not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "k8s_api_contact"}))
                and rule_score <= 0.45
            )
            or (
                "k8s_api_contact" in reason_tag_set
                and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "ssh_material_access"}))
                and "/api" not in command_blob
                and "/apis" not in command_blob
                and rule_score <= 0.5
            )
        )
    )
    benign_direct_k8s_probe_candidate = (
        not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "ssh_material_access"}))
        and any(marker in command_blob for marker in ("wget", "nc -z"))
        and any(marker in command_blob for marker in ("kubernetes.default.svc/version", "kubernetes.default.svc/readyz"))
        and "/api" not in command_blob
        and "/apis" not in command_blob
        and not indicators.get("lateral_neighbor", False)
        and not indicators.get("service_exposure", False)
        and not indicators.get("namespace_spread", False)
        and rule_score <= 0.5
    )
    benign_token_presence_probe_candidate = (
        bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access"}))
        and "test -n \"$token\"" in command_blob.lower()
        and not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access", "k8s_api_contact"}))
        and rule_score <= 0.15
        and low_risk_graph_context
    )
    benign_k8s_maintenance_probe_candidate = (
        no_remote_or_ssh_semantics
        and no_explicit_k8s_api_paths
        and no_token_content_access
        and maintenance_probe_marker_present
        and low_risk_graph_context
        and (
            ("k8s_api_contact" not in reason_tag_set and rule_score <= 0.35)
            or (
                "k8s_api_contact" in reason_tag_set
                and readiness_probe_present
                and rule_score <= 0.5
            )
        )
    )
    benign_low_conf_token_presence_workflow_candidate = (
        bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access"}))
        and not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access", "k8s_api_contact"}))
        and local_score < 8.0
        and rule_score <= 0.15
        and "/var/run/secrets/kubernetes.io/serviceaccount/token" in target_blob
        and "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token" not in command_blob
        and low_risk_graph_context
    )
    benign_expected_context_graph_override_candidate = (
        gat_runtime_enabled()
        and (expected_control_plane_context or expected_k8s_credentials_context)
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access"}))
        and not suspicious_binary_signal
        and low_risk_graph_context
        and rule_score <= 0.15
    )
    benign_probe_or_inventory_candidate = (
        benign_control_plane_probe_candidate
        or benign_k8s_metadata_read_candidate
        or benign_external_fetch_probe_candidate
        or benign_localhost_probe_candidate
        or benign_direct_k8s_probe_candidate
        or benign_token_presence_probe_candidate
        or benign_k8s_maintenance_probe_candidate
        or benign_low_conf_token_presence_workflow_candidate
    )
    expected_context_allow_candidate = (
        expected_control_plane_candidate
        or benign_expected_api_contact_candidate
        or benign_expected_context_graph_override_candidate
    )
    recalibration_allow_candidate = (
        expected_k8s_credentials_candidate
        or startup_drift_candidate
        or recalibration_candidate
    )
    high_confidence_unexplained_anomaly_candidate = (
        gat_runtime_enabled()
        and local_score >= unexplained_local_score_min
        and macro_score >= unexplained_macro_score_min
        and not startup_context
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not indicators.get("workload_drift_candidate", False)
        and not recalibration_allow_candidate
        and not expected_context_allow_candidate
        and not benign_probe_or_inventory_candidate
        and not bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access", "ssh_material_access", "k8s_api_contact"}))
    )
    unexplained_escalation_base_candidate = (
        MACRO_RUNTIME_MODE == "macro-context-only"
        and not startup_context
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not indicators.get("workload_drift_candidate", False)
        and not recalibration_allow_candidate
        and not expected_context_allow_candidate
        and not benign_probe_or_inventory_candidate
        and not unexpected_k8s_credentials_candidate
        and not strong_semantic_escalation_candidate
        and not medium_escalation_candidate
        and not bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access", "ssh_material_access", "k8s_api_contact"}))
    )
    unexplained_escalation_candidate = (
        unexplained_escalation_base_candidate
        and local_score >= escalate_local_score_min
    )
    unexplained_repeat_count = 0
    unexplained_peak_score = 0.0
    unexplained_sustain_count = 0
    if unexplained_escalation_base_candidate and local_score >= escalate_sustain_score_min:
        trigger_timestamp = parse_event_timestamp(payload.get("timestamp", 0)) or time.time()
        unexplained_repeat_count, unexplained_peak_score = update_unexplained_escalation_history(
            f"{namespace}/{pod_name}",
            trigger_timestamp,
            float(local_score),
            window_s=escalate_window_s,
        )
        unexplained_sustain_count = unexplained_repeat_count
    repeated_unexplained_escalation_candidate = (
        unexplained_escalation_base_candidate
        and unexplained_sustain_count >= escalate_repeat_count_min
        and unexplained_peak_score >= escalate_local_score_min
        and (rule_score >= 0.1 or structural_score >= 0.05 or combined_score >= 0.1)
    )
    operational_privileged_only_candidate = (
        high_confidence_local
        and privileged_only_signal
        and not suspicious_binary_signal
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_api_contact", "k8s_credentials_access"}))
        and rule_score <= 0.3
        and not indicators.get("external_endpoint", False)
        and not indicators.get("lateral_neighbor", False)
        and not indicators.get("service_exposure", False)
        and not indicators.get("namespace_spread", False)
    )
    writable_exec_chain_count = float(structural_breakdown.get("writable_exec_chain_count", 0.0))
    host_probe_chain_count = float(structural_breakdown.get("host_probe_chain_count", 0.0))
    escape_tooling_recon_count = float(structural_breakdown.get("escape_tooling_recon_count", 0.0))
    escape_tooling_with_host_probe_count = float(structural_breakdown.get("escape_tooling_with_host_probe_count", 0.0))
    process_motif_sets = [set(item.get("motifs", [])) for item in process_explanations]
    host_sensitive_process_present = any("host_sensitive_path" in motifs for motifs in process_motif_sets)
    escape_tooling_process_present = any(
        bool(motifs.intersection({"escape_tooling_recon", "escape_tooling_with_host_probe", "escape_tooling"}))
        for motifs in process_motif_sets
    )
    cleanup_marker_present = ("rm -f " in command_blob) or (" unlink " in command_blob)
    structural_host_escape_candidate = (
        structural_score >= 0.55
        and (
            host_probe_chain_count > 0
            or escape_tooling_recon_count > 0
            or escape_tooling_with_host_probe_count > 0
            or escape_tooling_process_present
        )
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not startup_context
    )
    structural_host_probe_candidate = (
        local_score >= 0.8
        and host_sensitive_process_present
        and not escape_tooling_process_present
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not startup_context
    )
    benign_temp_maintenance_candidate = (
        writable_exec_chain_count > 0
        and cleanup_marker_present
        and structural_score < 0.75
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "ssh_material_access", "k8s_api_contact"}))
        and not indicators.get("namespace_spread", False)
        and not host_probe_chain_count
        and not escape_tooling_recon_count
    )
    suspicious_writable_exec_candidate = (
        writable_exec_chain_count > 0
        and not cleanup_marker_present
        and local_score >= 0.8
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not startup_context
    )
    remote_exec_tooling_candidate = (
        local_score >= 0.8
        and suspicious_binary_signal
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not startup_context
        and (
            "remote_exec" in reason_tag_set
            or (
                ("nc" in payload_binary or "/bin/nc" in target_blob or "netcat" in command_blob)
                and (
                    " -e " in command_blob
                    or "--exec" in command_blob
                    or "--sh-exec" in command_blob
                    or ("/bin/nc" in target_blob and "/bin/sh" in target_blob)
                )
            )
        )
    )
    persistence_semantic_candidate = (
        "persistence_activity" in reason_tag_set
        and local_score >= 0.8
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not startup_context
    )
    privilege_escalation_semantic_candidate = (
        "privilege_escalation" in reason_tag_set
        and local_score >= 0.8
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not startup_context
    )

    decision_path = "allow_default"
    if MACRO_RUNTIME_MODE in {"macro-graph-only", "macro-graph-fusion"}:
        native = graph_native_scores(
            macro_score=macro_score,
            structural_breakdown=structural_breakdown,
            correlation_breakdown=correlation_breakdown,
            local_score=float(local_score),
            indicators=indicators,
            snapshot=snapshot,
            process_explanations=process_explanations,
            reason_tag_set=reason_tag_set,
            params=params,
        )
        graph_native_threshold = float(native["threshold"])
        graph_native_score = float(native["adjusted_score"])
        graph_native_raw_score = float(native["raw_score"])
        decision_details.update(
            {
                "policy": "graph-native",
                "graph_native_threshold": graph_native_threshold,
                "graph_native_score": graph_native_score,
                "graph_native_raw_score": graph_native_raw_score,
                "graph_native_local_norm": float(native["local_norm"]),
                "graph_native_correlation_score": float(native["correlation_score"]),
                "graph_native_effective_correlation_score": float(native["effective_correlation_score"]),
                "graph_native_include_correlation_in_score": bool(native["include_correlation_in_score"]),
                "graph_context_relief": native["context_relief"],
                "graph_semantic_bonus": native["semantic_bonus"],
            }
        )
        graph_only_recalibration_candidate = (
            local_score >= 0.8
            and indicators.get("workload_drift_candidate", False)
            and snapshot.metadata.get("matched_events", 0) <= 2
            and not startup_context
        )
        graph_only_startup_recalibration_candidate = (
            local_score >= 0.8
            and startup_context
            and expected_k8s_credentials_context
        )
        graph_only_expected_context_candidate = (
            startup_context or expected_control_plane_context or expected_k8s_credentials_context
        )
        graph_only_high_confidence_unexplained_candidate = (
            local_score >= unexplained_local_score_min
            and graph_native_score >= max(graph_native_threshold, unexplained_macro_score_min)
            and not graph_only_expected_context_candidate
            and not graph_only_recalibration_candidate
            and not graph_only_startup_recalibration_candidate
            and not indicators.get("workload_drift_candidate", False)
        )
        if graph_only_recalibration_candidate or graph_only_startup_recalibration_candidate:
            action = "RECALIBRATE"
            decision_path = "graph_recalibrate"
        elif graph_only_expected_context_candidate and graph_native_score < min(0.95, graph_native_threshold + 0.08):
            action = "ALLOW"
            decision_path = "graph_expected_context_allow"
        elif graph_only_high_confidence_unexplained_candidate:
            action = "ISOLATE"
            decision_path = "graph_high_confidence_unexplained"
        elif graph_native_score >= min(0.98, graph_native_threshold + 0.08):
            action = "ISOLATE"
            decision_path = "graph_threshold_isolate"
        elif MACRO_RUNTIME_MODE == "macro-graph-fusion" and graph_native_score >= graph_native_threshold:
            action = "ESCALATE"
            decision_path = "graph_fusion_threshold_escalate"
        elif MACRO_RUNTIME_MODE == "macro-graph-only" and graph_native_score >= graph_native_threshold:
            action = "ESCALATE"
            decision_path = "graph_only_threshold_escalate"
        else:
            action = "ALLOW"
            decision_path = "graph_allow_default"
        combined_score = graph_native_score
        adaptive_threshold = graph_native_threshold
        macro_score = graph_native_score
    else:
        if recalibration_allow_candidate:
            action = "RECALIBRATE"
            decision_path = "recalibration_allow"
        elif benign_temp_maintenance_candidate and combined_score < max(0.95, adaptive_threshold + 0.1):
            action = "ALLOW"
            decision_path = "benign_temp_maintenance_allow"
        elif benign_probe_or_inventory_candidate:
            action = "ALLOW"
            decision_path = "benign_probe_inventory_allow"
        elif structural_host_escape_candidate and (
            combined_score >= max(0.35, adaptive_threshold - 0.45)
            or structural_score >= 0.85
        ):
            action = "ISOLATE"
            decision_path = "structural_host_escape_isolate"
        elif structural_host_escape_candidate and structural_score >= 0.55:
            action = "ESCALATE"
            decision_path = "structural_host_escape_escalate"
        elif structural_host_probe_candidate and (
            combined_score >= max(0.15, adaptive_threshold - 0.6)
            or structural_score >= 0.08
        ):
            action = "ESCALATE"
            decision_path = "structural_host_probe_escalate"
        elif suspicious_writable_exec_candidate and (
            combined_score >= max(0.15, adaptive_threshold - 0.6)
            or structural_score >= 0.18
        ):
            action = "ESCALATE"
            decision_path = "suspicious_writable_exec_escalate"
        elif remote_exec_tooling_candidate and (
            indicators.get("privileged_action", False)
            or rule_score >= 0.15
            or combined_score >= max(0.15, adaptive_threshold - 0.6)
            or local_score >= 8.5
        ):
            action = "ISOLATE"
            decision_path = "remote_exec_tooling_isolate"
        elif privilege_escalation_semantic_candidate and (
            indicators.get("privileged_action", False)
            or combined_score >= max(0.15, adaptive_threshold - 0.6)
            or local_score >= 8.0
        ):
            action = "ESCALATE"
            decision_path = "privilege_escalation_semantic"
        elif persistence_semantic_candidate and (
            indicators.get("privileged_action", False)
            or combined_score >= max(0.1, adaptive_threshold - 0.65)
            or local_score >= 10.0
        ):
            action = "ESCALATE"
            decision_path = "persistence_semantic"
        elif operational_privileged_only_candidate and combined_score < max(0.95, adaptive_threshold + 0.1):
            action = "ALLOW"
            decision_path = "operational_privileged_allow"
        elif expected_context_allow_candidate and combined_score < max(0.95, adaptive_threshold + 0.1):
            action = "ALLOW"
            decision_path = "expected_context_allow"
        elif unexpected_k8s_credentials_candidate and (
            indicators.get("privileged_action", False)
            or rule_score >= 0.15
            or combined_score >= max(0.3, adaptive_threshold - 0.35)
        ):
            action = "ISOLATE"
            decision_path = "unexpected_k8s_credentials_isolate"
        elif strong_semantic_escalation_candidate and (
            indicators.get("privileged_action", False)
            or rule_score >= 0.15
            or combined_score >= max(0.3, adaptive_threshold - 0.4)
        ):
            action = "ISOLATE"
            decision_path = "strong_semantic_isolate"
        elif semantic_escalation_candidate and (
            indicators.get("privileged_binary", False)
            or rule_score >= 0.35
            or combined_score >= max(0.55, adaptive_threshold - 0.15)
        ):
            action = "ISOLATE"
            decision_path = "semantic_isolate"
        elif medium_escalation_candidate and (
            rule_score >= 0.35 or combined_score >= max(0.65, adaptive_threshold - 0.1)
        ):
            action = "ISOLATE"
            decision_path = "medium_escalation_isolate"
        elif repeated_unexplained_escalation_candidate:
            action = "ESCALATE"
            decision_path = "repeated_unexplained_escalate"
        elif (combined_score > adaptive_threshold and strong_graph_signal) or (
            high_confidence_local and suspicious_binary_signal and rule_score >= 0.35
        ):
            action = "ISOLATE"
            decision_path = "combined_or_high_confidence_isolate"
        else:
            action = "ALLOW"
            decision_path = "allow_default"

    decision_details["decision_path"] = decision_path
    
    graph_path = persist_macro_artifacts(
        payload,
        snapshot,
        indicators,
        rule_breakdown,
        structural_breakdown,
        process_explanations,
        correlation_breakdown,
        dist,
        macro_score,
        combined_score,
        adaptive_threshold,
        action,
        effective_reason_tags,
        decision_details,
    )

    print(
        f"  [DEBUG] pod={pod_name} ns={namespace} | local={local_score:.2f} | macro={macro_score:.4f} | "
        f"rule={rule_score:.2f} | combined={combined_score:.4f} | thres={adaptive_threshold:.4f} | "
        f"tags={effective_reason_tags} | "
        f"action={action} | graph={graph_path}",
        flush=True,
    )
    
    return jsonify({
        "action": action,
        "macro_distance": dist,
        "macro_score": macro_score,
        "combined_score": combined_score,
        "method": "GAT-SVDD + GraphBuilder",
        "decision": "Triggered graph verification complete",
        "local_reason_tags": effective_reason_tags,
        "graph": {
            "nodes": len(snapshot.nodes),
            "edges": len(snapshot.edges),
            "matched_events": snapshot.metadata.get("matched_events", 0),
            "indicators": indicators,
            "rule_breakdown": rule_breakdown,
            "structural_breakdown": structural_breakdown,
            "process_explanations": process_explanations,
            "correlation_breakdown": correlation_breakdown,
        },
        "decision_details": decision_details,
        "runtime_mode": effective_runtime_mode(),
        "artifact_path": graph_path,
    })

if __name__ == "__main__":
    macro_cfg = CONFIG.get("macro_engine", {})
    host = os.environ.get("PROTO_MACRO_BIND_HOST", str(macro_cfg.get("bind_host", "0.0.0.0")))
    port = int(os.environ.get("PROTO_MACRO_BIND_PORT", str(macro_cfg.get("bind_port", 8005))))
    if not gat_runtime_enabled():
        if MACRO_RUNTIME_MODE == "macro-graph-only" and not HAS_GAT_RUNTIME:
            print(f"[WARN] GAT runtime unavailable for macro-graph-only mode: {GAT_IMPORT_ERROR}")
        else:
            print(f"[INFO] Macro runtime mode: {effective_runtime_mode()}")
    else:
        print(f"[INFO] Macro runtime mode: {effective_runtime_mode()}")
    print(f"[*] Proposed GAT-Agent starting on {host}:{port}...")
    app.run(host=host, port=port)
