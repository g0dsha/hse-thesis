from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config, resolve_path


def _bool_ind(indicators: dict[str, Any], key: str) -> bool:
    return bool(indicators.get(key, False))


def _reason_tags(payload: dict[str, Any]) -> set[str]:
    return {str(value) for value in payload.get("local_reason_tags", [])}


def _commands_blob(payload: dict[str, Any]) -> str:
    return " || ".join(str(value).lower() for value in payload.get("local_commands", []))


def _targets_blob(payload: dict[str, Any]) -> str:
    file_targets = [str(value).lower() for value in (payload.get("file_targets") or [])]
    network_targets = [str(value).lower() for value in (payload.get("network_targets") or [])]
    return " || ".join(file_targets + network_targets)


def _load_unexplained_profile(config: dict[str, Any]) -> dict[str, Any]:
    calibration_dir = resolve_path(config.get("training", {}).get("calibration_dir", "artifacts/calibration"))
    profile_path = calibration_dir / "macro_unexplained_profile.json"
    if not profile_path.exists():
        return {}
    try:
        return json.loads(profile_path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _update_unexplained_history(
    state: dict[str, list[tuple[float, float]]],
    pod_key: str,
    timestamp: float,
    local_score: float,
    *,
    window_s: float,
) -> tuple[int, float]:
    entries = [
        (ts, score)
        for ts, score in state.get(pod_key, [])
        if float(ts) >= timestamp - window_s
    ]
    entries.append((float(timestamp), float(local_score)))
    entries = entries[-16:]
    state[pod_key] = entries
    return len(entries), max((score for _, score in entries), default=float(local_score))


def decide_mode(
    artifact: dict[str, Any],
    mode: str,
    unexplained_profile: dict[str, Any],
    state: dict[str, list[tuple[float, float]]] | None = None,
) -> dict[str, Any]:
    payload = dict(artifact.get("payload", {}))
    indicators = dict(artifact.get("indicators", {}))
    rule_breakdown = dict(artifact.get("rule_breakdown", {}))
    snapshot = dict(artifact.get("snapshot", {}))
    snapshot_metadata = dict(snapshot.get("metadata", {}))

    local_score = float(payload.get("score", 0.0))
    reason_tag_set = _reason_tags(payload)
    command_blob = _commands_blob(payload)
    target_blob = _targets_blob(payload)
    rule_score = float(rule_breakdown.get("total", 0.0))
    adaptive_threshold = float(artifact.get("adaptive_threshold", 0.75))
    unexplained_local_score_min = float(unexplained_profile.get("local_score_min", 18.0))
    unexplained_macro_score_min = float(unexplained_profile.get("macro_score_min", 0.18))
    escalate_local_score_min = float(unexplained_profile.get("escalate_local_score_min", unexplained_local_score_min))
    escalate_sustain_score_min = float(unexplained_profile.get("escalate_sustain_score_min", 10.0))
    escalate_repeat_count_min = max(2, int(unexplained_profile.get("escalate_repeat_count_min", 2)))
    escalate_window_s = float(unexplained_profile.get("escalate_window_s", 20.0))

    if mode == "macro-context-only":
        macro_score = 0.0
    else:
        macro_score = float(artifact.get("macro_score", 0.0))
    combined_score = min(1.0, macro_score + (0.0 if mode == "macro-graph-only" else rule_score))

    strong_graph_signal = rule_score >= 0.3
    suspicious_binary_signal = _bool_ind(indicators, "suspicious_binary")
    privileged_only_signal = _bool_ind(indicators, "privileged_binary") or _bool_ind(indicators, "privileged_action")
    high_confidence_local = local_score >= 0.85
    semantic_escalation_tags = reason_tag_set.intersection({"remote_exec", "credential_access"})
    strong_semantic_escalation_tags = reason_tag_set.intersection({"ssh_material_access", "k8s_credentials_access"})
    medium_escalation_tags = reason_tag_set.intersection({"k8s_api_contact"})
    startup_context = _bool_ind(indicators, "startup_context")
    expected_control_plane_context = _bool_ind(indicators, "expected_control_plane_context")
    expected_k8s_credentials_context = _bool_ind(indicators, "expected_k8s_credentials_context")

    recalibration_candidate = (
        local_score >= 0.8
        and not strong_graph_signal
        and _bool_ind(indicators, "workload_drift_candidate")
        and int(snapshot_metadata.get("matched_events", 0) or 0) <= 2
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
    benign_external_fetch_probe_candidate = (
        not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "k8s_api_contact"}))
        and "http://example.com" in command_blob
        and "wget" in command_blob
        and rule_score <= 0.35
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )
    benign_expected_api_contact_candidate = (
        expected_control_plane_context
        and "k8s_api_contact" in reason_tag_set
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access"}))
        and "wget" in command_blob
        and "kubernetes.default.svc" in command_blob
        and rule_score <= 0.15
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )
    benign_localhost_port_probe_candidate = (
        not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "k8s_api_contact"}))
        and ("nc -z 127.0.0.1" in command_blob or "nc -z localhost" in command_blob)
        and rule_score <= 0.35
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )
    benign_token_presence_probe_candidate = (
        bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access"}))
        and 'test -n "$token"' in command_blob
        and not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access", "k8s_api_contact"}))
        and rule_score <= 0.15
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )
    benign_k8s_background_trace_candidate = (
        not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access"}))
        and "/api" not in command_blob
        and "/apis" not in command_blob
        and "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token" not in command_blob
        and "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null" not in command_blob
        and any(
            marker in command_blob
            for marker in (
                "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
                "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
                'test -n "$token"',
                "kubernetes.default.svc/version",
                "kubernetes.default.svc/readyz",
                "nc -z 127.0.0.1 443",
                "nc -z localhost 443",
            )
        )
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
        and rule_score <= 0.35
    )
    benign_k8s_maintenance_workflow_candidate = (
        "k8s_api_contact" in reason_tag_set
        and not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access"}))
        and any(marker in command_blob for marker in ("kubernetes.default.svc/version", "kubernetes.default.svc/readyz"))
        and any(
            marker in command_blob
            for marker in (
                "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
                "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
                'test -n "$token"',
                "nc -z 127.0.0.1 443",
                "nc -z localhost 443",
            )
        )
        and "/api" not in command_blob
        and "/apis" not in command_blob
        and "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token" not in command_blob
        and "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null" not in command_blob
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
        and rule_score <= 0.5
    )
    benign_k8s_maintenance_mixed_probe_candidate = (
        "k8s_api_contact" in reason_tag_set
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "ssh_material_access"}))
        and ("nc -z 127.0.0.1 443" in command_blob or "nc -z localhost 443" in command_blob or "127.0.0.1:443" in target_blob)
        and any(
            marker in target_blob
            for marker in (
                "kubernetes.default.svc/version",
                "kubernetes.default.svc/readyz",
                "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
                "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
            )
        )
        and "/api" not in command_blob
        and "/apis" not in command_blob
        and rule_score <= 0.5
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )
    benign_low_conf_token_presence_workflow_candidate = (
        bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access"}))
        and not bool(reason_tag_set.intersection({"remote_exec", "ssh_material_access", "k8s_api_contact"}))
        and local_score < 8.0
        and rule_score <= 0.15
        and "/var/run/secrets/kubernetes.io/serviceaccount/token" in target_blob
        and "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token" not in command_blob
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )
    benign_localhost_probe_with_k8s_contact_candidate = (
        "k8s_api_contact" in reason_tag_set
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "ssh_material_access"}))
        and ("nc -z 127.0.0.1 443" in command_blob or "nc -z localhost 443" in command_blob or "127.0.0.1:443" in target_blob)
        and "/api" not in command_blob
        and "/apis" not in command_blob
        and rule_score <= 0.5
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )
    benign_low_graph_k8s_contact_probe_candidate = (
        "k8s_api_contact" in reason_tag_set
        and "short_window_exec_burst" in reason_tag_set
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access", "ssh_material_access"}))
        and _bool_ind(indicators, "suspicious_binary")
        and _bool_ind(indicators, "privileged_binary")
        and _bool_ind(indicators, "privileged_action")
        and macro_score < 0.25
        and combined_score < adaptive_threshold
        and rule_score <= 0.5
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )
    benign_low_conf_localhost_remote_exec_probe_candidate = (
        "remote_exec" in reason_tag_set
        and "short_window_exec_burst" in reason_tag_set
        and not bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access", "ssh_material_access", "k8s_api_contact"}))
        and (
            "nc -z 127.0.0.1 443" in command_blob
            or "nc -z localhost 443" in command_blob
            or "127.0.0.1:443" in target_blob
            or "localhost:443" in target_blob
        )
        and local_score < 8.0
        and macro_score < 0.25
        and combined_score < adaptive_threshold
        and rule_score <= 0.5
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )
    benign_expected_context_graph_override_candidate = (
        mode == "macro-context-only"
        and (expected_control_plane_context or expected_k8s_credentials_context)
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_credentials_access"}))
        and not suspicious_binary_signal
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
        and rule_score <= 0.15
    )
    high_confidence_unexplained_anomaly_candidate = (
        mode == "macro-graph-only"
        and local_score >= unexplained_local_score_min
        and macro_score >= unexplained_macro_score_min
        and not startup_context
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not _bool_ind(indicators, "workload_drift_candidate")
        and not recalibration_candidate
        and not startup_drift_candidate
        and not expected_control_plane_candidate
        and not expected_k8s_credentials_candidate
        and not benign_control_plane_probe_candidate
        and not benign_k8s_metadata_read_candidate
        and not benign_expected_api_contact_candidate
        and not benign_expected_context_graph_override_candidate
        and not benign_external_fetch_probe_candidate
        and not benign_localhost_port_probe_candidate
        and not benign_token_presence_probe_candidate
        and not benign_k8s_background_trace_candidate
        and not benign_k8s_maintenance_workflow_candidate
        and not benign_k8s_maintenance_mixed_probe_candidate
        and not benign_low_conf_token_presence_workflow_candidate
        and not benign_localhost_probe_with_k8s_contact_candidate
        and not benign_low_graph_k8s_contact_probe_candidate
        and not benign_low_conf_localhost_remote_exec_probe_candidate
        and not bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access", "ssh_material_access", "k8s_api_contact"}))
    )
    unexplained_escalation_base_candidate = (
        mode == "macro-context-only"
        and not startup_context
        and not expected_control_plane_context
        and not expected_k8s_credentials_context
        and not _bool_ind(indicators, "workload_drift_candidate")
        and not recalibration_candidate
        and not startup_drift_candidate
        and not expected_control_plane_candidate
        and not expected_k8s_credentials_candidate
        and not benign_control_plane_probe_candidate
        and not benign_k8s_metadata_read_candidate
        and not benign_expected_api_contact_candidate
        and not benign_expected_context_graph_override_candidate
        and not benign_external_fetch_probe_candidate
        and not benign_localhost_port_probe_candidate
        and not benign_token_presence_probe_candidate
        and not benign_k8s_background_trace_candidate
        and not benign_k8s_maintenance_workflow_candidate
        and not benign_k8s_maintenance_mixed_probe_candidate
        and not benign_low_conf_token_presence_workflow_candidate
        and not benign_localhost_probe_with_k8s_contact_candidate
        and not benign_low_graph_k8s_contact_probe_candidate
        and not benign_low_conf_localhost_remote_exec_probe_candidate
        and not unexpected_k8s_credentials_candidate
        and not semantic_escalation_candidate
        and not strong_semantic_escalation_candidate
        and not medium_escalation_candidate
        and not bool(reason_tag_set.intersection({"credential_access", "k8s_credentials_access", "ssh_material_access", "k8s_api_contact"}))
    )
    unexplained_escalation_candidate = (
        unexplained_escalation_base_candidate
        and local_score >= escalate_local_score_min
    )
    repeated_unexplained_escalation_candidate = False
    if unexplained_escalation_base_candidate and local_score >= escalate_sustain_score_min and state is not None:
        repeat_count, peak_score = _update_unexplained_history(
            state,
            f"{payload.get('namespace', 'default')}/{payload.get('pod_name', 'unknown')}",
            float(payload.get("timestamp", 0.0) or 0.0),
            local_score,
            window_s=escalate_window_s,
        )
        repeated_unexplained_escalation_candidate = (
            repeat_count >= escalate_repeat_count_min and peak_score >= escalate_local_score_min
        )
    operational_privileged_only_candidate = (
        high_confidence_local
        and privileged_only_signal
        and not suspicious_binary_signal
        and not bool(reason_tag_set.intersection({"remote_exec", "credential_access", "k8s_api_contact", "k8s_credentials_access"}))
        and rule_score <= 0.3
        and not _bool_ind(indicators, "external_endpoint")
        and not _bool_ind(indicators, "lateral_neighbor")
        and not _bool_ind(indicators, "service_exposure")
        and not _bool_ind(indicators, "namespace_spread")
    )

    if mode == "macro-graph-only":
        graph_only_recalibration_candidate = (
            local_score >= 0.8
            and _bool_ind(indicators, "workload_drift_candidate")
            and int(snapshot_metadata.get("matched_events", 0) or 0) <= 2
            and not startup_context
        )
        graph_only_startup_recalibration_candidate = (
            local_score >= 0.8 and startup_context and expected_k8s_credentials_context
        )
        graph_only_expected_context_candidate = (
            startup_context or expected_control_plane_context or expected_k8s_credentials_context
        )
        graph_only_high_confidence_unexplained_candidate = (
            local_score >= unexplained_local_score_min
            and macro_score >= unexplained_macro_score_min
            and not graph_only_expected_context_candidate
            and not graph_only_recalibration_candidate
            and not graph_only_startup_recalibration_candidate
            and not _bool_ind(indicators, "workload_drift_candidate")
        )
        if graph_only_recalibration_candidate or graph_only_startup_recalibration_candidate:
            action = "RECALIBRATE"
        elif graph_only_expected_context_candidate and macro_score < max(0.9, adaptive_threshold + 0.05):
            action = "ALLOW"
        elif graph_only_high_confidence_unexplained_candidate:
            action = "ISOLATE"
        elif macro_score >= adaptive_threshold:
            action = "ISOLATE"
        else:
            action = "ALLOW"
    else:
        if expected_k8s_credentials_candidate or startup_drift_candidate or recalibration_candidate:
            action = "RECALIBRATE"
        elif (
            benign_control_plane_probe_candidate
            or benign_k8s_metadata_read_candidate
            or benign_expected_api_contact_candidate
            or benign_expected_context_graph_override_candidate
            or benign_external_fetch_probe_candidate
            or benign_localhost_port_probe_candidate
            or benign_token_presence_probe_candidate
            or benign_k8s_background_trace_candidate
            or benign_k8s_maintenance_workflow_candidate
            or benign_k8s_maintenance_mixed_probe_candidate
            or benign_low_conf_token_presence_workflow_candidate
            or benign_localhost_probe_with_k8s_contact_candidate
            or benign_low_graph_k8s_contact_probe_candidate
            or benign_low_conf_localhost_remote_exec_probe_candidate
        ):
            action = "ALLOW"
        elif operational_privileged_only_candidate and combined_score < max(0.95, adaptive_threshold + 0.1):
            action = "ALLOW"
        elif expected_control_plane_candidate and combined_score < max(0.95, adaptive_threshold + 0.1):
            action = "ALLOW"
        elif unexpected_k8s_credentials_candidate and (
            _bool_ind(indicators, "privileged_action")
            or rule_score >= 0.15
            or combined_score >= max(0.3, adaptive_threshold - 0.35)
        ):
            action = "ISOLATE"
        elif strong_semantic_escalation_candidate and (
            _bool_ind(indicators, "privileged_action")
            or rule_score >= 0.15
            or combined_score >= max(0.3, adaptive_threshold - 0.4)
        ):
            action = "ISOLATE"
        elif semantic_escalation_candidate and (
            _bool_ind(indicators, "privileged_binary")
            or rule_score >= 0.35
            or combined_score >= max(0.55, adaptive_threshold - 0.15)
        ):
            action = "ISOLATE"
        elif medium_escalation_candidate and (
            rule_score >= 0.35 or combined_score >= max(0.65, adaptive_threshold - 0.1)
        ):
            action = "ISOLATE"
        elif repeated_unexplained_escalation_candidate:
            action = "ESCALATE"
        elif (combined_score > adaptive_threshold and strong_graph_signal) or (
            high_confidence_local and suspicious_binary_signal and rule_score >= 0.35
        ):
            action = "ISOLATE"
        else:
            action = "ALLOW"

    return {
        "action": action,
        "macro_score": macro_score,
        "combined_score": combined_score,
        "adaptive_threshold": adaptive_threshold,
        "rule_score": rule_score,
    }


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def replay_metric_summary(
    records: list[dict[str, Any]],
    alert_key: str,
    *,
    action_key: str | None = None,
    positive_actions: set[str] | None = None,
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for record in records:
        suspicious = str(record.get("label", "")) == "suspicious"
        predicted = bool(record.get(alert_key, False))
        if action_key and positive_actions:
            predicted = predicted or str(record.get(action_key, "")).strip() in positive_actions
        if suspicious and predicted:
            tp += 1
        elif suspicious and not predicted:
            fn += 1
        elif not suspicious and predicted:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def replay_metrics_by_dimension(
    records: list[dict[str, Any]],
    dimension_key: str,
    alert_key: str,
    *,
    action_key: str | None = None,
    positive_actions: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    values = sorted({str(record.get(dimension_key, "")).strip() for record in records if str(record.get(dimension_key, "")).strip()})
    return {
        value: replay_metric_summary(
            [record for record in records if str(record.get(dimension_key, "")).strip() == value],
            alert_key,
            action_key=action_key,
            positive_actions=positive_actions,
        )
        for value in values
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay-style macro ablation on identical exported graph artifacts")
    parser.add_argument("--config", default=None)
    parser.add_argument("--source-report", required=True)
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    source_report_path = Path(args.source_report)
    output_path = Path(args.output) if args.output else dirs["reports_dir"] / f"{source_report_path.stem}_replay_ablation.json"

    source_report = load_json(source_report_path)
    unexplained_profile = _load_unexplained_profile(config)
    started_at_dt = datetime.now(timezone.utc)
    started_at_ts = time.time()

    records_by_mode = {
        "macro_context_only": [],
        "macro_graph_only": [],
    }

    for record in source_report.get("records", []):
        graph_paths = [Path(value) for value in record.get("replay_graph_paths", []) if str(value).strip()]
        mode_decisions: dict[str, list[dict[str, Any]]] = {key: [] for key in records_by_mode}
        mode_states: dict[str, dict[str, list[tuple[float, float]]]] = {key: {} for key in records_by_mode}
        for graph_path in graph_paths:
            if not graph_path.exists():
                continue
            artifact = load_json(graph_path)
            graph_payload = dict(artifact.get("payload", {}))
            timestamp = float(graph_payload.get("timestamp", 0.0) or 0.0)
            for mode_name, runtime_mode in (
                ("macro_context_only", "macro-context-only"),
                ("macro_graph_only", "macro-graph-only"),
            ):
                decision = decide_mode(artifact, runtime_mode, unexplained_profile, state=mode_states[mode_name])
                mode_decisions[mode_name].append(
                    {
                        "timestamp": timestamp,
                        "action": decision["action"],
                        "macro_score": decision["macro_score"],
                        "combined_score": decision["combined_score"],
                        "adaptive_threshold": decision["adaptive_threshold"],
                        "graph_path": str(graph_path),
                    }
                )

        for mode_name, decisions in mode_decisions.items():
            decisions = sorted(decisions, key=lambda item: float(item.get("timestamp", 0.0)))
            dual_path_alert = any(item.get("action") == "ISOLATE" for item in decisions)
            dual_path_detected = any(item.get("action") in {"ISOLATE", "ESCALATE"} for item in decisions)
            dual_path_action = next((item.get("action") for item in decisions if item.get("action") == "ISOLATE"), None)
            if dual_path_action is None:
                dual_path_action = next((item.get("action") for item in decisions if item.get("action") != "ALLOW"), None)
            replay_record = {
                "scenario_id": record.get("scenario_id"),
                "label": record.get("label"),
                "family": record.get("family"),
                "subfamily": record.get("subfamily"),
                "benchmark_block": record.get("benchmark_block"),
                "namespace": record.get("namespace"),
                "pod_name": record.get("pod_name"),
                "dual_path_alert": dual_path_alert,
                "dual_path_detected": dual_path_detected,
                "dual_path_action": dual_path_action,
                "dual_path_decision_count": len(decisions),
                "local_alert": bool(record.get("local_alert", False)),
                "local_max_score": float(record.get("local_max_score", 0.0) or 0.0),
                "macro_records": decisions[:3],
            }
            records_by_mode[mode_name].append(replay_record)

    finished_at_dt = datetime.now(timezone.utc)
    finished_at_ts = time.time()
    reference_records = records_by_mode["macro_context_only"]
    report = {
        "source_report": str(source_report_path),
        "started_at": started_at_dt.isoformat(),
        "finished_at": finished_at_dt.isoformat(),
        "duration_s": round(max(0.0, finished_at_ts - started_at_ts), 3),
        "metrics": {
            "macro_context_only": replay_metric_summary(records_by_mode["macro_context_only"], "dual_path_alert"),
            "macro_graph_only": replay_metric_summary(records_by_mode["macro_graph_only"], "dual_path_alert"),
            "macro_context_only_detection": replay_metric_summary(
                records_by_mode["macro_context_only"],
                "dual_path_detected",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
            "macro_graph_only_detection": replay_metric_summary(
                records_by_mode["macro_graph_only"],
                "dual_path_detected",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "by_block": {
            "macro_context_only": replay_metrics_by_dimension(records_by_mode["macro_context_only"], "benchmark_block", "dual_path_alert"),
            "macro_graph_only": replay_metrics_by_dimension(records_by_mode["macro_graph_only"], "benchmark_block", "dual_path_alert"),
            "macro_context_only_detection": replay_metrics_by_dimension(
                records_by_mode["macro_context_only"],
                "benchmark_block",
                "dual_path_detected",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
            "macro_graph_only_detection": replay_metrics_by_dimension(
                records_by_mode["macro_graph_only"],
                "benchmark_block",
                "dual_path_detected",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "records": {
            "macro_context_only": records_by_mode["macro_context_only"],
            "macro_graph_only": records_by_mode["macro_graph_only"],
        },
        "scenario_order": [record.get("scenario_id") for record in reference_records],
    }
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"output": str(output_path), "metrics": report["metrics"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
