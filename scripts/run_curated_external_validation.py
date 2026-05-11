from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.run_live_shared_comparison import metric_summary, metrics_by_dimension
from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config


NETWORK_CONTROL_PLANE_SCENARIOS: list[dict[str, str]] = [
    {
        "scenario_id": "maintenance-api-contact-context",
        "title": "Expected maintenance control-plane contact",
        "label": "benign",
        "why_included": "expected benign Kubernetes API access checks whether macro logic suppresses legitimate maintenance behavior",
    },
    {
        "scenario_id": "benign-control-plane-workload-trace",
        "title": "Benign control-plane workload trace",
        "label": "benign",
        "why_included": "benign workload trace with control-plane interaction stresses false-positive suppression under realistic background activity",
    },
    {
        "scenario_id": "benign-netcat-port-probe",
        "title": "Benign netcat port probe",
        "label": "benign",
        "why_included": "network probing without remote execution distinguishes suspicious shell delivery from operational connectivity checks",
    },
    {
        "scenario_id": "webapp-api-contact-context",
        "title": "Unexpected webapp control-plane contact",
        "label": "suspicious",
        "why_included": "unexpected API access from an application workload highlights context-aware Kubernetes adjudication",
    },
    {
        "scenario_id": "contact-k8s-api",
        "title": "Direct Kubernetes API contact",
        "label": "suspicious",
        "why_included": "direct control-plane access is a compact external analogue of Kubernetes reconnaissance or abuse",
    },
    {
        "scenario_id": "netcat-rce",
        "title": "Netcat remote shell",
        "label": "suspicious",
        "why_included": "remote shell delivery combines network behavior with strong runtime novelty in a Kubernetes pod",
    },
    {
        "scenario_id": "netcat-rce-alt",
        "title": "Netcat remote shell alternative variant",
        "label": "suspicious",
        "why_included": "alternate remote shell variant checks that the detector does not overfit to one exact execution pattern",
    },
]


def run_checked(command: list[str], *, timeout: float = 7200.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=ROOT_DIR,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def normalize_atomic_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for record in records:
        item = dict(record)
        item["external_block_source"] = "atomic_red_team"
        item["benchmark_block"] = "external_curated"
        normalized.append(item)
    return normalized


def normalize_network_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    scenario_meta = {item["scenario_id"]: item for item in NETWORK_CONTROL_PLANE_SCENARIOS}
    normalized: list[dict[str, Any]] = []
    for record in records:
        item = dict(record)
        scenario_id = str(item.get("scenario_id", "")).strip()
        meta = scenario_meta.get(scenario_id, {})
        item["block"] = "network_control_plane"
        item["technique_id"] = scenario_id
        item["title"] = meta.get("title", scenario_id)
        item["why_included"] = meta.get("why_included", "")
        item["external_block_source"] = "kubernetes_live_companion"
        item["benchmark_block"] = "external_curated"
        normalized.append(item)
    return normalized


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the unified curated external validation set: Atomic Red Team plus Kubernetes-native network/control-plane scenarios"
    )
    parser.add_argument("--config", default=None)
    parser.add_argument("--output", default=None)
    parser.add_argument("--atomic-output", default=None)
    parser.add_argument("--network-output", default=None)
    parser.add_argument(
        "--blocks",
        action="append",
        default=[],
        choices=[
            "exec_evasion",
            "credentials",
            "discovery_or_lateral",
            "persistence",
            "privilege_or_escape_analogs",
            "network_control_plane",
        ],
        help="Restrict execution to one or more curated external blocks",
    )
    parser.add_argument(
        "--macro-runtime-mode",
        choices=["macro-context-only", "macro-graph-only"],
        default="macro-context-only",
    )
    parser.add_argument(
        "--local-model-type",
        default="syscall2vec_1dcnn_deepsvdd",
        choices=["syscall2vec_1dcnn_deepsvdd"],
    )
    parser.add_argument(
        "--local-runtime-mode",
        default="local",
        choices=["local"],
    )
    parser.add_argument("--detection-window", type=float, default=15.0)
    parser.add_argument("--capture-scope", choices=["scenario-only", "namespace-wide"], default="scenario-only")
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    output_path = Path(args.output) if args.output else dirs["reports_dir"] / "curated_external_validation.json"
    atomic_output = Path(args.atomic_output) if args.atomic_output else output_path.with_name(f"{output_path.stem}_atomic.json")
    network_output = Path(args.network_output) if args.network_output else output_path.with_name(f"{output_path.stem}_network_control_plane.json")

    requested_blocks = {value.strip() for value in args.blocks if value.strip()}
    if not requested_blocks:
        requested_blocks = {"exec_evasion", "credentials", "network_control_plane"}

    started_at_dt = datetime.now(timezone.utc)
    started_at_ts = time.time()

    combined_records: list[dict[str, Any]] = []
    atomic_report: dict[str, Any] | None = None
    network_report: dict[str, Any] | None = None

    atomic_blocks = sorted(
        block
        for block in requested_blocks
        if block in {"exec_evasion", "credentials", "discovery_or_lateral", "persistence", "privilege_or_escape_analogs"}
    )
    if atomic_blocks:
        atomic_cmd = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_atomic_red_validation.py"),
            "--macro-runtime-mode",
            args.macro_runtime_mode,
            "--local-model-type",
            args.local_model_type,
            "--local-runtime-mode",
            args.local_runtime_mode,
            "--capture-scope",
            args.capture_scope,
            "--output",
            str(atomic_output),
        ]
        for block in atomic_blocks:
            atomic_cmd.extend(["--block", block])
        if args.config:
            atomic_cmd.extend(["--config", str(Path(args.config))])
        run_checked(atomic_cmd)
        atomic_report = load_json(atomic_output)
        combined_records.extend(normalize_atomic_records(list(atomic_report.get("records", []))))

    if "network_control_plane" in requested_blocks:
        network_cmd = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_live_shared_comparison.py"),
            "--incluster-runtime",
            "--macro-runtime-mode",
            args.macro_runtime_mode,
            "--local-model-type",
            args.local_model_type,
            "--local-runtime-mode",
            args.local_runtime_mode,
            "--capture-scope",
            args.capture_scope,
            "--namespace",
            "google-boutique",
            "--pod-prefix",
            "curated-external-netcp",
            "--detection-window",
            str(args.detection_window),
            "--output",
            str(network_output),
        ]
        for scenario in NETWORK_CONTROL_PLANE_SCENARIOS:
            network_cmd.extend(["--scenario-id", scenario["scenario_id"]])
        if args.config:
            network_cmd.extend(["--config", str(Path(args.config))])
        run_checked(network_cmd)
        network_report = load_json(network_output)
        combined_records.extend(normalize_network_records(list(network_report.get("records", []))))

    if not combined_records:
        raise SystemExit("No curated external blocks were executed")

    finished_at_dt = datetime.now(timezone.utc)
    finished_at_ts = time.time()
    report = {
        "curated_blocks": sorted(requested_blocks),
        "macro_runtime_mode": args.macro_runtime_mode,
        "local_model_type": args.local_model_type,
        "local_runtime_mode": args.local_runtime_mode,
        "capture_scope": args.capture_scope,
        "started_at": started_at_dt.isoformat(),
        "finished_at": finished_at_dt.isoformat(),
        "duration_s": round(max(0.0, finished_at_ts - started_at_ts), 3),
        "source_reports": {
            "atomic_red": str(atomic_output) if atomic_report is not None else None,
            "network_control_plane": str(network_output) if network_report is not None else None,
        },
        "metrics": {
            "falco": metric_summary(combined_records, "falco_alert", "falco_detection_latency_s"),
            "local_fast_path": metric_summary(combined_records, "local_alert", "local_detection_latency_s"),
            "dual_path": metric_summary(combined_records, "dual_path_alert", "dual_path_detection_latency_s"),
            "dual_path_detection": metric_summary(
                combined_records,
                "dual_path_detected",
                "dual_path_detected_latency_s",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "by_block": {
            "falco": metrics_by_dimension(combined_records, "block", "falco_alert", "falco_detection_latency_s"),
            "local_fast_path": metrics_by_dimension(combined_records, "block", "local_alert", "local_detection_latency_s"),
            "dual_path": metrics_by_dimension(combined_records, "block", "dual_path_alert", "dual_path_detection_latency_s"),
            "dual_path_detection": metrics_by_dimension(
                combined_records,
                "block",
                "dual_path_detected",
                "dual_path_detected_latency_s",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "records": combined_records,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
