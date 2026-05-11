from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))


def run(command: list[str], *, timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=ROOT_DIR,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def kubectl(args: list[str], *, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return run(["kubectl", *args], timeout=timeout)


def detect_runtime_namespace() -> str:
    data = json.loads(kubectl(["get", "deploy", "-A", "-o", "json"], timeout=30).stdout or "{}")
    for item in data.get("items", []):
        if str(item.get("metadata", {}).get("name", "")).strip() == "local-model-service":
            return str(item.get("metadata", {}).get("namespace", "")).strip()
    raise RuntimeError("local-model-service deployment not found in any namespace")


def runtime_pod(namespace: str, app_label: str) -> str:
    data = json.loads(kubectl(["get", "pods", "-n", namespace, "-l", f"app={app_label}", "-o", "json"], timeout=30).stdout or "{}")
    items = data.get("items", [])
    if not items:
        raise RuntimeError(f"no pod found for app={app_label} in namespace {namespace}")
    for item in items:
        if item.get("status", {}).get("phase") == "Running":
            return str(item.get("metadata", {}).get("name", "")).strip()
    return str(items[0].get("metadata", {}).get("name", "")).strip()


def clear_runtime_state(namespace: str) -> None:
    pod = runtime_pod(namespace, "local-model-service")
    paths = [
        "/app/prototype/artifacts/raw/recalibration_journal.jsonl",
        "/app/prototype/artifacts/raw/local_neural_recalibration_state.json",
    ]
    for path in paths:
        kubectl(
            [
                "exec",
                "-n",
                namespace,
                pod,
                "--",
                "/bin/sh",
                "-lc",
                f"mkdir -p $(dirname {path}) && rm -f {path}",
            ],
            timeout=60,
        )


def read_runtime_json(namespace: str, path: str) -> Any:
    pod = runtime_pod(namespace, "local-model-service")
    result = kubectl(
        [
            "exec",
            "-n",
            namespace,
            pod,
            "--",
            "/bin/sh",
            "-lc",
            f"test -f {path} && cat {path} || true",
        ],
        timeout=60,
    )
    text = result.stdout.strip()
    if not text:
        return None
    return json.loads(text)


def read_runtime_jsonl(namespace: str, path: str) -> list[dict[str, Any]]:
    pod = runtime_pod(namespace, "local-model-service")
    result = kubectl(
        [
            "exec",
            "-n",
            namespace,
            pod,
            "--",
            "/bin/sh",
            "-lc",
            f"test -f {path} && cat {path} || true",
        ],
        timeout=60,
    )
    records: list[dict[str, Any]] = []
    for line in result.stdout.splitlines():
        text = line.strip()
        if not text:
            continue
        records.append(json.loads(text))
    return records


def report_record(report_path: Path, scenario_id: str) -> dict[str, Any]:
    data = json.loads(report_path.read_text(encoding="utf-8"))
    for record in data.get("records", []):
        if str(record.get("scenario_id")) == scenario_id:
            return dict(record)
    raise RuntimeError(f"{scenario_id} not found in report {report_path}")


def run_shared_comparison(
    *,
    workload_namespace: str,
    runtime_namespace: str,
    output_path: Path,
    pod_prefix: str,
    benign_scenario_id: str,
    suspicious_scenario_id: str,
) -> None:
    command = [
        sys.executable,
        str(ROOT_DIR / "prototype" / "scripts" / "run_live_shared_comparison.py"),
        "--namespace",
        workload_namespace,
        "--incluster-runtime",
        "--incluster-runtime-namespace",
        runtime_namespace,
        "--local-model-type",
        "syscall2vec_1dcnn_deepsvdd",
        "--local-runtime-mode",
        "local",
        "--macro-runtime-mode",
        "macro-context-only",
        "--pod-prefix",
        pod_prefix,
        "--output",
        str(output_path),
        "--scenario-id",
        benign_scenario_id,
        "--scenario-id",
        suspicious_scenario_id,
    ]
    run(command, timeout=2400)


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate drift adaptation for the in-cluster neural local path")
    parser.add_argument("--workload-namespace", default="google-boutique")
    parser.add_argument("--runtime-namespace", default=None)
    parser.add_argument("--benign-scenario-id", default="startup-token-read-context")
    parser.add_argument("--suspicious-scenario-id", default="steady-token-read-context")
    parser.add_argument(
        "--output",
        default=str(ROOT_DIR / "prototype" / "artifacts" / "reports" / "drift_adaptation_validation.json"),
    )
    args = parser.parse_args()

    runtime_namespace = args.runtime_namespace or detect_runtime_namespace()
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    first_report = output_path.with_name(f"{output_path.stem}_pass1.json")
    second_report = output_path.with_name(f"{output_path.stem}_pass2.json")

    clear_runtime_state(runtime_namespace)
    run_shared_comparison(
        workload_namespace=args.workload_namespace,
        runtime_namespace=runtime_namespace,
        output_path=first_report,
        pod_prefix="drift-validate",
        benign_scenario_id=args.benign_scenario_id,
        suspicious_scenario_id=args.suspicious_scenario_id,
    )
    run_shared_comparison(
        workload_namespace=args.workload_namespace,
        runtime_namespace=runtime_namespace,
        output_path=second_report,
        pod_prefix="drift-validate",
        benign_scenario_id=args.benign_scenario_id,
        suspicious_scenario_id=args.suspicious_scenario_id,
    )

    first_benign = report_record(first_report, args.benign_scenario_id)
    second_benign = report_record(second_report, args.benign_scenario_id)
    first_suspicious = report_record(first_report, args.suspicious_scenario_id)
    second_suspicious = report_record(second_report, args.suspicious_scenario_id)

    recalibration_records = read_runtime_jsonl(
        runtime_namespace,
        "/app/prototype/artifacts/raw/recalibration_journal.jsonl",
    )
    recalibration_state = read_runtime_json(
        runtime_namespace,
        "/app/prototype/artifacts/raw/local_neural_recalibration_state.json",
    ) or {"workloads": {}}

    benign_score_1 = float(first_benign.get("local_max_score") or 0.0)
    benign_score_2 = float(second_benign.get("local_max_score") or 0.0)
    suspicious_score_2 = float(second_suspicious.get("local_max_score") or 0.0)

    result = {
        "runtime_namespace": runtime_namespace,
        "workload_namespace": args.workload_namespace,
        "benign_scenario_id": args.benign_scenario_id,
        "suspicious_scenario_id": args.suspicious_scenario_id,
        "first_report": str(first_report),
        "second_report": str(second_report),
        "first_benign": first_benign,
        "second_benign": second_benign,
        "first_suspicious": first_suspicious,
        "second_suspicious": second_suspicious,
        "recalibration_records": recalibration_records,
        "recalibration_state": recalibration_state,
        "checks": {
            "first_benign_recalibrated": first_benign.get("dual_path_action") == "RECALIBRATE",
            "benign_score_reduced": benign_score_2 < benign_score_1,
            "benign_alert_cleared_on_second_pass": not bool(second_benign.get("local_alert")),
            "suspicious_preserved_on_second_pass": bool(second_suspicious.get("dual_path_alert")),
            "recalibration_record_written": bool(recalibration_records),
            "suspicious_score_after_adaptation": suspicious_score_2,
        },
    }
    result["success"] = all(
        [
            result["checks"]["first_benign_recalibrated"],
            result["checks"]["benign_score_reduced"],
            result["checks"]["benign_alert_cleared_on_second_pass"],
            result["checks"]["suspicious_preserved_on_second_pass"],
            result["checks"]["recalibration_record_written"],
        ]
    )
    output_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result["checks"], ensure_ascii=False))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
