from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.falco_monitor import FalcoMonitor
from prototype.scripts.live_k8s_scenarios import alert_matches_workload, get_pod_container_id
from prototype.scripts.run_live_shared_comparison import (
    clear_pod_file,
    clear_remote_runtime_data_root,
    clear_remote_runtime_files,
    ensure_runtime_dirs,
    find_tetragon_candidates,
    find_node_internal_ip,
    find_runtime_pod,
    get_healthy_worker_nodes,
    get_worker_node_hosts,
    load_runtime_config,
    metric_summary,
    metrics_by_dimension,
    read_remote_jsonl,
    reconcile_incluster_runtime,
    run_tetragon_preflight,
    select_tetragon_target,
    wait_for_dual_path_agent_ready,
)


ATOMIC_TESTS: list[dict[str, str]] = [
    {
        "scenario_id": "atomic-t1070-004",
        "technique_id": "T1070.004",
        "title": "Indicator Removal on Host: File Deletion",
        "label": "suspicious",
        "block": "exec_evasion",
        "why_included": "destructive cleanup activity with strong runtime novelty and limited Kubernetes-specific context",
    },
    {
        "scenario_id": "atomic-t1556-003",
        "technique_id": "T1556.003",
        "title": "Modify Authentication Process: Pluggable Authentication Modules",
        "label": "suspicious",
        "block": "credentials",
        "why_included": "modification of authentication artifacts approximates sensitive credential and access-control abuse",
    },
    {
        "scenario_id": "atomic-t1036-005",
        "technique_id": "T1036.005",
        "title": "Masquerading: Match Legitimate Name or Location",
        "label": "suspicious",
        "block": "exec_evasion",
        "why_included": "unexpected executable provenance and masquerading behavior test the anomaly-to-macro bridge",
    },
    {
        "scenario_id": "atomic-t1070-002",
        "technique_id": "T1070.002",
        "title": "Indicator Removal on Host: Clear Linux or Mac System Logs",
        "label": "suspicious",
        "block": "exec_evasion",
        "why_included": "log tampering exercises defense-evasion behavior outside the usual Kubernetes control-plane context",
    },
    {
        "scenario_id": "atomic-t1070-003",
        "technique_id": "T1070.003",
        "title": "Indicator Removal on Host: Clear Command History",
        "label": "suspicious",
        "block": "exec_evasion",
        "why_included": "history cleanup stresses runtime evasion handling with weak built-in semantic cues",
    },
    {
        "scenario_id": "atomic-t1046",
        "technique_id": "T1046",
        "title": "Network Service Discovery",
        "label": "suspicious",
        "block": "discovery_or_lateral",
        "why_included": "service probing expands network-discovery coverage relevant to graph correlation and lateral-movement precursors",
        "test_numbers": "2",
        "input_args": {
            "host": "10.96.0.1",
            "port": "443",
            "network_range": "10.96.0.1/32",
        },
    },
    {
        "scenario_id": "atomic-t1083",
        "technique_id": "T1083",
        "title": "File and Directory Discovery",
        "label": "suspicious",
        "block": "discovery_or_lateral",
        "why_included": "filesystem discovery complements reconnaissance and host/container exploration patterns",
    },
    {
        "scenario_id": "atomic-t1018",
        "technique_id": "T1018",
        "title": "Remote System Discovery",
        "label": "suspicious",
        "block": "discovery_or_lateral",
        "why_included": "remote system discovery helps evaluate graph context around peer enumeration and propagation setup",
    },
    {
        "scenario_id": "atomic-t1546-004",
        "technique_id": "T1546.004",
        "title": "Event Triggered Execution: Unix Shell Configuration Modification",
        "label": "suspicious",
        "block": "persistence",
        "why_included": "shell profile modification is a compact persistence analogue with clear file and execution semantics",
    },
    {
        "scenario_id": "atomic-t1053-003",
        "technique_id": "T1053.003",
        "title": "Scheduled Task/Job: Cron",
        "label": "suspicious",
        "block": "persistence",
        "why_included": "cron-based persistence covers scheduled execution and writable-path artifact creation",
    },
    {
        "scenario_id": "atomic-t1548-001",
        "technique_id": "T1548.001",
        "title": "Abuse Elevation Control Mechanism: Setuid and Setgid",
        "label": "suspicious",
        "block": "privilege_or_escape_analogs",
        "why_included": "setuid/setgid behavior is a safer privilege-sensitive analogue than destructive escape techniques",
    },
    {
        "scenario_id": "atomic-t1548-003",
        "technique_id": "T1548.003",
        "title": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "label": "suspicious",
        "block": "privilege_or_escape_analogs",
        "why_included": "sudo-oriented elevation paths offer privilege-sensitive process and file behavior without direct host breakout",
    },
]

ATOMIC_WORKLOAD_PREFIX = "atomicred"


def run_checked(command: list[str], *, timeout: float = 180.0, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=ROOT_DIR,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text,
    )


def kubectl_json(args: list[str]) -> dict[str, Any]:
    result = run_checked(["kubectl", *args, "-o", "json"], timeout=60)
    return json.loads(result.stdout or "{}")


MACRO_DEBUG_RE = re.compile(r"\[DEBUG\]\s+pod=(?P<pod>\S+)\s+ns=(?P<namespace>\S+).+?\|\s+action=(?P<action>[A-Z]+)")


def read_macro_rows_from_logs(
    namespace: str,
    since_dt: datetime,
    pod_name: str,
    fallback_timestamp: float,
) -> list[dict[str, Any]]:
    since_value = since_dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    result = run_checked(
        [
            "kubectl",
            "logs",
            "-n",
            namespace,
            "deployment/macro-agent",
            f"--since-time={since_value}",
        ],
        timeout=60,
    )
    rows: list[dict[str, Any]] = []
    for line in (result.stdout or "").splitlines():
        match = MACRO_DEBUG_RE.search(line)
        if not match:
            continue
        if match.group("pod") != pod_name:
            continue
        rows.append(
            {
                "timestamp": fallback_timestamp,
                "pod_name": match.group("pod"),
                "namespace": match.group("namespace"),
                "action": match.group("action"),
                "source": "macro-agent-log-fallback",
            }
        )
    return rows


def ensure_atomic_namespace(namespace: str) -> None:
    subprocess.run(
        ["kubectl", "create", "namespace", namespace],
        cwd=ROOT_DIR,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )


def apply_atomic_deployment(namespace: str, node_name: str, image: str) -> None:
    subprocess.run(
        ["kubectl", "delete", "deployment", "atomicred", "-n", namespace, "--ignore-not-found=true"],
        cwd=ROOT_DIR,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    subprocess.run(
        ["kubectl", "delete", "pod", "-n", namespace, "-l", "app=atomicred", "--ignore-not-found=true", "--grace-period=0", "--force"],
        cwd=ROOT_DIR,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    manifest = f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: atomicred
  namespace: {namespace}
  labels:
    app: atomicred
spec:
  replicas: 1
  selector:
    matchLabels:
      app: atomicred
  template:
    metadata:
      labels:
        app: atomicred
    spec:
      nodeSelector:
        kubernetes.io/hostname: {node_name}
      containers:
      - name: atomicred
        image: {image}
        imagePullPolicy: IfNotPresent
        command: ["sleep", "3560d"]
        securityContext:
          privileged: true
"""
    run_checked(["kubectl", "apply", "-f", "-"], timeout=120, input_text=manifest)
    run_checked(
        ["kubectl", "rollout", "status", "deployment/atomicred", "-n", namespace, "--timeout=240s"],
        timeout=260,
    )


def wait_for_atomic_pod(namespace: str, node_name: str, timeout_s: float = 180.0) -> str:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        data = kubectl_json(["get", "pods", "-n", namespace, "-l", "app=atomicred"])
        items = sorted(
            data.get("items", []),
            key=lambda item: str(item.get("metadata", {}).get("creationTimestamp", "")),
            reverse=True,
        )
        for item in items:
            status = item.get("status", {})
            if status.get("phase") != "Running":
                continue
            spec = item.get("spec", {})
            if str(spec.get("nodeName", "")).strip() != node_name:
                continue
            name = str(item.get("metadata", {}).get("name", "")).strip()
            if not name:
                continue
            statuses = status.get("containerStatuses", [])
            if statuses and all(bool(cs.get("ready", False)) for cs in statuses):
                return name
        time.sleep(2)
    raise TimeoutError("atomicred pod did not become ready")


def _powershell_hashtable_literal(values: dict[str, str]) -> str:
    parts = [f"'{key}'='{value}'" for key, value in values.items()]
    return "@{" + "; ".join(parts) + "}"


def exec_atomic_test(
    namespace: str,
    pod_name: str,
    technique_id: str,
    *,
    test_numbers: str | None = None,
    input_args: dict[str, str] | None = None,
) -> dict[str, Any]:
    options: list[str] = []
    if test_numbers:
        options.append(f"-TestNumbers {test_numbers}")
    input_args_literal = _powershell_hashtable_literal(input_args or {})
    input_args_option = f" -InputArgs {input_args_literal}" if input_args else ""
    option_text = " " + " ".join(options) if options else ""
    ps_command = (
        "Import-Module '~/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1' -Force; "
        f"Invoke-AtomicTest {technique_id}{option_text} -GetPreReqs; "
        f"Invoke-AtomicTest {technique_id}{option_text}{input_args_option}"
    )
    result = subprocess.run(
        [
            "kubectl",
            "exec",
            "-n",
            namespace,
            pod_name,
            "--",
            "pwsh",
            "-NoLogo",
            "-NonInteractive",
            "-Command",
            ps_command,
        ],
        cwd=ROOT_DIR,
        timeout=180,
        capture_output=True,
        text=True,
        check=False,
    )
    return {
        "returncode": int(result.returncode),
        "stdout": (result.stdout or "")[:4000],
        "stderr": (result.stderr or "")[:2000],
    }


def select_atomic_tetragon_target(args: argparse.Namespace) -> tuple[str, str]:
    if not args.allow_unhealthy_preferred_node or not args.preferred_node:
        return select_tetragon_target(
            args.tetragon_namespace,
            args.tetragon_label,
            args.namespace,
            args.config,
            args.preferred_node,
        )
    candidates = find_tetragon_candidates(args.tetragon_namespace, args.tetragon_label)
    forced = [item for item in candidates if item[1] == args.preferred_node]
    if not forced:
        raise RuntimeError(f"preferred worker node {args.preferred_node} has no tetragon pod")
    pod_name, node_name = forced[0]
    run_tetragon_preflight(args.tetragon_namespace, args.namespace, node_name, args.config)
    return pod_name, node_name


def main() -> int:
    parser = argparse.ArgumentParser(description="External Atomic Red Team validation against Falco and prototype runtime")
    parser.add_argument("--config", default=None)
    parser.add_argument("--namespace", default="atomic-red")
    parser.add_argument(
        "--pod-prefix",
        default=ATOMIC_WORKLOAD_PREFIX,
        help="Legacy report label. For scenario-only capture the actual Atomic workload prefix is fixed to 'atomicred'.",
    )
    parser.add_argument("--atomic-image", default="issif/atomic-red:latest")
    parser.add_argument("--output", default=None)
    parser.add_argument("--detection-window", type=float, default=15.0)
    parser.add_argument("--falco-namespace", default="default")
    parser.add_argument("--falco-label", default="app.kubernetes.io/name=falco")
    parser.add_argument("--falco-container", default="falco")
    parser.add_argument("--tetragon-namespace", default="kube-system")
    parser.add_argument("--tetragon-label", default="app.kubernetes.io/name=tetragon")
    parser.add_argument("--local-model-type", default="syscall2vec_1dcnn_deepsvdd", choices=["syscall2vec_1dcnn_deepsvdd"])
    parser.add_argument("--local-runtime-mode", default="local", choices=["local"])
    parser.add_argument(
        "--macro-runtime-mode",
        choices=["macro-context-only", "macro-graph-only", "macro-graph-fusion"],
        default="macro-context-only",
    )
    parser.add_argument("--incluster-runtime", action="store_true", default=True)
    parser.add_argument("--incluster-runtime-namespace", default="prototype-runtime")
    parser.add_argument("--incluster-ssh-user", default="ansible")
    parser.add_argument("--incluster-ssh-key", default=str(ROOT_DIR / "prototype" / ".ssh" / "id_ansible"))
    parser.add_argument("--incluster-agent-data-root", default="/var/lib/thesis-runtime/raw")
    parser.add_argument("--incluster-macro-decisions-path", default="/app/prototype/artifacts/raw/macro_decisions.jsonl")
    parser.add_argument("--preferred-node", default=None)
    parser.add_argument(
        "--allow-unhealthy-preferred-node",
        action="store_true",
        help="Allow an explicitly preferred node even if it is temporarily marked unhealthy by kubelet",
    )
    parser.add_argument("--test-id", action="append", default=[], help="Restrict to one or more Atomic technique IDs, e.g. T1070.004")
    parser.add_argument(
        "--block",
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
        help="Restrict execution to one or more curated Atomic blocks",
    )
    parser.add_argument("--list-tests", action="store_true")
    parser.add_argument("--capture-scope", choices=["scenario-only", "namespace-wide"], default="scenario-only")
    args = parser.parse_args()

    if args.list_tests:
        print(json.dumps(ATOMIC_TESTS, ensure_ascii=False, indent=2))
        return 0

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    output_path = Path(args.output) if args.output else dirs["reports_dir"] / "atomic_red_validation.json"

    selected = ATOMIC_TESTS
    if args.test_id:
        selected_ids = {value.strip() for value in args.test_id if value.strip()}
        selected = [item for item in ATOMIC_TESTS if item["technique_id"] in selected_ids]
    if args.block:
        selected_blocks = {value.strip() for value in args.block if value.strip()}
        selected = [item for item in selected if item.get("block") in selected_blocks]
    if not selected:
        raise SystemExit("No Atomic tests matched the requested filters")

    started_at_dt = datetime.now(timezone.utc)
    started_at_ts = time.time()
    monitor = FalcoMonitor(namespace=args.falco_namespace, pod_label=args.falco_label, container=args.falco_container)

    ensure_atomic_namespace(args.namespace)

    if args.incluster_runtime:
        all_worker_hosts = sorted(get_worker_node_hosts().values())
        clear_remote_runtime_data_root(
            all_worker_hosts,
            args.incluster_ssh_user,
            args.incluster_ssh_key,
            args.incluster_agent_data_root,
        )
        time.sleep(2)

    tetragon_pod, workload_node = select_atomic_tetragon_target(args)
    _ = tetragon_pod

    if args.incluster_runtime:
        runtime_capture_prefix = ATOMIC_WORKLOAD_PREFIX if args.capture_scope == "scenario-only" else None
        runtime_args = argparse.Namespace(**vars(args))
        if runtime_capture_prefix is not None:
            runtime_args.pod_prefix = runtime_capture_prefix
        reconcile_incluster_runtime(runtime_args)
        agent_pod = wait_for_dual_path_agent_ready(
            args.incluster_runtime_namespace,
            workload_node,
            pod_prefix=runtime_capture_prefix,
        )
        _ = agent_pod
        workload_node_host = find_node_internal_ip(workload_node)
        remote_windows_path = f"{args.incluster_agent_data_root}/local_inference_windows.jsonl"
        remote_telemetry_path = f"{args.incluster_agent_data_root}/telemetry_accounting.jsonl"
        healthy_hosts = [
            host
            for node_name, host in get_worker_node_hosts().items()
            if node_name in get_healthy_worker_nodes()
        ]
        clear_remote_runtime_files(
            healthy_hosts,
            args.incluster_ssh_user,
            args.incluster_ssh_key,
            [remote_windows_path, remote_telemetry_path],
        )
        macro_pod = find_runtime_pod(args.incluster_runtime_namespace, "app=macro-agent")
        clear_pod_file(args.incluster_runtime_namespace, macro_pod, args.incluster_macro_decisions_path)
    else:
        raise SystemExit("Atomic validation is currently implemented only for in-cluster runtime")

    records: list[dict[str, Any]] = []
    for test in selected:
        technique_id = test["technique_id"]
        apply_atomic_deployment(args.namespace, workload_node, args.atomic_image)
        atomic_pod = wait_for_atomic_pod(args.namespace, workload_node)
        container_id = get_pod_container_id(args.namespace, atomic_pod)
        clear_remote_runtime_files(
            [workload_node_host],
            args.incluster_ssh_user,
            args.incluster_ssh_key,
            [remote_windows_path],
        )
        macro_pod = find_runtime_pod(args.incluster_runtime_namespace, "app=macro-agent")
        clear_pod_file(args.incluster_runtime_namespace, macro_pod, args.incluster_macro_decisions_path)

        evaluation_started_at = time.time()
        execution = exec_atomic_test(
            args.namespace,
            atomic_pod,
            technique_id,
            test_numbers=str(test.get("test_numbers", "")).strip() or None,
            input_args={str(key): str(value) for key, value in dict(test.get("input_args", {})).items()}
            if isinstance(test.get("input_args"), dict)
            else None,
        )
        time.sleep(args.detection_window)

        window_records = [
            row
            for row in read_remote_jsonl(
                workload_node_host,
                args.incluster_ssh_user,
                args.incluster_ssh_key,
                remote_windows_path,
                tail_lines=800,
                pod_name=atomic_pod,
            )
            if float(row.get("timestamp", 0.0)) >= evaluation_started_at
        ]
        macro_pod = find_runtime_pod(args.incluster_runtime_namespace, "app=macro-agent")
        macro_result = run_checked(
            [
                "kubectl",
                "exec",
                "-n",
                args.incluster_runtime_namespace,
                macro_pod,
                "--",
                "/bin/sh",
                "-c",
                f"test -f {args.incluster_macro_decisions_path} && tail -n 800 {args.incluster_macro_decisions_path} || true",
            ],
            timeout=60,
        )
        parsed_macro_rows: list[dict[str, Any]] = []
        for line in (macro_result.stdout or "").splitlines():
            text = line.strip()
            if not text:
                continue
            try:
                row = json.loads(text)
            except json.JSONDecodeError:
                continue
            if row.get("pod_name") != atomic_pod:
                continue
            if float(row.get("timestamp", 0.0)) < evaluation_started_at:
                continue
            parsed_macro_rows.append(row)
        if not parsed_macro_rows:
            parsed_macro_rows = read_macro_rows_from_logs(
                args.incluster_runtime_namespace,
                datetime.fromtimestamp(evaluation_started_at, timezone.utc),
                atomic_pod,
                evaluation_started_at,
            )

        falco_alerts = [
            alert
            for alert in monitor.query_alerts_since(evaluation_started_at)
            if alert_matches_workload(alert, args.namespace, atomic_pod, container_id)
        ]

        local_alert = any(bool(row.get("local_anomaly", False)) for row in window_records)
        dual_path_alert = any(row.get("action") == "ISOLATE" for row in parsed_macro_rows)
        dual_path_detected = any(row.get("action") in {"ISOLATE", "ESCALATE"} for row in parsed_macro_rows)
        local_latency = args.detection_window
        dual_latency = args.detection_window
        dual_detected_latency = args.detection_window
        for row in window_records:
            if bool(row.get("local_anomaly", False)):
                local_latency = max(0.0, float(row.get("timestamp", 0.0)) - evaluation_started_at)
                break
        for row in parsed_macro_rows:
            if row.get("action") == "ISOLATE":
                dual_latency = max(0.0, float(row.get("timestamp", 0.0)) - evaluation_started_at)
                break
        for row in parsed_macro_rows:
            if row.get("action") in {"ISOLATE", "ESCALATE"}:
                dual_detected_latency = max(0.0, float(row.get("timestamp", 0.0)) - evaluation_started_at)
                break
        falco_latency = falco_alerts[0]["timestamp"] - evaluation_started_at if falco_alerts else args.detection_window

        records.append(
            {
                "scenario_id": test["scenario_id"],
                "technique_id": technique_id,
                "title": test["title"],
                "label": test["label"],
                "family": "atomic_red_team",
                "subfamily": technique_id,
                "benchmark_block": "atomic_external",
                "block": test.get("block", "unknown"),
                "why_included": test.get("why_included", ""),
                "namespace": args.namespace,
                "pod_name": atomic_pod,
                "container_id": container_id[:12],
                "evaluation_started_at": round(evaluation_started_at, 3),
                "scenario_detection_window_s": round(args.detection_window, 3),
                "execution_result": str(execution.get("stdout", ""))[:1000],
                "execution_returncode": int(execution.get("returncode", 1)),
                "execution_stderr": str(execution.get("stderr", ""))[:500],
                "phase_events": [],
                "falco_alert": bool(falco_alerts),
                "falco_detection_latency_s": round(falco_latency, 3),
                "falco_alert_count": len(falco_alerts),
                "local_alert": local_alert,
                "local_detection_latency_s": round(local_latency, 3),
                "local_window_count": len(window_records),
                "local_max_score": round(max((float(row.get("local_score", 0.0)) for row in window_records), default=0.0), 4),
                "local_runtime_modes": sorted({str(row.get("local_runtime_mode", "")).strip() for row in window_records if str(row.get("local_runtime_mode", "")).strip()}),
                "local_risk_bands": sorted({str(row.get("local_risk_band", "")).strip() for row in window_records if str(row.get("local_risk_band", "")).strip()}),
                "dual_path_alert": dual_path_alert,
                "dual_path_detected": dual_path_detected,
                "dual_path_detection_latency_s": round(dual_latency, 3),
                "dual_path_detected_latency_s": round(dual_detected_latency, 3),
                "dual_path_action": next((row.get("action") for row in parsed_macro_rows if row.get("action") == "ISOLATE"), None)
                or next((row.get("action") for row in parsed_macro_rows if row.get("action") != "ALLOW"), None),
                "dual_path_decision_count": len(parsed_macro_rows),
                "falco_alerts": falco_alerts[:3],
                "macro_records": parsed_macro_rows[:3],
            }
        )

    finished_at_dt = datetime.now(timezone.utc)
    finished_at_ts = time.time()
    report = {
        "namespace": args.namespace,
        "pod_prefix": args.pod_prefix,
        "capture_scope": args.capture_scope,
        "detection_window": args.detection_window,
        "local_model_type": args.local_model_type,
        "local_runtime_mode": args.local_runtime_mode,
        "macro_runtime_mode": args.macro_runtime_mode,
        "started_at": started_at_dt.isoformat(),
        "finished_at": finished_at_dt.isoformat(),
        "duration_s": round(max(0.0, finished_at_ts - started_at_ts), 3),
        "scenario_order": [item["scenario_id"] for item in selected],
        "metrics": {
            "falco": metric_summary(records, "falco_alert", "falco_detection_latency_s"),
            "local_fast_path": metric_summary(records, "local_alert", "local_detection_latency_s"),
            "dual_path": metric_summary(records, "dual_path_alert", "dual_path_detection_latency_s"),
            "dual_path_detection": metric_summary(
                records,
                "dual_path_detected",
                "dual_path_detected_latency_s",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "by_block": {
            "falco": metrics_by_dimension(records, "block", "falco_alert", "falco_detection_latency_s"),
            "local_fast_path": metrics_by_dimension(records, "block", "local_alert", "local_detection_latency_s"),
            "dual_path": metrics_by_dimension(records, "block", "dual_path_alert", "dual_path_detection_latency_s"),
            "dual_path_detection": metrics_by_dimension(
                records,
                "block",
                "dual_path_detected",
                "dual_path_detected_latency_s",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "records": records,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
