from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config


def parse_cpu_mcores(value: str) -> float:
    text = str(value or "").strip()
    if not text:
        return 0.0
    if text.endswith("m"):
        return float(text[:-1] or 0.0)
    return float(text) * 1000.0


def parse_memory_mib(value: str) -> float:
    text = str(value or "").strip()
    if not text:
        return 0.0
    suffix_map = {
        "Ki": 1.0 / 1024.0,
        "Mi": 1.0,
        "Gi": 1024.0,
        "Ti": 1024.0 * 1024.0,
    }
    for suffix, factor in suffix_map.items():
        if text.endswith(suffix):
            return float(text[: -len(suffix)] or 0.0) * factor
    if text.endswith("K"):
        return float(text[:-1] or 0.0) / 1024.0
    if text.endswith("M"):
        return float(text[:-1] or 0.0)
    if text.endswith("G"):
        return float(text[:-1] or 0.0) * 1024.0
    return float(text) / (1024.0 * 1024.0)


def run_json_command(command: list[str]) -> dict[str, Any]:
    result = subprocess.run(
        command,
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return json.loads(result.stdout or "{}")


def read_telemetry_tail(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        last_row: dict[str, Any] | None = None
        for row in reader:
            last_row = row
    if last_row is None:
        return {}
    parsed: dict[str, Any] = {}
    for key, value in last_row.items():
        if value is None or value == "":
            continue
        try:
            parsed[key] = float(value)
        except ValueError:
            parsed[key] = value
    return parsed


def read_telemetry_tail_jsonl(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    last_row: dict[str, Any] | None = None
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            text = line.strip()
            if not text:
                continue
            try:
                last_row = json.loads(text)
            except json.JSONDecodeError:
                continue
    if not isinstance(last_row, dict):
        return {}
    parsed: dict[str, Any] = {}
    for key, value in last_row.items():
        if value is None or value == "":
            continue
        if isinstance(value, (int, float)):
            parsed[key] = float(value)
        else:
            parsed[key] = value
    return parsed


def read_line_count(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open("r", encoding="utf-8") as fh:
        return sum(1 for _ in fh)


def collect_pod_top(namespace: str) -> dict[str, dict[str, float]]:
    result = subprocess.run(
        ["kubectl", "top", "pods", "-n", namespace, "--no-headers"],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if result.returncode != 0:
        return {}
    pods: dict[str, dict[str, float]] = {}
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        name, cpu, memory = parts[:3]
        pods[name] = {
            "cpu_mcores": parse_cpu_mcores(cpu),
            "memory_mib": parse_memory_mib(memory),
        }
    return pods


def collect_named_pod_group(namespace: str, prefixes: list[str]) -> dict[str, dict[str, float]]:
    pods = collect_pod_top(namespace)
    return {
        name: metrics
        for name, metrics in pods.items()
        if any(name.startswith(prefix) for prefix in prefixes)
    }


def collect_node_top() -> dict[str, dict[str, float]]:
    result = subprocess.run(
        ["kubectl", "top", "nodes", "--no-headers"],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if result.returncode != 0:
        return {}
    nodes: dict[str, dict[str, float]] = {}
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        name = parts[0]
        cpu = parts[1]
        cpu_pct = parts[2].rstrip("%")
        memory = parts[3]
        memory_pct = parts[4].rstrip("%") if len(parts) > 4 else "0"
        nodes[name] = {
            "cpu_mcores": parse_cpu_mcores(cpu),
            "cpu_pct": float(cpu_pct or 0.0),
            "memory_mib": parse_memory_mib(memory),
            "memory_pct": float(memory_pct or 0.0),
        }
    return nodes


def aggregate_numeric(values: list[float]) -> dict[str, float]:
    if not values:
        return {"min": 0.0, "mean": 0.0, "max": 0.0}
    return {
        "min": round(min(values), 3),
        "mean": round(statistics.mean(values), 3),
        "max": round(max(values), 3),
    }


def aggregate_runtime_pods(samples: list[dict[str, Any]]) -> dict[str, dict[str, dict[str, float]]]:
    groups = {
        "dual_path_agent": lambda name: name.startswith("dual-path-agent-"),
        "local_model_service": lambda name: name.startswith("local-model-service-"),
        "macro_agent": lambda name: name.startswith("macro-agent-"),
    }
    aggregated: dict[str, dict[str, dict[str, float]]] = {}
    for label, matcher in groups.items():
        cpu_samples: list[float] = []
        mem_samples: list[float] = []
        for sample in samples:
            matched = [metrics for name, metrics in sample.get("runtime_pods", {}).items() if matcher(name)]
            if not matched:
                continue
            cpu_samples.append(sum(float(item.get("cpu_mcores", 0.0)) for item in matched))
            mem_samples.append(sum(float(item.get("memory_mib", 0.0)) for item in matched))
        aggregated[label] = {
            "cpu_mcores": aggregate_numeric(cpu_samples),
            "memory_mib": aggregate_numeric(mem_samples),
        }
    total_cpu = [
        sum(float(metrics.get("cpu_mcores", 0.0)) for metrics in sample.get("runtime_pods", {}).values()) for sample in samples
    ]
    total_mem = [
        sum(float(metrics.get("memory_mib", 0.0)) for metrics in sample.get("runtime_pods", {}).values()) for sample in samples
    ]
    aggregated["runtime_total"] = {
        "cpu_mcores": aggregate_numeric(total_cpu),
        "memory_mib": aggregate_numeric(total_mem),
    }
    return aggregated


def aggregate_named_group(samples: list[dict[str, Any]], sample_key: str) -> dict[str, dict[str, float]]:
    cpu_samples = [
        sum(float(metrics.get("cpu_mcores", 0.0)) for metrics in sample.get(sample_key, {}).values()) for sample in samples
    ]
    mem_samples = [
        sum(float(metrics.get("memory_mib", 0.0)) for metrics in sample.get(sample_key, {}).values()) for sample in samples
    ]
    return {
        "cpu_mcores": aggregate_numeric(cpu_samples),
        "memory_mib": aggregate_numeric(mem_samples),
    }


def aggregate_nodes(samples: list[dict[str, Any]]) -> dict[str, dict[str, dict[str, float]]]:
    node_names = sorted({name for sample in samples for name in sample.get("nodes", {}).keys()})
    aggregated: dict[str, dict[str, dict[str, float]]] = {}
    for node in node_names:
        cpu = [float(sample.get("nodes", {}).get(node, {}).get("cpu_mcores", 0.0)) for sample in samples]
        cpu_pct = [float(sample.get("nodes", {}).get(node, {}).get("cpu_pct", 0.0)) for sample in samples]
        mem = [float(sample.get("nodes", {}).get(node, {}).get("memory_mib", 0.0)) for sample in samples]
        mem_pct = [float(sample.get("nodes", {}).get(node, {}).get("memory_pct", 0.0)) for sample in samples]
        aggregated[node] = {
            "cpu_mcores": aggregate_numeric(cpu),
            "cpu_pct": aggregate_numeric(cpu_pct),
            "memory_mib": aggregate_numeric(mem),
            "memory_pct": aggregate_numeric(mem_pct),
        }
    return aggregated


def build_workload_command(args: argparse.Namespace) -> list[str] | None:
    if args.workload_mode == "idle":
        return None
    if args.workload_mode == "namespace-wide-demo":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_namespace_wide_demo.py"),
            "--namespace",
            args.workload_namespace,
            "--macro-runtime-mode",
            args.macro_runtime_mode,
            "--output",
            str(args.workload_output),
        ]
        if args.config:
            command.extend(["--config", args.config])
        return command
    if args.workload_mode == "shared-macro-value":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_live_shared_comparison.py"),
            "--namespace",
            args.workload_namespace,
            "--pod-prefix",
            args.workload_pod_prefix,
            "--capture-scope",
            args.capture_scope,
            "--macro-runtime-mode",
            args.macro_runtime_mode,
            "--local-model-type",
            "syscall2vec_1dcnn_deepsvdd",
            "--local-runtime-mode",
            "local",
            "--benchmark-block",
            "macro_value",
            "--output",
            str(args.workload_output),
            "--incluster-runtime",
            "--incluster-runtime-namespace",
            args.runtime_namespace,
            "--incluster-ssh-user",
            args.incluster_ssh_user,
            "--incluster-ssh-key",
            args.incluster_ssh_key,
        ]
        if args.config:
            command.extend(["--config", args.config])
        return command
    raise ValueError(f"unsupported workload mode: {args.workload_mode}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Operational overhead benchmark for in-cluster prototype runtime")
    parser.add_argument("--config", default=None)
    parser.add_argument("--runtime-namespace", default="prototype-runtime")
    parser.add_argument("--workload-namespace", default="google-boutique")
    parser.add_argument("--falco-namespace", default="default")
    parser.add_argument(
        "--falco-pod-prefix",
        action="append",
        default=["falco-"],
        help="Falco pod name prefix to aggregate (repeatable)",
    )
    parser.add_argument("--workload-mode", choices=["idle", "namespace-wide-demo", "shared-macro-value"], default="namespace-wide-demo")
    parser.add_argument("--macro-runtime-mode", choices=["macro-context-only"], default="macro-context-only")
    parser.add_argument("--capture-scope", choices=["scenario-only", "namespace-wide"], default="namespace-wide")
    parser.add_argument("--duration", type=float, default=90.0, help="Maximum observation window in seconds")
    parser.add_argument("--sample-interval", type=float, default=5.0, help="Sampling interval in seconds")
    parser.add_argument("--output", default=None, help="Output path for overhead JSON")
    parser.add_argument("--workload-output", default=None, help="Output path for nested workload report")
    parser.add_argument("--workload-pod-prefix", default="live-overhead")
    parser.add_argument("--incluster-ssh-user", default="ansible")
    parser.add_argument("--incluster-ssh-key", default=str(ROOT_DIR / "prototype" / ".ssh" / "id_ansible"))
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    reports_dir = dirs["reports_dir"]
    output_path = Path(args.output) if args.output else reports_dir / "overhead_benchmark.json"
    workload_output = (
        Path(args.workload_output)
        if args.workload_output
        else reports_dir / f"overhead_workload_{args.workload_mode}_{args.macro_runtime_mode}.json"
    )
    args.workload_output = workload_output

    telemetry_path = dirs["raw_results_dir"] / "telemetry_accounting.jsonl"
    macro_decisions_path = ROOT_DIR / "prototype" / "artifacts" / "raw" / "macro_decisions.jsonl"
    local_eval_path = ROOT_DIR / "prototype" / "artifacts" / "raw" / "live_local_eval.jsonl"

    telemetry_before = read_telemetry_tail_jsonl(telemetry_path)
    macro_decisions_before = read_line_count(macro_decisions_path)
    local_eval_before = read_line_count(local_eval_path)

    workload_command = build_workload_command(args)
    workload_process: subprocess.Popen[str] | None = None
    started_at_dt = datetime.now(timezone.utc)
    started_at_ts = time.time()
    if workload_command is not None:
        workload_process = subprocess.Popen(workload_command, cwd=ROOT_DIR)

    samples: list[dict[str, Any]] = []
    deadline = started_at_ts + max(1.0, args.duration)
    while True:
        now = time.time()
        runtime_pods = collect_pod_top(args.runtime_namespace)
        falco_pods = collect_named_pod_group(args.falco_namespace, args.falco_pod_prefix)
        nodes = collect_node_top()
        samples.append(
            {
                "timestamp": now,
                "runtime_pods": runtime_pods,
                "falco_pods": falco_pods,
                "nodes": nodes,
            }
        )

        process_finished = workload_process is not None and workload_process.poll() is not None
        if (workload_process is None and now >= deadline) or process_finished or now >= deadline:
            break
        time.sleep(max(1.0, args.sample_interval))

    workload_terminated = False
    if workload_process is None:
        workload_returncode = 0
    elif workload_process.poll() is not None:
        workload_returncode = int(workload_process.returncode or 0)
    else:
        workload_terminated = True
        workload_process.terminate()
        try:
            workload_returncode = workload_process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            workload_process.kill()
            workload_returncode = workload_process.wait(timeout=15)
    finished_at_dt = datetime.now(timezone.utc)
    finished_at_ts = time.time()

    telemetry_after = read_telemetry_tail_jsonl(telemetry_path)
    macro_decisions_after = read_line_count(macro_decisions_path)
    local_eval_after = read_line_count(local_eval_path)

    telemetry_delta: dict[str, float] = {}
    numeric_keys = {
        "raw_ingest_events",
        "post_kernel_events",
        "ml_consumed_events",
        "local_inference_calls",
        "local_anomalies",
        "macro_triggers",
        "windows_flushed",
        "userspace_filtered",
        "whitelist_hits",
    }
    for key in numeric_keys:
        before = float(telemetry_before.get(key, 0.0) or 0.0)
        after = float(telemetry_after.get(key, 0.0) or 0.0)
        telemetry_delta[key] = round(after - before, 3)

    result = {
        "workload_mode": args.workload_mode,
        "macro_runtime_mode": args.macro_runtime_mode,
        "capture_scope": args.capture_scope,
        "runtime_namespace": args.runtime_namespace,
        "workload_namespace": args.workload_namespace,
        "started_at": started_at_dt.isoformat(),
        "finished_at": finished_at_dt.isoformat(),
        "duration_s": round(max(0.0, finished_at_ts - started_at_ts), 3),
        "sample_interval_s": args.sample_interval,
        "sample_count": len(samples),
        "workload_command": workload_command,
        "workload_output": str(workload_output) if workload_command is not None else None,
        "workload_returncode": workload_returncode,
        "workload_terminated_by_harness": workload_terminated,
        "runtime_pods": aggregate_runtime_pods(samples),
        "falco_runtime": aggregate_named_group(samples, "falco_pods"),
        "nodes": aggregate_nodes(samples),
        "telemetry_delta": telemetry_delta,
        "artifact_delta": {
            "macro_decisions_lines": macro_decisions_after - macro_decisions_before,
            "live_local_eval_lines": local_eval_after - local_eval_before,
        },
        "samples": samples,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ["workload_mode", "macro_runtime_mode", "capture_scope", "duration_s", "sample_count", "workload_returncode", "workload_terminated_by_harness", "runtime_pods", "falco_runtime", "telemetry_delta", "artifact_delta"]}, ensure_ascii=False, indent=2))
    if workload_terminated:
        return 0
    return 0 if workload_returncode == 0 else workload_returncode


if __name__ == "__main__":
    raise SystemExit(main())
