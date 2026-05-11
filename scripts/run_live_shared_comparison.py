from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
import random
import shlex
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import psutil
import requests

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.falco_monitor import FalcoMonitor
from prototype.scripts.live_k8s_scenarios import (
    alert_matches_workload,
    build_scenarios,
    create_temp_pod,
    delete_temp_pod,
    execute_scenario,
    get_pod_container_id,
)
from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config, macro_trigger_url


def progress(message: str) -> None:
    if os.environ.get("PROTO_LIVE_DEBUG_PROGRESS", "").strip().lower() not in {"1", "true", "yes", "on"}:
        return
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(f"[live-shared {timestamp}] {message}", flush=True)


def run_command(command: list[str], log_path: Path, env: dict[str, str] | None = None) -> subprocess.Popen:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    handle = log_path.open("w", encoding="utf-8")
    return subprocess.Popen(command, cwd=ROOT_DIR, stdout=handle, stderr=handle, env=env)


def start_tetragon_port_forward(namespace: str, pod_name: str, port: int, log_path: Path) -> subprocess.Popen:
    return run_command(
        [
            "bash",
            "-lc",
            (
                "while true; do "
                f"kubectl -n {namespace} port-forward pod/{pod_name} {port}:{port}; "
                "sleep 1; "
                "done"
            ),
        ],
        log_path,
    )


def ensure_tetragon_port_forward(
    process: subprocess.Popen | None,
    namespace: str,
    pod_name: str,
    port: int,
    log_path: Path,
) -> subprocess.Popen:
    if process is not None and process.poll() is None:
        return process
    return start_tetragon_port_forward(namespace, pod_name, port, log_path)


def cleanup_listener(port: int) -> None:
    killed_pids: set[int] = set()
    for connection in psutil.net_connections(kind="inet"):
        if connection.laddr and connection.laddr.port == port and connection.pid:
            killed_pids.add(int(connection.pid))
    for pid in sorted(killed_pids):
        try:
            process = psutil.Process(pid)
            process.terminate()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    deadline = time.time() + 5.0
    while time.time() < deadline:
        active = {
            int(connection.pid)
            for connection in psutil.net_connections(kind="inet")
            if connection.laddr and connection.laddr.port == port and connection.pid
        }
        if not active:
            return
        time.sleep(0.2)
    for pid in sorted(
        {
            int(connection.pid)
            for connection in psutil.net_connections(kind="inet")
            if connection.laddr and connection.laddr.port == port and connection.pid
        }
    ):
        try:
            psutil.Process(pid).kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue


def cleanup_stale_processes() -> None:
    current_pid = os.getpid()
    patterns = [
        "prototype.src.proposed_bpf.local_model_service.app",
        "prototype.src.proposed_bpf.macro_agent.gat_trigger",
        "prototype/scripts/run_live_shared_comparison.py",
        "agent_linux_amd64",
        "kubectl -n kube-system port-forward",
        "kubectl port-forward",
    ]
    stale_pids: set[int] = set()
    for process in psutil.process_iter(["pid", "cmdline"]):
        pid = int(process.info.get("pid", 0) or 0)
        if not pid or pid == current_pid:
            continue
        cmdline = " ".join(process.info.get("cmdline") or [])
        if not cmdline:
            continue
        if any(pattern in cmdline for pattern in patterns):
            stale_pids.add(pid)
    for pid in sorted(stale_pids):
        try:
            psutil.Process(pid).terminate()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    deadline = time.time() + 8.0
    while time.time() < deadline:
        active = []
        for pid in sorted(stale_pids):
            try:
                if psutil.Process(pid).is_running():
                    active.append(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        if not active:
            return
        time.sleep(0.25)
    for pid in sorted(stale_pids):
        try:
            psutil.Process(pid).kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue


def wait_http(url: str, timeout_s: float = 30.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            requests.get(url, timeout=1)
            return
        except Exception:
            time.sleep(1)
    raise TimeoutError(f"service did not become ready: {url}")


def run_checked(command: list[str], *, timeout: float = 180.0) -> None:
    subprocess.run(command, check=True, timeout=timeout, cwd=ROOT_DIR)


def _container_env_map(container_spec: dict[str, Any]) -> dict[str, str]:
    env_entries = container_spec.get("env", []) if isinstance(container_spec, dict) else []
    values: dict[str, str] = {}
    if not isinstance(env_entries, list):
        return values
    for entry in env_entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", "")).strip()
        if not name:
            continue
        values[name] = str(entry.get("value", ""))
    return values


def _updated_container_env(env_entries: list[dict[str, Any]], updates: dict[str, str]) -> list[dict[str, Any]]:
    updated: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in env_entries:
        if not isinstance(entry, dict):
            continue
        new_entry = dict(entry)
        name = str(new_entry.get("name", "")).strip()
        if name in updates:
            new_entry["value"] = updates[name]
            new_entry.pop("valueFrom", None)
            seen.add(name)
        updated.append(new_entry)
    for name, value in updates.items():
        if name in seen:
            continue
        updated.append({"name": name, "value": value})
    return updated


def wait_for_matching_runtime_pod(
    namespace: str,
    label_selector: str,
    expected_env: dict[str, str],
    timeout_s: float = 180.0,
) -> str:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        result = subprocess.run(
            ["kubectl", "get", "pods", "-n", namespace, "-l", label_selector, "-o", "json"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        items = json.loads(result.stdout or "{}").get("items", [])
        for item in items:
            status = item.get("status", {}) if isinstance(item.get("status"), dict) else {}
            phase = str(status.get("phase", "")).strip()
            if phase != "Running":
                continue
            container_statuses = status.get("containerStatuses", [])
            if not isinstance(container_statuses, list) or not container_statuses:
                continue
            if not all(bool(cs.get("ready", False)) for cs in container_statuses if isinstance(cs, dict)):
                continue
            spec = item.get("spec", {}) if isinstance(item.get("spec"), dict) else {}
            containers = spec.get("containers", [])
            if not isinstance(containers, list) or not containers:
                continue
            env_map = _container_env_map(containers[0] if isinstance(containers[0], dict) else {})
            if any(env_map.get(key) != value for key, value in expected_env.items()):
                continue
            metadata = item.get("metadata", {}) if isinstance(item.get("metadata"), dict) else {}
            name = str(metadata.get("name", "")).strip()
            if name:
                return name
        time.sleep(2)
    raise TimeoutError(
        f"no Ready pod with selector '{label_selector}' and expected env {expected_env} in namespace '{namespace}'"
    )


def delete_mismatched_runtime_pods(namespace: str, label_selector: str, expected_env: dict[str, str]) -> None:
    result = subprocess.run(
        ["kubectl", "get", "pods", "-n", namespace, "-l", label_selector, "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    items = json.loads(result.stdout or "{}").get("items", [])
    for item in items:
        status = item.get("status", {}) if isinstance(item.get("status"), dict) else {}
        phase = str(status.get("phase", "")).strip()
        if phase != "Running":
            continue
        spec = item.get("spec", {}) if isinstance(item.get("spec"), dict) else {}
        containers = spec.get("containers", [])
        if not isinstance(containers, list) or not containers:
            continue
        env_map = _container_env_map(containers[0] if isinstance(containers[0], dict) else {})
        if all(env_map.get(key) == value for key, value in expected_env.items()):
            continue
        metadata = item.get("metadata", {}) if isinstance(item.get("metadata"), dict) else {}
        pod_name = str(metadata.get("name", "")).strip()
        if not pod_name:
            continue
        progress(f"deleting mismatched runtime pod {pod_name} for selector={label_selector}")
        subprocess.run(
            ["kubectl", "delete", "pod", "-n", namespace, pod_name, "--ignore-not-found=true"],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )


def reconcile_incluster_runtime(args: argparse.Namespace) -> None:
    runtime_ns = args.incluster_runtime_namespace
    rollout_timeout_s = 600.0
    daemonset = kubectl_json(["get", "daemonset", "dual-path-agent", "-n", runtime_ns])
    ds_containers = daemonset.get("spec", {}).get("template", {}).get("spec", {}).get("containers", [])
    if not ds_containers:
        raise RuntimeError("dual-path-agent daemonset has no containers")
    current_agent = ds_containers[0]
    current_image = str(current_agent.get("image", "")).strip()
    if not current_image:
        raise RuntimeError("dual-path-agent daemonset container image is empty")
    current_env = list(current_agent.get("env", []))
    current_env = _updated_container_env(
        current_env,
        {
            "WATCH_NAMESPACE": args.namespace,
        },
    )
    current_resources = dict(current_agent.get("resources", {}))
    current_volume_mounts = list(current_agent.get("volumeMounts", [])) or [
        {
            "name": "runtime-data",
            "mountPath": "/runtime",
        }
    ]
    agent_args = [
        "-tetragon-address=127.0.0.1:54321",
        "-aggregation=2s",
        "-include-namespace=$(WATCH_NAMESPACE)",
        "-disable-rolling-whitelist=true",
        f"-local-inference=http://local-model-service.{runtime_ns}.svc.cluster.local:8010/predict",
        f"-macro-agent=http://macro-agent.{runtime_ns}.svc.cluster.local:8005/api/v1/trigger",
        "-telemetry-log=/runtime/raw/telemetry_accounting.jsonl",
        "-window-log=/runtime/raw/local_inference_windows.jsonl",
    ]
    if args.capture_scope == "scenario-only":
        agent_args.insert(3, f"-include-pod-prefix={args.pod_prefix}")
    pod_affinity_expr: list[dict[str, Any]] = [
        {
            "key": "node-role.kubernetes.io/control-plane",
            "operator": "DoesNotExist",
        }
    ]
    if args.capture_scope == "scenario-only" and args.preferred_node:
        pod_affinity_expr.append(
            {
                "key": "kubernetes.io/hostname",
                "operator": "In",
                "values": [args.preferred_node],
            }
        )
    run_checked(
        [
            "kubectl",
            "set",
            "env",
            "-n",
            runtime_ns,
            "deployment/local-model-service",
            f"PROTO_LOCAL_MODEL_TYPE={args.local_model_type}",
            f"PROTO_LOCAL_RUNTIME_MODE={args.local_runtime_mode}",
        ]
    )
    progress("local-model-service env updated")
    run_checked(
        [
            "kubectl",
            "set",
            "env",
            "-n",
            runtime_ns,
            "deployment/macro-agent",
            f"PROTO_MACRO_RUNTIME_MODE={args.macro_runtime_mode}",
        ]
    )
    progress("macro-agent env updated")
    run_checked(
        [
            "kubectl",
            "patch",
            "-n",
            runtime_ns,
            "daemonset/dual-path-agent",
            "--type=merge",
            "-p",
            json.dumps(
                {
                    "spec": {
                        "template": {
                            "spec": {
                                "affinity": {
                                    "nodeAffinity": {
                                        "requiredDuringSchedulingIgnoredDuringExecution": {
                                            "nodeSelectorTerms": [
                                                {
                                                    "matchExpressions": pod_affinity_expr,
                                                }
                                            ]
                                        }
                                    }
                                },
                                "containers": [
                                    {
                                        "name": "dual-path-agent",
                                        "image": current_image,
                                        "args": agent_args,
                                        "env": current_env,
                                        "resources": current_resources,
                                        "volumeMounts": current_volume_mounts,
                                    }
                                ]
                            }
                        }
                    }
                },
                ensure_ascii=True,
            ),
        ]
    )
    progress("dual-path-agent daemonset patched")
    delete_mismatched_runtime_pods(
        runtime_ns,
        "app=local-model-service",
        {
            "PROTO_LOCAL_MODEL_TYPE": args.local_model_type,
            "PROTO_LOCAL_RUNTIME_MODE": args.local_runtime_mode,
        },
    )
    delete_mismatched_runtime_pods(
        runtime_ns,
        "app=macro-agent",
        {
            "PROTO_MACRO_RUNTIME_MODE": args.macro_runtime_mode,
        },
    )
    wait_for_matching_runtime_pod(
        runtime_ns,
        "app=local-model-service",
        {
            "PROTO_LOCAL_MODEL_TYPE": args.local_model_type,
            "PROTO_LOCAL_RUNTIME_MODE": args.local_runtime_mode,
        },
        timeout_s=rollout_timeout_s,
    )
    progress("local-model-service ready pod confirmed")
    wait_for_matching_runtime_pod(
        runtime_ns,
        "app=macro-agent",
        {
            "PROTO_MACRO_RUNTIME_MODE": args.macro_runtime_mode,
        },
        timeout_s=rollout_timeout_s,
    )
    progress("macro-agent ready pod confirmed")


def get_worker_nodes() -> set[str]:
    result = subprocess.run(
        ["kubectl", "get", "nodes", "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    items = json.loads(result.stdout or "{}").get("items", [])
    nodes: set[str] = set()
    for item in items:
        metadata = item.get("metadata", {})
        labels = metadata.get("labels", {})
        taints = item.get("spec", {}).get("taints", [])
        if labels.get("node-role.kubernetes.io/control-plane"):
            continue
        if any(taint.get("key") == "node-role.kubernetes.io/control-plane" for taint in taints):
            continue
        name = str(metadata.get("name", "")).strip()
        if name:
            nodes.add(name)
    return nodes


def get_worker_node_status() -> dict[str, dict[str, bool]]:
    result = subprocess.run(
        ["kubectl", "get", "nodes", "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    items = json.loads(result.stdout or "{}").get("items", [])
    status_map: dict[str, dict[str, bool]] = {}
    for item in items:
        metadata = item.get("metadata", {})
        labels = metadata.get("labels", {})
        taints = item.get("spec", {}).get("taints", [])
        if labels.get("node-role.kubernetes.io/control-plane"):
            continue
        if any(taint.get("key") == "node-role.kubernetes.io/control-plane" for taint in taints):
            continue
        name = str(metadata.get("name", "")).strip()
        if not name:
            continue
        conditions = {
            str(condition.get("type", "")).strip(): str(condition.get("status", "")).strip() == "True"
            for condition in item.get("status", {}).get("conditions", [])
        }
        status_map[name] = {
            "ready": conditions.get("Ready", False),
            "disk_pressure": conditions.get("DiskPressure", False),
            "memory_pressure": conditions.get("MemoryPressure", False),
            "pid_pressure": conditions.get("PIDPressure", False),
        }
    return status_map


def get_healthy_worker_nodes() -> set[str]:
    healthy: set[str] = set()
    for node_name, status in get_worker_node_status().items():
        if not status.get("ready", False):
            continue
        if status.get("disk_pressure", False):
            continue
        if status.get("memory_pressure", False):
            continue
        if status.get("pid_pressure", False):
            continue
        healthy.add(node_name)
    return healthy


def find_tetragon_target(namespace: str, label_selector: str) -> tuple[str, str]:
    result = subprocess.run(
        ["kubectl", "get", "pods", "-n", namespace, "-l", label_selector, "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    items = json.loads(result.stdout or "{}").get("items", [])
    worker_nodes = get_worker_nodes()
    for item in items:
        pod_name = str(item.get("metadata", {}).get("name", "")).strip()
        node_name = str(item.get("spec", {}).get("nodeName", "")).strip()
        if pod_name and node_name and node_name in worker_nodes:
            return pod_name, node_name

    fallback = subprocess.run(
        ["kubectl", "get", "pods", "-n", namespace, "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    items = json.loads(fallback.stdout or "{}").get("items", [])
    for item in items:
        name = item.get("metadata", {}).get("name", "")
        node_name = str(item.get("spec", {}).get("nodeName", "")).strip()
        if "tetragon" in name and node_name in worker_nodes:
            return name, node_name
    raise RuntimeError(f"no worker-node tetragon pod found in namespace {namespace}")


def find_tetragon_candidates(namespace: str, label_selector: str) -> list[tuple[str, str]]:
    result = subprocess.run(
        ["kubectl", "get", "pods", "-n", namespace, "-l", label_selector, "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    items = json.loads(result.stdout or "{}").get("items", [])
    worker_nodes = get_worker_nodes()
    candidates: list[tuple[str, str]] = []
    for item in items:
        pod_name = str(item.get("metadata", {}).get("name", "")).strip()
        node_name = str(item.get("spec", {}).get("nodeName", "")).strip()
        if pod_name and node_name and node_name in worker_nodes:
            candidates.append((pod_name, node_name))
    if candidates:
        return candidates

    fallback = subprocess.run(
        ["kubectl", "get", "pods", "-n", namespace, "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    items = json.loads(fallback.stdout or "{}").get("items", [])
    for item in items:
        name = str(item.get("metadata", {}).get("name", "")).strip()
        node_name = str(item.get("spec", {}).get("nodeName", "")).strip()
        if name and "tetragon" in name and node_name in worker_nodes:
            candidates.append((name, node_name))
    if not candidates:
        raise RuntimeError(f"no worker-node tetragon pod found in namespace {namespace}")
    return candidates


def get_worker_node_hosts() -> dict[str, str]:
    data = kubectl_json(["get", "nodes"])
    hosts: dict[str, str] = {}
    for item in data.get("items", []):
        metadata = item.get("metadata", {})
        name = str(metadata.get("name", "")).strip()
        if not name:
            continue
        labels = metadata.get("labels", {})
        taints = item.get("spec", {}).get("taints", [])
        if labels.get("node-role.kubernetes.io/control-plane"):
            continue
        if any(taint.get("key") == "node-role.kubernetes.io/control-plane" for taint in taints):
            continue
        for address in item.get("status", {}).get("addresses", []):
            if address.get("type") == "InternalIP":
                hosts[name] = str(address.get("address", "")).strip()
                break
    return hosts


def find_pod_node(namespace: str, pod_name: str) -> str:
    result = subprocess.run(
        ["kubectl", "get", "pod", pod_name, "-n", namespace, "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    data = json.loads(result.stdout or "{}")
    node_name = str(data.get("spec", {}).get("nodeName", "")).strip()
    if not node_name:
        raise RuntimeError(f"node name not found for pod {pod_name} in namespace {namespace}")
    return node_name


def run_tetragon_preflight(
    tetragon_namespace: str,
    workload_namespace: str,
    node_name: str,
    config_path: str | None = None,
) -> None:
    script_path = ROOT_DIR / "prototype" / "scripts" / "debug" / "check_tetragon_exec_visibility.py"
    if not script_path.exists():
        progress(
            "skipping legacy tetragon exec visibility preflight because "
            f"{script_path} is not present"
        )
        return
    command = [sys.executable, str(script_path), "--namespace", workload_namespace, "--node", node_name, "--keep-events", "3"]
    command.append("--skip-inline")
    if config_path:
        command.extend(["--config", config_path])
    result = subprocess.run(
        command,
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "tetragon exec visibility preflight failed for "
            f"{node_name}: {(result.stdout or '').strip()} {(result.stderr or '').strip()}".strip()
        )


def select_tetragon_target(
    tetragon_namespace: str,
    label_selector: str,
    workload_namespace: str,
    config_path: str | None = None,
    preferred_node: str | None = None,
) -> tuple[str, str]:
    last_error: str | None = None
    candidates = find_tetragon_candidates(tetragon_namespace, label_selector)
    healthy_nodes = get_healthy_worker_nodes()
    candidates = [item for item in candidates if item[1] in healthy_nodes]
    if preferred_node:
        if preferred_node not in healthy_nodes:
            raise RuntimeError(f"preferred worker node {preferred_node} is not healthy")
        preferred = [item for item in candidates if item[1] == preferred_node]
        if not preferred:
            raise RuntimeError(f"preferred worker node {preferred_node} has no tetragon pod")
        candidates = preferred
    if not candidates:
        raise RuntimeError("no healthy worker-node tetragon pod found")
    for pod_name, node_name in candidates:
        try:
            run_tetragon_preflight(tetragon_namespace, workload_namespace, node_name, config_path)
            return pod_name, node_name
        except RuntimeError as exc:
            last_error = str(exc)
            continue
    if last_error:
        raise RuntimeError(last_error)
    raise RuntimeError(f"no healthy worker-node tetragon pod found in namespace {tetragon_namespace}")


def clear_file(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("", encoding="utf-8")


def kubectl_json(args: list[str]) -> dict[str, Any]:
    result = subprocess.run(
        ["kubectl", *args, "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return json.loads(result.stdout or "{}")


def find_node_internal_ip(node_name: str) -> str:
    data = kubectl_json(["get", "node", node_name])
    for address in data.get("status", {}).get("addresses", []):
        if address.get("type") == "InternalIP":
            return str(address.get("address", "")).strip()
    raise RuntimeError(f"internal IP not found for node {node_name}")


def ssh_run(host: str, user: str, key_path: str, command: str) -> str:
    result = subprocess.run(
        [
            "ssh",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-i",
            key_path,
            f"{user}@{host}",
            command,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return result.stdout


def clear_remote_file(host: str, user: str, key_path: str, path: str) -> None:
    quoted_path = shlex.quote(path)
    ssh_run(
        host,
        user,
        key_path,
        (
            "sudo /bin/sh -lc "
            + shlex.quote(
                f"mkdir -p $(dirname {quoted_path}) && rm -f {quoted_path} && chown -R 65532:65532 $(dirname {quoted_path})"
            )
        ),
    )


def clear_remote_runtime_files(hosts: list[str], user: str, key_path: str, paths: list[str]) -> None:
    for host in hosts:
        for path in paths:
            clear_remote_file(host, user, key_path, path)


def clear_remote_runtime_data_root(hosts: list[str], user: str, key_path: str, data_root: str) -> None:
    quoted_root = shlex.quote(data_root)
    for host in hosts:
        ssh_run(
            host,
            user,
            key_path,
            (
                "sudo /bin/sh -lc "
                + shlex.quote(
                    f"mkdir -p {quoted_root} && find {quoted_root} -type f -delete && chown -R 65532:65532 {quoted_root} && find {quoted_root} -type d -empty >/dev/null 2>&1 || true"
                )
            ),
        )


def read_remote_jsonl(
    host: str,
    user: str,
    key_path: str,
    path: str,
    *,
    tail_lines: int | None = None,
    pod_name: str | None = None,
) -> list[dict[str, Any]]:
    try:
        quoted_path = shlex.quote(path)
        if tail_lines is not None and tail_lines > 0:
            base_command = f"test -f {quoted_path} && tail -n {int(tail_lines)} {quoted_path} || true"
        else:
            base_command = f"test -f {quoted_path} && cat {quoted_path} || true"
        if pod_name:
            quoted_fragment = shlex.quote(pod_name)
            remote_command = (
                "sudo /bin/sh -lc "
                + shlex.quote(f"{base_command} | grep -F {quoted_fragment} || true")
            )
        else:
            remote_command = "sudo /bin/sh -lc " + shlex.quote(base_command)
        output = ssh_run(host, user, key_path, remote_command)
    except subprocess.CalledProcessError:
        return []
    records: list[dict[str, Any]] = []
    for line in output.splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            records.append(json.loads(text))
        except json.JSONDecodeError:
            continue
    return records


def find_runtime_pod(namespace: str, label_selector: str) -> str:
    data = kubectl_json(["get", "pods", "-n", namespace, "-l", label_selector])
    items = data.get("items", [])
    if not items:
        raise RuntimeError(f"no pod found for selector {label_selector} in namespace {namespace}")
    for item in items:
        if item.get("status", {}).get("phase") == "Running":
            return str(item.get("metadata", {}).get("name", "")).strip()
    return str(items[0].get("metadata", {}).get("name", "")).strip()


def wait_for_dual_path_agent_ready(
    namespace: str,
    node_name: str,
    *,
    pod_prefix: str | None = None,
    timeout_s: float = 120.0,
) -> str:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        data = kubectl_json(["get", "pods", "-n", namespace, "-l", "app=dual-path-agent"])
        for item in data.get("items", []):
            spec = item.get("spec", {})
            status = item.get("status", {})
            metadata = item.get("metadata", {})
            if str(spec.get("nodeName", "")).strip() != node_name:
                continue
            if status.get("phase") != "Running":
                continue
            name = str(metadata.get("name", "")).strip()
            containers = spec.get("containers", [])
            if not containers:
                continue
            args = [str(value) for value in containers[0].get("args", [])]
            if pod_prefix and f"-include-pod-prefix={pod_prefix}" not in args:
                continue
            conditions = {str(cond.get("type", "")): str(cond.get("status", "")) for cond in status.get("conditions", [])}
            if conditions.get("Ready") != "True":
                continue
            return name
        time.sleep(1)
    raise TimeoutError(f"dual-path-agent did not become ready on node {node_name}")


def clear_pod_file(namespace: str, pod_name: str, path: str) -> None:
    subprocess.run(
        ["kubectl", "exec", "-n", namespace, pod_name, "--", "/bin/sh", "-c", f"mkdir -p $(dirname {path}) && : > {path}"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )


def _exec_pod_cat(
    namespace: str,
    pod_name: str,
    path: str,
    *,
    label_selector: str | None = None,
) -> str:
    shell_command = f"test -f {path} && cat {path} || true"
    pod_candidates: list[str] = [pod_name]
    if label_selector:
        try:
            refreshed_pod = find_runtime_pod(namespace, label_selector)
            if refreshed_pod and refreshed_pod not in pod_candidates:
                pod_candidates.append(refreshed_pod)
        except subprocess.CalledProcessError:
            pass

    last_error: Exception | None = None
    for candidate in pod_candidates:
        try:
            result = subprocess.run(
                ["kubectl", "exec", "-n", namespace, candidate, "--", "/bin/sh", "-c", shell_command],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            return result.stdout
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            last_error = exc
            continue

    if last_error is not None:
        print(
            f"[WARN] failed to read pod file via kubectl exec: ns={namespace} pod={pod_name} "
            f"path={path} selector={label_selector!r} error={last_error}",
            file=sys.stderr,
        )
    return ""


def read_pod_jsonl(
    namespace: str,
    pod_name: str,
    path: str,
    *,
    label_selector: str | None = None,
) -> list[dict[str, Any]]:
    stdout = _exec_pod_cat(namespace, pod_name, path, label_selector=label_selector)
    records: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            records.append(json.loads(text))
        except json.JSONDecodeError:
            continue
    return records


def read_pod_text(
    namespace: str,
    pod_name: str,
    path: str,
    *,
    label_selector: str | None = None,
) -> str:
    return _exec_pod_cat(namespace, pod_name, path, label_selector=label_selector)


def record_timestamp_s(row: dict[str, Any]) -> float:
    value = row.get("timestamp")
    if value not in (None, ""):
        try:
            return float(value)
        except (TypeError, ValueError):
            pass
    timestamps_ms = row.get("timestamps_ms", [])
    if isinstance(timestamps_ms, list) and timestamps_ms:
        try:
            return float(timestamps_ms[-1]) / 1000.0
        except (TypeError, ValueError):
            return 0.0
    return 0.0


def export_macro_graph_artifacts(
    namespace: str,
    pod_name: str,
    macro_records: list[dict[str, Any]],
    export_dir: Path,
    *,
    label_selector: str | None = None,
) -> list[str]:
    export_dir.mkdir(parents=True, exist_ok=True)
    exported_paths: list[str] = []
    for index, record in enumerate(macro_records, start=1):
        graph_path = str(record.get("graph_path", "")).strip()
        if not graph_path:
            continue
        graph_text = read_pod_text(namespace, pod_name, graph_path, label_selector=label_selector)
        text = graph_text.strip()
        if not text:
            continue
        timestamp = int(float(record.get("timestamp", 0.0) or 0.0))
        safe_name = f"{timestamp}_{record.get('namespace','default')}_{record.get('pod_name','unknown')}_{index}.json"
        target_path = export_dir / safe_name.replace("/", "_")
        target_path.write_text(text, encoding="utf-8")
        exported_paths.append(str(target_path))
    return exported_paths


def export_replay_payloads_from_windows(
    window_records: list[dict[str, Any]],
    evaluation_started_at: float,
    export_dir: Path,
    *,
    scenario_id: str,
    label: str,
    family: str,
    subfamily: str,
    benchmark_block: str,
    namespace: str,
    pod_name: str,
    container_id: str,
) -> list[str]:
    export_dir.mkdir(parents=True, exist_ok=True)
    exported_paths: list[str] = []
    for index, row in enumerate(window_records, start=1):
        row_timestamp = record_timestamp_s(row)
        if row_timestamp < evaluation_started_at:
            continue
        if not bool(row.get("local_anomaly", False)):
            continue
        payload = {
            "pod_name": pod_name,
            "namespace": namespace,
            "container_id": container_id,
            "binary": row.get("binary", ""),
            "score": float(row.get("local_score", 0.0) or 0.0),
            "local_reason_tags": list(row.get("local_reason_tags", []) or []),
            "local_commands": list(row.get("commands", []) or []),
            "commands": list(row.get("commands", []) or []),
            "exe_path": str(row.get("exe_path", "") or ""),
            "cwd": str(row.get("cwd", "") or ""),
            "exe_inode": str(row.get("exe_inode", "") or ""),
            "parent_exe": str(row.get("parent_exe", "") or ""),
            "parent_exe_path": str(row.get("parent_exe_path", "") or row.get("parent_exe", "") or ""),
            "file_targets": list(row.get("file_target_templates", []) or []),
            "network_targets": list(row.get("network_target_templates", []) or []),
            "file_target_templates": list(row.get("file_target_templates", []) or []),
            "network_target_templates": list(row.get("network_target_templates", []) or []),
            "timestamp": row_timestamp,
            "trigger": "live_replay_local_anomalous_window",
        }
        artifact = {
            "source": "live_local_window",
            "scenario_id": scenario_id,
            "label": label,
            "family": family,
            "subfamily": subfamily,
            "benchmark_block": benchmark_block,
            "payload": payload,
        }
        timestamp = int(row_timestamp)
        safe_name = f"{timestamp}_{namespace}_{pod_name}_{index}.json"
        target_path = export_dir / safe_name.replace("/", "_")
        target_path.write_text(json.dumps(artifact, ensure_ascii=False, indent=2), encoding="utf-8")
        exported_paths.append(str(target_path))
    return exported_paths


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if not text:
            continue
        records.append(json.loads(text))
    return records


def find_warmup_pod(namespace: str, node_name: str | None = None) -> str:
    result = subprocess.run(
        ["kubectl", "get", "pods", "-n", namespace, "-o", "json"],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    items = json.loads(result.stdout or "{}").get("items", [])
    preferred_prefixes = (
        "recommendationservice-",
        "frontend-",
        "checkoutservice-",
        "productcatalogservice-",
        "shippingservice-",
        "currencyservice-",
    )
    candidates: list[str] = []
    for item in items:
        metadata = item.get("metadata", {})
        spec = item.get("spec", {})
        status = item.get("status", {})
        pod_name = str(metadata.get("name", "")).strip()
        phase = str(status.get("phase", "")).strip()
        pod_node = str(spec.get("nodeName", "")).strip()
        if not pod_name or phase != "Running":
            continue
        if node_name and pod_node != node_name:
            continue
        candidates.append(pod_name)
    for prefix in preferred_prefixes:
        for pod_name in candidates:
            if pod_name.startswith(prefix):
                return pod_name
    if candidates:
        return sorted(candidates)[0]
    raise RuntimeError(f"no running warm-up pod found in namespace {namespace} on node {node_name or '<any>'}")


def prepare_incluster_warmup_pod(namespace: str, pod_name: str, node_name: str) -> str:
    create_temp_pod(namespace, pod_name, node_name=node_name)
    return pod_name


def wait_for_agent_warmup(
    namespace: str,
    warmup_pod: str,
    windows_path: Path,
    timeout_s: float = 30.0,
) -> None:
    started_at = time.time()
    warmup_command = (
        "ls /etc >/dev/null 2>&1 || true; "
        "sleep 1; "
        "cat /etc/hostname >/dev/null 2>&1 || true; "
        "sleep 1; "
        "find /tmp -maxdepth 1 >/dev/null 2>&1 || true; "
        "sleep 1; "
        "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true"
    )
    deadline = started_at + timeout_s
    next_injection_at = started_at
    while time.time() < deadline:
        now = time.time()
        if now >= next_injection_at:
            _ = subprocess.run(
                [
                    "kubectl",
                    "exec",
                    "-n",
                    namespace,
                    warmup_pod,
                    "--",
                    "/bin/sh",
                    "-c",
                    warmup_command,
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=20,
            )
            next_injection_at = now + 4.0
        if any(row.get("pod_name") == warmup_pod for row in read_jsonl(windows_path)):
            return
        time.sleep(1)
    raise TimeoutError(f"agent warm-up did not produce a window for pod {warmup_pod}")


def wait_for_agent_warmup_remote(
    namespace: str,
    warmup_pod: str,
    node_host: str,
    ssh_user: str,
    ssh_key: str,
    windows_path: str,
    timeout_s: float = 30.0,
) -> None:
    started_at = time.time()
    warmup_command = (
        "ls /etc >/dev/null 2>&1 || true; "
        "sleep 1; "
        "cat /etc/hostname >/dev/null 2>&1 || true; "
        "sleep 1; "
        "find /tmp -maxdepth 1 >/dev/null 2>&1 || true; "
        "sleep 1; "
        "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true"
    )
    deadline = started_at + timeout_s
    next_injection_at = started_at
    while time.time() < deadline:
        now = time.time()
        if now >= next_injection_at:
            subprocess.run(
                ["kubectl", "exec", "-n", namespace, warmup_pod, "--", "/bin/sh", "-c", warmup_command],
                check=False,
                capture_output=True,
                text=True,
                timeout=20,
            )
            next_injection_at = now + 4.0
        if read_remote_jsonl(
            node_host,
            ssh_user,
            ssh_key,
            windows_path,
            tail_lines=400,
            pod_name=warmup_pod,
        ):
            return
        time.sleep(1)
    raise TimeoutError(f"in-cluster agent warm-up did not produce a window for pod {warmup_pod}")


def metric_summary(
    records: list[dict[str, Any]],
    alert_key: str,
    latency_key: str,
    *,
    action_key: str | None = None,
    positive_actions: set[str] | None = None,
) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    latencies = []
    for record in records:
        expected_attack = record["label"] == "suspicious"
        observed = bool(record.get(alert_key, False))
        if action_key and positive_actions:
            observed = observed or str(record.get(action_key, "")).strip() in positive_actions
        latencies.append(float(record.get(latency_key, 0.0)))
        if expected_attack and observed:
            tp += 1
        elif expected_attack and not observed:
            fn += 1
        elif not expected_attack and observed:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    avg_latency = statistics.mean(latencies) if latencies else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "avg_detection_latency_s": round(avg_latency, 3),
    }


def metrics_by_dimension(
    records: list[dict[str, Any]],
    grouping_key: str,
    alert_key: str,
    latency_key: str,
    *,
    action_key: str | None = None,
    positive_actions: set[str] | None = None,
) -> dict[str, dict[str, Any]]:
    families = sorted({str(record.get(grouping_key, "unknown")) for record in records})
    return {
        family: metric_summary(
            [record for record in records if str(record.get(grouping_key, "unknown")) == family],
            alert_key,
            latency_key,
            action_key=action_key,
            positive_actions=positive_actions,
        )
        for family in families
    }


def terminate_process(process: subprocess.Popen | None) -> None:
    if process is None:
        return
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()


def main() -> int:
    parser = argparse.ArgumentParser(description="Shared live comparison: Falco vs local vs local+macro")
    parser.add_argument("--config", default=None)
    parser.add_argument("--namespace", default="default")
    parser.add_argument("--pod-prefix", default="live-compare")
    parser.add_argument(
        "--capture-scope",
        choices=["scenario-only", "namespace-wide"],
        default="scenario-only",
        help="Telemetry capture scope for the agent: only current scenario pods or the whole workload namespace",
    )
    parser.add_argument("--falco-namespace", default="default")
    parser.add_argument("--falco-label", default="app.kubernetes.io/name=falco")
    parser.add_argument("--falco-container", default="falco")
    parser.add_argument("--tetragon-namespace", default="kube-system")
    parser.add_argument("--tetragon-label", default="app.kubernetes.io/name=tetragon")
    parser.add_argument("--tetragon-port", type=int, default=54321)
    parser.add_argument("--detection-window", type=float, default=8.0)
    parser.add_argument("--output", default=None)
    parser.add_argument(
        "--local-model-type",
        default="syscall2vec_1dcnn_deepsvdd",
        choices=["syscall2vec_1dcnn_deepsvdd"],
        help="Local inference model type for the live run",
    )
    parser.add_argument(
        "--local-runtime-mode",
        default="local",
        choices=["local"],
        help="Local inference runtime mode for the live run",
    )
    parser.add_argument(
        "--macro-runtime-mode",
        choices=["macro-context-only", "macro-graph-only", "macro-graph-fusion"],
        default="macro-context-only",
        help="Macro runtime mode: canonical context-aware macro, graph-only macro, or graph-fusion macro",
    )
    parser.add_argument("--shuffle-scenarios", action="store_true", help="Shuffle live scenarios before execution")
    parser.add_argument("--seed", type=int, default=None, help="Random seed for scenario shuffling")
    parser.add_argument(
        "--benchmark-block",
        action="append",
        default=[],
        help="Restrict execution to one or more benchmark blocks (repeatable)",
    )
    parser.add_argument(
        "--scenario-id",
        action="append",
        default=[],
        help="Restrict execution to one or more scenario ids (repeatable)",
    )
    parser.add_argument("--incluster-runtime", action="store_true")
    parser.add_argument("--incluster-runtime-namespace", default="prototype-runtime")
    parser.add_argument("--incluster-ssh-user", default="ansible")
    parser.add_argument("--incluster-ssh-key", default=str(ROOT_DIR / "prototype" / ".ssh" / "id_ansible"))
    parser.add_argument("--incluster-agent-data-root", default="/var/lib/thesis-runtime/raw")
    parser.add_argument("--incluster-macro-decisions-path", default="/app/prototype/artifacts/raw/macro_decisions.jsonl")
    parser.add_argument("--preferred-node", default=None, help="Prefer a specific worker node for temp pods and Tetragon preflight")
    parser.add_argument(
        "--clock-skew-tolerance-s",
        type=float,
        default=5.0,
        help="Allow limited controller/node timestamp skew when filtering runtime records",
    )
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    output_path = Path(args.output) if args.output else dirs["reports_dir"] / "live_shared_comparison.json"
    raw_dir = dirs["raw_results_dir"]
    logs_dir = dirs["logs_dir"]
    replay_export_dir = raw_dir / "replay_graph_runs" / output_path.stem
    telemetry_path = raw_dir / "telemetry_accounting.jsonl"
    windows_path = raw_dir / "local_inference_windows.jsonl"
    macro_path = raw_dir / "macro_decisions.jsonl"
    live_windows_export_path = raw_dir / "live_local_eval.jsonl"
    clear_file(live_windows_export_path)
    started_at_dt = datetime.now(timezone.utc)
    started_at_ts = time.time()
    run_suffix = format(int(started_at_ts), "x")[-6:]

    local_proc = macro_proc = agent_proc = pf_proc = None
    incluster_warmup_pod: str | None = None
    monitor = FalcoMonitor(namespace=args.falco_namespace, pod_label=args.falco_label, container=args.falco_container)

    try:
        if args.incluster_runtime:
            all_worker_hosts = sorted(get_worker_node_hosts().values())
            progress(f"clearing remote runtime data root on hosts={all_worker_hosts}")
            clear_remote_runtime_data_root(
                all_worker_hosts,
                args.incluster_ssh_user,
                args.incluster_ssh_key,
                args.incluster_agent_data_root,
            )
            time.sleep(2)
        tetragon_pod, workload_node = select_tetragon_target(
            args.tetragon_namespace,
            args.tetragon_label,
            args.namespace,
            args.config,
            args.preferred_node,
        )
        progress(f"selected tetragon pod={tetragon_pod} workload_node={workload_node}")
        if args.incluster_runtime:
            progress("starting in-cluster reconcile")
            reconcile_incluster_runtime(args)
            progress("finished in-cluster reconcile")
            agent_pod = wait_for_dual_path_agent_ready(
                args.incluster_runtime_namespace,
                workload_node,
                pod_prefix=args.pod_prefix if args.capture_scope == "scenario-only" else None,
            )
            progress(f"dual-path-agent ready pod confirmed: {agent_pod}")
            workload_node_host = find_node_internal_ip(workload_node)
            remote_windows_path = f"{args.incluster_agent_data_root}/local_inference_windows.jsonl"
            remote_telemetry_path = f"{args.incluster_agent_data_root}/telemetry_accounting.jsonl"
            healthy_hosts = [
                host
                for node_name, host in get_worker_node_hosts().items()
                if node_name in get_healthy_worker_nodes()
            ]
            progress(f"clearing remote runtime files on hosts={healthy_hosts}")
            clear_remote_runtime_files(
                healthy_hosts,
                args.incluster_ssh_user,
                args.incluster_ssh_key,
                [remote_windows_path, remote_telemetry_path],
            )
            macro_pod = find_runtime_pod(args.incluster_runtime_namespace, "app=macro-agent")
            clear_pod_file(args.incluster_runtime_namespace, macro_pod, args.incluster_macro_decisions_path)
            progress(f"remote runtime files cleared; macro pod={macro_pod}")
            incluster_warmup_pod = prepare_incluster_warmup_pod(
                args.namespace,
                f"{args.pod_prefix}-warmup-{int(time.time())}",
                workload_node,
            )
            wait_for_agent_warmup_remote(
                args.namespace,
                incluster_warmup_pod,
                workload_node_host,
                args.incluster_ssh_user,
                args.incluster_ssh_key,
                remote_windows_path,
            )
            progress(f"in-cluster warmup produced a local window for pod={incluster_warmup_pod}")
            clear_remote_runtime_files(
                healthy_hosts,
                args.incluster_ssh_user,
                args.incluster_ssh_key,
                [remote_windows_path, remote_telemetry_path],
            )
            clear_pod_file(args.incluster_runtime_namespace, macro_pod, args.incluster_macro_decisions_path)
            progress("remote runtime files re-cleared after warmup")
        else:
            warmup_pod = find_warmup_pod(args.namespace, node_name=workload_node)
            clear_file(telemetry_path)
            clear_file(windows_path)
            clear_file(macro_path)
            cleanup_stale_processes()
            cleanup_listener(8010)
            cleanup_listener(8005)
            cleanup_listener(args.tetragon_port)

            pf_log_path = logs_dir / "live_compare_tetragon_pf.log"
            pf_proc = start_tetragon_port_forward(
                args.tetragon_namespace,
                tetragon_pod,
                args.tetragon_port,
                pf_log_path,
            )
            time.sleep(4)

            local_env = {
                **os.environ,
                "PROTO_LOCAL_MODEL_TYPE": args.local_model_type,
                "PROTO_LOCAL_RUNTIME_MODE": args.local_runtime_mode,
            }
            if args.config:
                local_env["PROTO_CONFIG"] = str(Path(args.config))
            local_proc = run_command(
                [sys.executable, "-m", "prototype.src.proposed_bpf.local_model_service.app"],
                logs_dir / "live_compare_local.log",
                env=local_env,
            )
            wait_http("http://127.0.0.1:8010/health", timeout_s=30.0)

            macro_proc = run_command(
                [sys.executable, "-m", "prototype.src.proposed_bpf.macro_agent.gat_trigger"],
                logs_dir / "live_compare_macro.log",
                env={**os.environ, "PROTO_MACRO_RUNTIME_MODE": args.macro_runtime_mode},
            )
            time.sleep(6)

            agent_bin = os.environ.get("PROTO_AGENT_BIN", str(ROOT_DIR / "prototype" / "bin" / "agent_linux_amd64"))
            agent_proc = run_command(
                [
                    agent_bin,
                    "-tetragon-address",
                    f"127.0.0.1:{args.tetragon_port}",
                    "-aggregation",
                    "2s",
                    "-include-namespace",
                    args.namespace,
                    "-include-pod-prefix",
                    f"{args.pod_prefix},{warmup_pod}",
                    "-disable-rolling-whitelist=true",
                    "-local-inference",
                    "http://127.0.0.1:8010/predict",
                    "-macro-agent",
                    macro_trigger_url(config),
                    "-telemetry-log",
                    str(telemetry_path),
                    "-window-log",
                    str(windows_path),
                ],
                logs_dir / "live_compare_agent.log",
            )
            time.sleep(5)

            wait_for_agent_warmup(
                args.namespace,
                warmup_pod,
                windows_path,
                timeout_s=max(20.0, args.detection_window + 8.0),
            )

        scenario_defs = build_scenarios()
        selected_blocks = {value.strip() for value in args.benchmark_block if value.strip()}
        selected_ids = {value.strip() for value in args.scenario_id if value.strip()}
        if selected_blocks:
            scenario_defs = [
                scenario for scenario in scenario_defs if str(scenario.get("benchmark_block", "general")) in selected_blocks
            ]
        if selected_ids:
            scenario_defs = [scenario for scenario in scenario_defs if str(scenario.get("scenario_id")) in selected_ids]
        if not scenario_defs:
            raise SystemExit("No scenarios matched the requested filters")
        scenario_seed = args.seed
        if args.shuffle_scenarios:
            if scenario_seed is None:
                scenario_seed = time.time_ns() % (2**31)
            rng = random.Random(scenario_seed)
            rng.shuffle(scenario_defs)

        records: list[dict[str, Any]] = []
        total_scenarios = len(scenario_defs)
        for index, scenario in enumerate(scenario_defs, start=1):
            if not args.incluster_runtime:
                pf_proc = ensure_tetragon_port_forward(
                    pf_proc,
                    args.tetragon_namespace,
                    tetragon_pod,
                    args.tetragon_port,
                    pf_log_path,
                )
                time.sleep(1)
            scenario_id = str(scenario["scenario_id"])
            label = str(scenario["label"])
            family = str(scenario.get("family", "unknown"))
            subfamily = str(scenario.get("subfamily", "unknown"))
            benchmark_block = str(scenario.get("benchmark_block", "general"))
            scenario_detection_window = float(scenario.get("detection_window", args.detection_window))
            scenario_namespace = str(scenario.get("namespace", args.namespace))
            pod_name = f"{args.pod_prefix}-{run_suffix}-{index}"
            progress(
                "scenario_progress "
                f"phase=start index={index} total={total_scenarios} scenario_id={scenario_id} "
                f"label={label} block={benchmark_block} namespace={scenario_namespace} pod={pod_name}"
            )
            try:
                create_temp_pod(
                    scenario_namespace,
                    pod_name,
                    node_name=workload_node,
                    pod_labels=scenario.get("pod_labels"),
                    pod_annotations=scenario.get("pod_annotations"),
                    host_network=bool(scenario.get("host_network", False)),
                    service_account=scenario.get("service_account"),
                )
                container_id = get_pod_container_id(scenario_namespace, pod_name)
                execution = execute_scenario(scenario_namespace, pod_name, scenario)
                started_at = float(execution["started_at"])
                evaluation_started_at = float(execution["evaluation_started_at"])
                execution_result = str(execution["execution_result"])
                phase_events = list(execution.get("phase_events", []))
                time.sleep(scenario_detection_window)

                falco_alerts = [
                    alert
                    for alert in monitor.query_alerts_since(evaluation_started_at)
                    if alert_matches_workload(alert, scenario_namespace, pod_name, container_id)
                ]
                record_floor_ts = max(0.0, started_at - max(0.0, float(args.clock_skew_tolerance_s)))
                if args.incluster_runtime:
                    macro_pod = find_runtime_pod(args.incluster_runtime_namespace, "app=macro-agent")
                    window_records = [
                        row
                        for row in read_remote_jsonl(
                            workload_node_host,
                            args.incluster_ssh_user,
                            args.incluster_ssh_key,
                            remote_windows_path,
                            tail_lines=12000,
                            pod_name=pod_name,
                        )
                        if record_timestamp_s(row) >= record_floor_ts
                    ]
                    macro_records = [
                        row
                        for row in read_pod_jsonl(
                            args.incluster_runtime_namespace,
                            macro_pod,
                            args.incluster_macro_decisions_path,
                            label_selector="app=macro-agent",
                        )
                        if row.get("pod_name") == pod_name
                        and float(row.get("timestamp", 0.0) or 0.0) >= record_floor_ts
                    ]
                    legacy_exported_graph_paths = export_macro_graph_artifacts(
                        args.incluster_runtime_namespace,
                        macro_pod,
                        macro_records,
                        replay_export_dir,
                        label_selector="app=macro-agent",
                    )
                else:
                    window_records = [
                        row
                        for row in read_jsonl(windows_path)
                        if row.get("pod_name") == pod_name and record_timestamp_s(row) >= record_floor_ts
                    ]
                    macro_records = [
                        row
                        for row in read_jsonl(macro_path)
                        if row.get("pod_name") == pod_name and float(row.get("timestamp", 0.0) or 0.0) >= record_floor_ts
                    ]
                    legacy_exported_graph_paths = []

                exported_graph_paths = export_replay_payloads_from_windows(
                    window_records,
                    evaluation_started_at,
                    replay_export_dir,
                    scenario_id=scenario_id,
                    label=label,
                    family=family,
                    subfamily=subfamily,
                    benchmark_block=benchmark_block,
                    namespace=scenario_namespace,
                    pod_name=pod_name,
                    container_id=container_id[:12],
                )

                for row in window_records:
                    append_jsonl(
                        live_windows_export_path,
                        {
                            "scenario_id": scenario_id,
                            "label": label,
                            "family": family,
                            "subfamily": subfamily,
                            "benchmark_block": benchmark_block,
                            "namespace": scenario_namespace,
                            "pod_name": pod_name,
                            "container_id": container_id[:12],
                            "service_role": str(scenario.get("service_role", "")),
                            "source": "live_shared_comparison",
                            "binary": row.get("binary"),
                            "binaries": row.get("binaries", []),
                            "commands": row.get("commands", []),
                            "exe_path": row.get("exe_path", ""),
                            "cwd": row.get("cwd", ""),
                            "exe_inode": row.get("exe_inode", ""),
                            "parent_exe": row.get("parent_exe", ""),
                            "parent_exe_path": row.get("parent_exe_path", "") or row.get("parent_exe", ""),
                            "file_target_templates": row.get("file_target_templates", []),
                            "network_target_templates": row.get("network_target_templates", []),
                            "syscall_ids": row.get("syscall_ids", []),
                            "timestamp": record_timestamp_s(row),
                            "timestamps_ms": row.get("timestamps_ms", []),
                            "local_score": row.get("local_score", 0.0),
                            "local_svdd_score": row.get("local_svdd_score", 0.0),
                            "local_anomaly_score": row.get("local_anomaly_score", 0.0),
                            "local_risk_band": row.get("local_risk_band", ""),
                            "local_reason_tags": row.get("local_reason_tags", []),
                            "local_anomaly": row.get("local_anomaly", False),
                            "local_runtime_mode": row.get("local_runtime_mode", ""),
                            "typed_target_observed": row.get("typed_target_observed", False),
                        },
                    )

                local_alert = any(
                    bool(row.get("local_anomaly", False)) and record_timestamp_s(row) >= evaluation_started_at
                    for row in window_records
                )
                local_latency = scenario_detection_window
                local_runtime_modes = sorted(
                    {
                        str(row.get("local_runtime_mode", "")).strip()
                        for row in window_records
                        if str(row.get("local_runtime_mode", "")).strip()
                    }
                )
                local_risk_bands = sorted(
                    {
                        str(row.get("local_risk_band", "")).strip()
                        for row in window_records
                        if str(row.get("local_risk_band", "")).strip()
                    }
                )
                for row in window_records:
                    row_timestamp = record_timestamp_s(row)
                    if bool(row.get("local_anomaly", False)) and row_timestamp >= evaluation_started_at:
                        local_latency = max(0.0, row_timestamp - evaluation_started_at)
                        break

                dual_path_alert = any(
                    row.get("action") == "ISOLATE" and float(row.get("timestamp", 0)) >= evaluation_started_at
                    for row in macro_records
                )
                dual_path_detected = any(
                    row.get("action") in {"ISOLATE", "ESCALATE"} and float(row.get("timestamp", 0)) >= evaluation_started_at
                    for row in macro_records
                )
                dual_path_latency = scenario_detection_window
                dual_path_detected_latency = scenario_detection_window
                dual_path_action = next((row.get("action") for row in macro_records if row.get("action") == "ISOLATE"), None)
                if dual_path_action is None:
                    dual_path_action = next((row.get("action") for row in macro_records if row.get("action") != "ALLOW"), None)
                for row in macro_records:
                    if row.get("action") == "ISOLATE" and float(row.get("timestamp", 0)) >= evaluation_started_at:
                        dual_path_latency = max(0.0, float(row.get("timestamp", 0)) - evaluation_started_at)
                        break
                for row in macro_records:
                    if row.get("action") in {"ISOLATE", "ESCALATE"} and float(row.get("timestamp", 0)) >= evaluation_started_at:
                        dual_path_detected_latency = max(0.0, float(row.get("timestamp", 0)) - evaluation_started_at)
                        break

                falco_latency = (
                    falco_alerts[0]["timestamp"] - evaluation_started_at if falco_alerts else scenario_detection_window
                )
                max_local_score = max((float(row.get("local_score", 0.0)) for row in window_records), default=0.0)
                max_local_svdd_score = max((float(row.get("local_svdd_score", 0.0)) for row in window_records), default=0.0)
                local_windows_after_eval = [
                    row for row in window_records if record_timestamp_s(row) >= evaluation_started_at
                ]
                anomalous_windows_after_eval = [
                    row for row in local_windows_after_eval if bool(row.get("local_anomaly", False))
                ]
                attack_phase_failures = [
                    event.get("name")
                    for event in phase_events
                    if event.get("role") == "attack" and "__STEP_FAIL__" in str(event.get("output", ""))
                ]
                scenario_valid = True
                scenario_invalid_reasons: list[str] = []
                if label == "suspicious":
                    if attack_phase_failures:
                        scenario_valid = False
                        scenario_invalid_reasons.append("attack_step_failed")
                    if not local_windows_after_eval:
                        scenario_valid = False
                        scenario_invalid_reasons.append("no_local_window_after_attack")
                    elif not anomalous_windows_after_eval:
                        scenario_valid = False
                        scenario_invalid_reasons.append("no_anomalous_local_window_after_attack")
                    if not macro_records:
                        scenario_valid = False
                        scenario_invalid_reasons.append("no_macro_decision")
                    if not exported_graph_paths:
                        scenario_valid = False
                        scenario_invalid_reasons.append("no_replay_graph_artifact")

                records.append(
                    {
                        "scenario_id": scenario_id,
                        "label": label,
                        "family": family,
                        "subfamily": subfamily,
                        "difficulty": str(scenario.get("difficulty", "")),
                        "benchmark_block": benchmark_block,
                        "namespace": scenario_namespace,
                        "pod_name": pod_name,
                        "workload_node": workload_node,
                        "workload_node_host": workload_node_host if args.incluster_runtime else None,
                        "container_id": container_id[:12],
                        "started_at": round(started_at, 3),
                        "attack_offset_s": round(max(0.0, evaluation_started_at - started_at), 3),
                        "evaluation_started_at": round(evaluation_started_at, 3),
                        "scenario_detection_window_s": round(scenario_detection_window, 3),
                        "execution_result": execution_result,
                        "phase_events": phase_events,
                        "falco_alert": bool(falco_alerts),
                        "falco_detection_latency_s": round(falco_latency, 3),
                        "falco_alert_count": len(falco_alerts),
                        "local_alert": local_alert,
                        "local_detection_latency_s": round(local_latency, 3),
                        "local_window_count": len(window_records),
                        "local_max_score": round(max_local_score, 4),
                        "local_max_svdd_score": round(max_local_svdd_score, 4),
                        "local_runtime_modes": local_runtime_modes,
                        "local_risk_bands": local_risk_bands,
                        "local_windows_after_eval_count": len(local_windows_after_eval),
                        "local_anomalous_windows_after_eval_count": len(anomalous_windows_after_eval),
                        "dual_path_alert": dual_path_alert,
                        "dual_path_detected": dual_path_detected,
                        "dual_path_detection_latency_s": round(dual_path_latency, 3),
                        "dual_path_detected_latency_s": round(dual_path_detected_latency, 3),
                        "dual_path_action": dual_path_action,
                        "dual_path_decision_count": len(macro_records),
                        "scenario_valid": scenario_valid,
                        "scenario_invalid_reasons": scenario_invalid_reasons,
                        "attack_phase_failures": attack_phase_failures,
                        "legacy_replay_graph_paths": legacy_exported_graph_paths,
                        "legacy_replay_graph_path_count": len(legacy_exported_graph_paths),
                        "replay_graph_paths": exported_graph_paths,
                        "replay_graph_path_count": len(exported_graph_paths),
                        "falco_alerts": falco_alerts[:3],
                        "macro_records": macro_records[:3],
                    }
                )
                progress(
                    "scenario_progress "
                    f"phase=done index={index} total={total_scenarios} scenario_id={scenario_id} "
                    f"label={label} local_alert={int(local_alert)} dual_path_detected={int(dual_path_detected)} "
                    f"dual_path_action={dual_path_action or 'ALLOW'} scenario_valid={int(scenario_valid)} "
                    f"local_windows={len(window_records)} macro_decisions={len(macro_records)} "
                    f"replay_graphs={len(exported_graph_paths)}"
                )
            finally:
                delete_temp_pod(scenario_namespace, pod_name)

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
            "shuffle_scenarios": args.shuffle_scenarios,
            "seed": scenario_seed,
            "started_at": started_at_dt.isoformat(),
            "finished_at": finished_at_dt.isoformat(),
            "duration_s": round(max(0.0, finished_at_ts - started_at_ts), 3),
            "run_suffix": run_suffix,
            "clock_skew_tolerance_s": args.clock_skew_tolerance_s,
            "scenario_order": [str(scenario["scenario_id"]) for scenario in scenario_defs],
            "live_local_export": str(live_windows_export_path),
            "replay_graph_export_dir": str(replay_export_dir),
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
            "by_family": {
                "falco": metrics_by_dimension(records, "family", "falco_alert", "falco_detection_latency_s"),
                "local_fast_path": metrics_by_dimension(records, "family", "local_alert", "local_detection_latency_s"),
                "dual_path": metrics_by_dimension(records, "family", "dual_path_alert", "dual_path_detection_latency_s"),
                "dual_path_detection": metrics_by_dimension(
                    records,
                    "family",
                    "dual_path_detected",
                    "dual_path_detected_latency_s",
                    action_key="dual_path_action",
                    positive_actions={"ISOLATE", "ESCALATE"},
                ),
            },
            "by_subfamily": {
                "falco": metrics_by_dimension(records, "subfamily", "falco_alert", "falco_detection_latency_s"),
                "local_fast_path": metrics_by_dimension(records, "subfamily", "local_alert", "local_detection_latency_s"),
                "dual_path": metrics_by_dimension(records, "subfamily", "dual_path_alert", "dual_path_detection_latency_s"),
                "dual_path_detection": metrics_by_dimension(
                    records,
                    "subfamily",
                    "dual_path_detected",
                    "dual_path_detected_latency_s",
                    action_key="dual_path_action",
                    positive_actions={"ISOLATE", "ESCALATE"},
                ),
            },
            "by_block": {
                "falco": metrics_by_dimension(records, "benchmark_block", "falco_alert", "falco_detection_latency_s"),
                "local_fast_path": metrics_by_dimension(records, "benchmark_block", "local_alert", "local_detection_latency_s"),
                "dual_path": metrics_by_dimension(records, "benchmark_block", "dual_path_alert", "dual_path_detection_latency_s"),
                "dual_path_detection": metrics_by_dimension(
                    records,
                    "benchmark_block",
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
    finally:
        if incluster_warmup_pod:
            delete_temp_pod(args.namespace, incluster_warmup_pod)
        terminate_process(agent_proc)
        terminate_process(macro_proc)
        terminate_process(local_proc)
        terminate_process(pf_proc)


if __name__ == "__main__":
    raise SystemExit(main())
