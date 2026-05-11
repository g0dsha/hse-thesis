from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config, resolve_path


def python_executable() -> str:
    return os.environ.get("PROTO_PYTHON", sys.executable)


def run_checked(command: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )


def start_process(command: list[str], *, cwd: Path, env: dict[str, str] | None, log_path: Path) -> subprocess.Popen[str]:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_file = log_path.open("w", encoding="utf-8")
    return subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        text=True,
    )


def stop_process(process: subprocess.Popen[str] | None, *, timeout: int = 20) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=timeout)


def wait_http(url: str, *, timeout_s: float) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            run_checked([python_executable(), "-c", f"import urllib.request; urllib.request.urlopen('{url}', timeout=2).read()"], timeout=10)
            return
        except Exception:
            time.sleep(1)
    raise TimeoutError(f"service did not become healthy: {url}")


def ensure_agent_binary(agent_binary: Path) -> None:
    if agent_binary.exists():
        return
    agent_binary.parent.mkdir(parents=True, exist_ok=True)
    run_checked(
        ["go", "build", "-o", str(agent_binary), "./prototype/src/proposed_bpf/agent"],
        timeout=600,
    )


def find_tetragon_pod(namespace: str, label_selector: str) -> str:
    result = run_checked(
        ["kubectl", "get", "pods", "-n", namespace, "-l", label_selector, "-o", "json"],
        timeout=30,
    )
    items = json.loads(result.stdout or "{}").get("items", [])
    if not items:
        raise RuntimeError(f"no tetragon pod found for {label_selector} in {namespace}")
    return items[0]["metadata"]["name"]


def boutique_role_map(namespace: str) -> dict[str, str]:
    result = run_checked(["kubectl", "get", "pods", "-n", namespace, "-o", "json"], timeout=30)
    items = json.loads(result.stdout or "{}").get("items", [])
    mapping: dict[str, str] = {}
    for item in items:
        metadata = item.get("metadata", {})
        pod_name = metadata.get("name", "")
        labels = metadata.get("labels", {})
        role = labels.get("app") or labels.get("app.kubernetes.io/name") or pod_name.split("-")[0]
        mapping[pod_name] = role
    return mapping


def boutique_deployments(namespace: str) -> list[str]:
    result = run_checked(["kubectl", "get", "deployments", "-n", namespace, "-o", "json"], timeout=30)
    items = json.loads(result.stdout or "{}").get("items", [])
    return sorted(item.get("metadata", {}).get("name", "") for item in items if item.get("metadata", {}).get("name"))


def rollout_restart(namespace: str, deployment: str, timeout_s: int) -> None:
    run_checked(["kubectl", "rollout", "restart", "deployment", deployment, "-n", namespace], timeout=30)
    run_checked(
        ["kubectl", "rollout", "status", "deployment", deployment, "-n", namespace, f"--timeout={timeout_s}s"],
        timeout=timeout_s + 30,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect benign local runtime windows from Google Boutique under loadgenerator traffic")
    parser.add_argument("--config", default=None)
    parser.add_argument("--namespace", default="google-boutique")
    parser.add_argument("--duration-s", type=int, default=90)
    parser.add_argument("--tetragon-namespace", default="kube-system")
    parser.add_argument("--tetragon-label", default="app.kubernetes.io/name=tetragon")
    parser.add_argument("--tetragon-port", type=int, default=54321)
    parser.add_argument("--agent-binary", default=None)
    parser.add_argument("--output", default=None)
    parser.add_argument("--rollout-timeout-s", type=int, default=180)
    parser.add_argument("--restart-deployments", action="store_true", help="Sequentially restart Boutique deployments to collect benign startup/rollout windows under live load")
    parser.add_argument("--exclude-deployments", nargs="*", default=["loadgenerator"], help="Deployments to skip during rollout-based collection")
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    raw_dir = dirs["raw_results_dir"]
    logs_dir = dirs["logs_dir"]
    output_path = Path(args.output) if args.output else resolve_path("datasets/local_runtime.boutique_live.jsonl")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    proto_dir = ROOT_DIR / "prototype"
    agent_binary = Path(args.agent_binary) if args.agent_binary else (proto_dir / "bin" / "agent_linux_amd64")
    ensure_agent_binary(agent_binary)
    if not agent_binary.exists():
        raise FileNotFoundError(f"agent binary not found after build: {agent_binary}")

    tetragon_pod = find_tetragon_pod(args.tetragon_namespace, args.tetragon_label)
    role_map = boutique_role_map(args.namespace)
    deployments = [name for name in boutique_deployments(args.namespace) if name not in set(args.exclude_deployments)]

    telemetry_path = raw_dir / "boutique_telemetry_accounting.jsonl"
    windows_path = raw_dir / "boutique_local_inference_windows.jsonl"
    for path in (telemetry_path, windows_path):
        if path.exists():
            path.unlink()

    pf_proc = local_proc = macro_proc = agent_proc = None
    try:
        pf_proc = start_process(
            [
                "kubectl",
                "-n",
                args.tetragon_namespace,
                "port-forward",
                f"pod/{tetragon_pod}",
                f"{args.tetragon_port}:{args.tetragon_port}",
            ],
            cwd=ROOT_DIR,
            env=None,
            log_path=logs_dir / "boutique_tetragon_pf.log",
        )
        time.sleep(4)

        env = os.environ.copy()
        if args.config:
            env["PROTO_CONFIG"] = str(Path(args.config))
        local_proc = start_process(
            [python_executable(), "-m", "prototype.src.proposed_bpf.local_model_service.app"],
            cwd=ROOT_DIR,
            env=env,
            log_path=logs_dir / "boutique_local_inference.log",
        )
        wait_http("http://127.0.0.1:8010/health", timeout_s=30.0)

        macro_proc = start_process(
            [python_executable(), "-m", "prototype.src.proposed_bpf.macro_agent.gat_trigger"],
            cwd=ROOT_DIR,
            env=env,
            log_path=logs_dir / "boutique_macro_agent.log",
        )
        time.sleep(5)

        agent_proc = start_process(
            [
                str(agent_binary),
                "-tetragon-address=127.0.0.1:54321",
                "-local-inference=http://127.0.0.1:8010/predict",
                "-macro-agent=http://127.0.0.1:8005/api/v1/trigger",
                f"-telemetry-log={telemetry_path}",
                f"-window-log={windows_path}",
                f"-include-namespace={args.namespace}",
                "-aggregation=100ms",
                "-rolling-hash-window=5",
            ],
            cwd=ROOT_DIR,
            env=env,
            log_path=logs_dir / "boutique_agent.log",
        )

        if args.restart_deployments:
            for deployment in deployments:
                rollout_restart(args.namespace, deployment, args.rollout_timeout_s)
                time.sleep(5)

        time.sleep(args.duration_s)
    finally:
        for process in (agent_proc, macro_proc, local_proc, pf_proc):
            stop_process(process)

    windows: list[dict[str, object]] = []
    if windows_path.exists():
        for line in windows_path.read_text(encoding="utf-8").splitlines():
            text = line.strip()
            if not text:
                continue
            record = json.loads(text)
            pod_name = str(record.get("pod_name", ""))
            record["service_role"] = role_map.get(pod_name, "unknown")
            windows.append(record)

    with output_path.open("w", encoding="utf-8") as fh:
        for row in windows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    summary = {
        "namespace": args.namespace,
        "duration_s": args.duration_s,
        "restart_deployments": args.restart_deployments,
        "tetragon_pod": tetragon_pod,
        "window_count": len(windows),
        "output": str(output_path),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
