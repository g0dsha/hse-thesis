from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.kubectl_helpers import get_first_pod_name, run_kubectl
from prototype.scripts.runtime_config import display_path, ensure_runtime_dirs, load_runtime_config, resolve_path


def python_executable() -> str:
    return os.environ.get("PROTO_PYTHON", sys.executable)


def run_command(command: list[str], env: dict[str, str] | None = None, timeout: int = 1800) -> str:
    result = subprocess.run(command, cwd=ROOT_DIR, env=env, capture_output=True, text=True, timeout=timeout, check=True)
    return (result.stdout or "").strip()


def start_command(command: list[str], env: dict[str, str] | None = None) -> subprocess.Popen:
    return subprocess.Popen(
        command,
        cwd=ROOT_DIR,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def collection_command(
    config_path: str | None,
    output_path: Path,
    duration_s: int,
    restart_deployments: bool,
) -> list[str]:
    command = [python_executable(), str(ROOT_DIR / "prototype" / "scripts" / "collect_boutique_benign.py"), "--output", str(output_path), "--duration-s", str(duration_s)]
    if restart_deployments:
        command.append("--restart-deployments")
    if config_path:
        command.extend(["--config", config_path])
    return command


def set_loadgenerator_profile(namespace: str, users: int, rate: int) -> None:
    run_kubectl(["set", "env", "-n", namespace, "deployment/loadgenerator", f"USERS={users}", f"RATE={rate}"], timeout=60)
    run_kubectl(["rollout", "status", "-n", namespace, "deployment/loadgenerator", "--timeout=180s"], timeout=240)


def rollout_restart(namespace: str, deployment: str, timeout_s: int = 180) -> None:
    run_kubectl(["rollout", "restart", "-n", namespace, f"deployment/{deployment}"], timeout=60)
    run_kubectl(["rollout", "status", "-n", namespace, f"deployment/{deployment}", f"--timeout={timeout_s}s"], timeout=timeout_s + 60)


def recreate_pod(namespace: str, label_selector: str, timeout_s: int = 180) -> str:
    pod_name = get_first_pod_name(namespace, label_selector)
    run_kubectl(["delete", "pod", "-n", namespace, pod_name, "--wait=true"], timeout=timeout_s)
    run_kubectl(["rollout", "status", "-n", namespace, f"deployment/{label_selector.split('=')[1]}", f"--timeout={timeout_s}s"], timeout=timeout_s + 60)
    return pod_name


def scale_deployment(namespace: str, deployment: str, replicas: int, timeout_s: int = 180) -> None:
    run_kubectl(["scale", "-n", namespace, f"deployment/{deployment}", f"--replicas={replicas}"], timeout=60)
    run_kubectl(["rollout", "status", "-n", namespace, f"deployment/{deployment}", f"--timeout={timeout_s}s"], timeout=timeout_s + 60)


def benign_exec(namespace: str, label_selector: str, argv: list[str], timeout_s: int = 30) -> str:
    pod_name = get_first_pod_name(namespace, label_selector)
    result = subprocess.run(
        ["kubectl", "exec", "-n", namespace, pod_name, "--", *argv],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=True,
    )
    return (result.stdout or result.stderr or "").strip()[:500]


def node_http_burst_code(url: str, count: int = 12) -> str:
    return (
        "const http=require('http');"
        f"let remaining={count};"
        f"const url='{url}';"
        "function go(){"
        "if(remaining--<=0){return process.exit(0);} "
        "http.get(url,res=>{res.resume();res.on('end',go);}).on('error',()=>go());"
        "}"
        "go();"
        "setTimeout(()=>process.exit(0), 10000);"
    )


def python_http_burst_code(url: str, count: int = 12) -> str:
    return (
        "import urllib.request, time\n"
        f"url='{url}'\n"
        f"count={count}\n"
        "for _ in range(count):\n"
        "    try:\n"
        "        urllib.request.urlopen(url, timeout=2).read(128)\n"
        "    except Exception:\n"
        "        pass\n"
        "    time.sleep(0.1)\n"
    )


def python_dns_probe_code(host: str, port: int = 80, count: int = 8) -> str:
    return (
        "import socket, time\n"
        f"host='{host}'\n"
        f"port={port}\n"
        f"count={count}\n"
        "for _ in range(count):\n"
        "    try:\n"
        "        socket.getaddrinfo(host, port)\n"
        "    except Exception:\n"
        "        pass\n"
        "    time.sleep(0.1)\n"
    )


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def run_collection_stage(
    stage_id: str,
    stage_type: str,
    output_path: Path,
    config_path: str | None,
    duration_s: int = 90,
    restart_deployments: bool = False,
    live_actions: list[Callable[[], dict[str, Any]]] | None = None,
    startup_wait_s: int = 18,
) -> dict[str, Any]:
    existing = read_jsonl(output_path)
    stage_output = output_path.with_name(f"{output_path.stem}.{stage_id}{output_path.suffix}")
    env = os.environ.copy()
    command = collection_command(config_path, stage_output, duration_s, restart_deployments)
    proc = start_command(command, env=env)
    action_results: list[dict[str, Any]] = []
    try:
        if live_actions:
            time.sleep(startup_wait_s)
            for action in live_actions:
                action_results.append(action())
                time.sleep(2)
        stdout, stderr = proc.communicate(timeout=max(1800, duration_s + 300))
    except Exception:
        proc.kill()
        stdout, stderr = proc.communicate(timeout=30)
        raise
    if proc.returncode != 0:
        raise RuntimeError(f"collection stage failed rc={proc.returncode}: {stderr}")
    new_rows = read_jsonl(stage_output)
    for row in new_rows:
        row["collection_stage_id"] = stage_id
        row["collection_stage_type"] = stage_type
    merged_rows = existing + new_rows
    with output_path.open("w", encoding="utf-8") as fh:
        for row in merged_rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    summary = json.loads(stdout) if stdout.strip().startswith("{") else {"stdout": stdout.strip(), "stderr": stderr.strip()}
    summary["stage_id"] = stage_id
    summary["stage_type"] = stage_type
    summary["new_rows"] = len(new_rows)
    summary["stage_output"] = display_path(stage_output)
    if action_results:
        summary["action_results"] = action_results
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run staged benign corpus collection for Google Boutique")
    parser.add_argument("--config", default=None)
    parser.add_argument("--namespace", default="google-boutique")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    output_path = Path(args.output) if args.output else resolve_path("datasets/local_runtime.boutique_live.jsonl")
    reports_path = dirs["reports_dir"] / "boutique_benign_corpus_plan.json"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    plan_results: list[dict[str, Any]] = []

    user_profiles = [(10, 1), (25, 2), (50, 5)]
    for idx, (users, rate) in enumerate(user_profiles, start=1):
        set_loadgenerator_profile(args.namespace, users, rate)
        plan_results.append(
            run_collection_stage(
                stage_id=f"user_driven_{idx}",
                stage_type="user_driven_workload",
                output_path=output_path,
                config_path=args.config,
                duration_s=90,
                restart_deployments=True,
            )
            | {"users": users, "rate": rate}
        )

    for deployment in ["frontend", "recommendationservice", "currencyservice", "paymentservice", "emailservice"]:
        rollout_restart(args.namespace, deployment)
        plan_results.append(
            run_collection_stage(
                stage_id=f"rollout_{deployment}",
                stage_type="kubernetes_lifecycle_noise",
                output_path=output_path,
                config_path=args.config,
                duration_s=60,
                restart_deployments=False,
            )
            | {"deployment": deployment, "action": "rollout_restart"}
        )

    for deployment in ["frontend", "recommendationservice", "currencyservice"]:
        scale_deployment(args.namespace, deployment, 2)
        scale_deployment(args.namespace, deployment, 1)
        plan_results.append(
            run_collection_stage(
                stage_id=f"scale_{deployment}",
                stage_type="kubernetes_lifecycle_noise",
                output_path=output_path,
                config_path=args.config,
                duration_s=60,
                restart_deployments=False,
            )
            | {"deployment": deployment, "action": "scale_up_down"}
        )

    for service in ["checkoutservice", "shippingservice", "productcatalogservice"]:
        deleted_pod = recreate_pod(args.namespace, f"app={service}")
        plan_results.append(
            run_collection_stage(
                stage_id=f"pod_recreation_{service}",
                stage_type="kubernetes_lifecycle_noise",
                output_path=output_path,
                config_path=args.config,
                duration_s=60,
                restart_deployments=False,
            )
            | {"action": "pod_recreation", "service": service, "pod_name": deleted_pod}
        )

    admin_commands = [
        ("loadgenerator", ["python", "-c", "import pathlib; pathlib.Path('/etc/hostname').read_text(); pathlib.Path('/etc/hosts').read_text()"]),
        ("loadgenerator", ["python", "-c", python_dns_probe_code("frontend", 80, count=10)]),
        ("recommendationservice", ["python", "-c", "import pathlib; pathlib.Path('/etc/hosts').read_text(); pathlib.Path('/etc/resolv.conf').read_text()"]),
        ("recommendationservice", ["python", "-c", python_dns_probe_code("productcatalogservice", 3550, count=10)]),
        ("emailservice", ["python", "-c", "import pathlib; pathlib.Path('/etc/hostname').read_text(); pathlib.Path('/etc/resolv.conf').read_text()"]),
        ("emailservice", ["python", "-c", python_dns_probe_code("checkoutservice", 5050, count=10)]),
        ("currencyservice", ["node", "-e", "require('fs').readFileSync('/etc/hosts','utf8'); require('fs').readFileSync('/etc/resolv.conf','utf8');"]),
        ("currencyservice", ["node", "-e", "const dns=require('dns'); let n=0; function go(){ if(n++>=10){process.exit(0);} dns.lookup('frontend', ()=>setTimeout(go,100)); } go(); setTimeout(()=>process.exit(0), 5000);"]),
        ("paymentservice", ["node", "-e", "require('fs').readFileSync('/etc/hosts','utf8'); require('fs').readFileSync('/etc/resolv.conf','utf8');"]),
        ("paymentservice", ["node", "-e", "const dns=require('dns'); let n=0; function go(){ if(n++>=10){process.exit(0);} dns.lookup('frontend', ()=>setTimeout(go,100)); } go(); setTimeout(()=>process.exit(0), 5000);"]),
    ]
    for idx, (service, argv) in enumerate(admin_commands, start=1):
        plan_results.append(
            run_collection_stage(
                stage_id=f"admin_exec_{idx}",
                stage_type="benign_admin_maintenance",
                output_path=output_path,
                config_path=args.config,
                duration_s=45,
                restart_deployments=False,
                live_actions=[
                    lambda service=service, argv=argv: {
                        "service": service,
                        "action": "benign_exec",
                        "argv": argv,
                        "exec_output": benign_exec(args.namespace, f"app={service}", argv),
                    }
                ],
            )
        )

    benchmark_actions = [
        (
            "loadgenerator",
            ["python", "-c", python_http_burst_code("http://frontend:80", count=18)],
            "service_http_burst",
        ),
        (
            "recommendationservice",
            ["python", "-c", python_http_burst_code("http://frontend:80/_healthz", count=10)],
            "health_http_burst",
        ),
        (
            "emailservice",
            ["python", "-c", python_http_burst_code("http://frontend:80", count=12)],
            "service_http_burst",
        ),
        (
            "currencyservice",
            ["node", "-e", node_http_burst_code("http://frontend:80", count=16)],
            "service_http_burst",
        ),
        (
            "paymentservice",
            ["node", "-e", node_http_burst_code("http://frontend:80", count=12)],
            "service_http_burst",
        ),
    ]
    for idx, (service, argv, action_kind) in enumerate(benchmark_actions, start=1):
        plan_results.append(
            run_collection_stage(
                stage_id=f"benchmark_exec_{idx}",
                stage_type="service_infra_benchmark_activity",
                output_path=output_path,
                config_path=args.config,
                duration_s=45,
                restart_deployments=False,
                live_actions=[
                    lambda service=service, argv=argv, action_kind=action_kind: {
                        "service": service,
                        "action": action_kind,
                        "argv": argv,
                        "exec_output": benign_exec(args.namespace, f"app={service}", argv, timeout_s=45),
                    }
                ],
            )
        )

    report = {
        "output_dataset": display_path(output_path),
        "report_path": display_path(reports_path),
        "stages": plan_results,
        "total_rows": len(read_jsonl(output_path)),
    }
    reports_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
