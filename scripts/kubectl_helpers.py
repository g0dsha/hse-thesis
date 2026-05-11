from __future__ import annotations

import json
import subprocess
from typing import Iterable


def get_first_pod_name(namespace: str, label_selector: str) -> str:
    result = subprocess.run(
        [
            "kubectl",
            "get",
            "pods",
            "-n",
            namespace,
            "-l",
            label_selector,
            "-o",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    data = json.loads(result.stdout or "{}")
    items = data.get("items", [])
    if not items:
        raise RuntimeError(f"No pod found for selector '{label_selector}' in namespace '{namespace}'")
    return items[0]["metadata"]["name"]


def kubectl_exec(namespace: str, pod_name: str, shell_command: str, timeout: int = 10) -> str:
    result = subprocess.run(
        [
            "kubectl",
            "exec",
            "-n",
            namespace,
            pod_name,
            "--",
            "/bin/sh",
            "-c",
            shell_command,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    stdout = (result.stdout or "").strip()
    stderr = (result.stderr or "").strip()
    prefix = f"rc={result.returncode}"
    if stdout:
        return f"{prefix};stdout={stdout[:960]}"
    if stderr:
        return f"{prefix};stderr={stderr[:960]}"
    return f"{prefix};no-output"


def run_kubectl(args: Iterable[str], timeout: int = 30) -> str:
    result = subprocess.run(["kubectl", *args], capture_output=True, text=True, timeout=timeout, check=True)
    return result.stdout.strip()
