from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path


def run(command: list[str], *, timeout: int = 120, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
        input=input_text,
    )


def kubectl(args: list[str], *, timeout: int = 120, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return run(["kubectl", *args], timeout=timeout, check=check, input_text=input_text)


def worker_nodes() -> list[str]:
    result = kubectl(["get", "nodes", "-o", "json"], timeout=30)
    payload = json.loads(result.stdout or "{}")
    names: list[str] = []
    for item in payload.get("items", []):
        labels = item.get("metadata", {}).get("labels", {})
        taints = item.get("spec", {}).get("taints", [])
        if labels.get("node-role.kubernetes.io/control-plane"):
            continue
        if any(taint.get("key") == "node-role.kubernetes.io/control-plane" for taint in taints):
            continue
        names.append(item["metadata"]["name"])
    return sorted(names)


def render_loader_pod(namespace: str, pod_name: str, node_name: str, image: str) -> str:
    manifest = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": pod_name, "namespace": namespace},
        "spec": {
            "nodeName": node_name,
            "restartPolicy": "Never",
            "hostPID": True,
            "containers": [
                {
                    "name": "loader",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["/bin/sh", "-lc", "sleep 3600"],
                    "securityContext": {"privileged": True},
                    "volumeMounts": [
                        {"name": "host-root", "mountPath": "/host"},
                    ],
                }
            ],
            "volumes": [
                {
                    "name": "host-root",
                    "hostPath": {"path": "/", "type": "Directory"},
                }
            ],
        },
    }
    return json.dumps(manifest)


def ensure_namespace(namespace: str) -> None:
    kubectl(["create", "namespace", namespace], timeout=30, check=False)


def create_loader_pod(namespace: str, pod_name: str, node_name: str, image: str) -> None:
    kubectl(["delete", "pod", pod_name, "-n", namespace, "--ignore-not-found=true"], timeout=30, check=False)
    kubectl(["apply", "-f", "-"], timeout=60, input_text=render_loader_pod(namespace, pod_name, node_name, image))
    kubectl(["wait", "--for=condition=Ready", f"pod/{pod_name}", "-n", namespace, "--timeout=120s"], timeout=140)


def copy_tar_to_pod(namespace: str, pod_name: str, tar_path: Path) -> None:
    kubectl(
        [
            "exec",
            "-n",
            namespace,
            pod_name,
            "--",
            "/bin/sh",
            "-lc",
            "mkdir -p /host/tmp",
        ],
        timeout=60,
    )
    run(
        [
            "kubectl",
            "cp",
            str(tar_path),
            f"{namespace}/{pod_name}:/host/tmp/image.tar",
        ],
        timeout=1800,
    )


def import_tar_on_node(namespace: str, pod_name: str) -> None:
    kubectl(
        [
            "exec",
            "-n",
            namespace,
            pod_name,
            "--",
                "/bin/sh",
                "-lc",
                "chroot /host ctr -n k8s.io images import /tmp/image.tar && rm -f /host/tmp/image.tar",
        ],
        timeout=600,
    )


def retry_step(step_name: str, func, *, attempts: int = 3, delay_s: float = 2.0) -> None:
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            func()
            return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            last_error = exc
            if attempt == attempts:
                break
            print(f"[WARN] {step_name} failed on attempt {attempt}/{attempts}: {exc}. Retrying...")
            time.sleep(delay_s)
    assert last_error is not None
    raise last_error


def cleanup_pod(namespace: str, pod_name: str) -> None:
    kubectl(["delete", "pod", pod_name, "-n", namespace, "--ignore-not-found=true", "--force", "--grace-period=0"], timeout=60, check=False)


def save_image(image_ref: str, output_tar: Path) -> None:
    subprocess.run(
        ["docker", "save", "-o", str(output_tar), image_ref],
        check=True,
        timeout=1800,
    )


def local_image_size_bytes(image_ref: str) -> int | None:
    result = run(
        ["docker", "image", "inspect", image_ref, "--format", "{{.Size}}"],
        timeout=60,
        check=False,
    )
    if result.returncode != 0:
        return None
    text = (result.stdout or "").strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def temp_root() -> Path:
    preferred = os.environ.get("PROTO_IMAGE_LOAD_TMPDIR", "").strip()
    if preferred:
        root = Path(preferred).expanduser()
    else:
        root = Path(__file__).resolve().parents[1] / "artifacts" / "tmp"
    root.mkdir(parents=True, exist_ok=True)
    return root


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Load a locally built image into containerd on selected Kubernetes nodes. "
            "This is a fallback path; for large runtime images prefer publishing to the local registry "
            "and letting nodes pull the image normally."
        )
    )
    parser.add_argument("--image", required=True, help="Local image ref to save and import")
    parser.add_argument("--namespace", default="kube-system")
    parser.add_argument("--loader-image", default="busybox:latest")
    parser.add_argument("--node", action="append", default=[], help="Explicit node name; may be passed multiple times")
    parser.add_argument("--all-workers", action="store_true", help="Load onto all worker nodes")
    args = parser.parse_args()

    nodes = args.node[:]
    if args.all_workers:
        nodes.extend(worker_nodes())
    nodes = sorted(set(nodes))
    if not nodes:
        raise SystemExit("No nodes selected. Use --node or --all-workers.")

    image_size_bytes = local_image_size_bytes(args.image)
    if image_size_bytes is not None and image_size_bytes >= 500 * 1024 * 1024:
        image_size_gib = image_size_bytes / float(1024**3)
        print(
            "[WARN] Direct node import selected for a large image "
            f"({image_size_gib:.2f} GiB). Prefer the local registry path for routine runtime updates.",
            flush=True,
        )

    ensure_namespace(args.namespace)
    with tempfile.TemporaryDirectory(prefix="image-load-", dir=temp_root()) as tempdir:
        tar_path = Path(tempdir) / "image.tar"
        save_image(args.image, tar_path)
        for node_name in nodes:
            suffix = secrets.token_hex(3)
            pod_name = f"image-loader-{suffix}"
            print(f"[INFO] loading {args.image} to {node_name} via {pod_name}")
            create_loader_pod(args.namespace, pod_name, node_name, args.loader_image)
            try:
                retry_step(
                    f"copy image tar to {node_name}",
                    lambda: copy_tar_to_pod(args.namespace, pod_name, tar_path),
                )
                retry_step(
                    f"import image tar on {node_name}",
                    lambda: import_tar_on_node(args.namespace, pod_name),
                )
            finally:
                cleanup_pod(args.namespace, pod_name)
            time.sleep(1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
