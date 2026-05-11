from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

PROTO_DIR = Path(__file__).resolve().parents[1]
ROOT_DIR = PROTO_DIR
DOCKER_DIR = PROTO_DIR / "deploy" / "docker"
TEMPLATE_PATH = PROTO_DIR / "deploy" / "manifests" / "incluster_runtime.yaml.tmpl"


def run(command: list[str], *, input_text: str | None = None) -> int:
    process = subprocess.run(
        command,
        cwd=ROOT_DIR,
        input=input_text,
        text=True,
    )
    return process.returncode


def render_manifest(
    *,
    runtime_namespace: str,
    workload_namespace: str,
    python_runtime_image: str,
    agent_image: str,
    image_pull_policy: str,
    macro_runtime_mode: str,
    local_model_type: str,
    local_runtime_mode: str,
) -> str:
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    return template.format(
        runtime_namespace=runtime_namespace,
        workload_namespace=workload_namespace,
        python_runtime_image=python_runtime_image,
        agent_image=agent_image,
        image_pull_policy=image_pull_policy,
        macro_runtime_mode=macro_runtime_mode,
        local_model_type=local_model_type,
        local_runtime_mode=local_runtime_mode,
    )


def build_image(tag: str, dockerfile: Path) -> int:
    return run(
        [
            "docker",
            "build",
            "-f",
            str(dockerfile),
            "-t",
            tag,
            ".",
        ]
    )


def _is_mutable_image_ref(image_ref: str) -> bool:
    text = str(image_ref).strip().lower()
    if not text:
        return False
    if ":" not in text:
        return True
    tag = text.rsplit(":", 1)[-1]
    return tag in {"latest", "dev", "main", "master"}


def load_image_to_workers(image_ref: str) -> int:
    return run(
        [
            sys.executable,
            str(PROTO_DIR / "scripts" / "load_image_to_nodes.py"),
            "--image",
            image_ref,
            "--all-workers",
        ]
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build/render/apply the in-cluster dual-path runtime")
    parser.add_argument("--runtime-namespace", default="prototype-runtime")
    parser.add_argument("--workload-namespace", default="google-boutique")
    parser.add_argument("--python-runtime-image", default="localhost/thesis/prototype-runtime-python:dev")
    parser.add_argument("--agent-image", default="localhost/thesis/prototype-agent:dev")
    parser.add_argument("--image-pull-policy", default="IfNotPresent", choices=["Always", "IfNotPresent", "Never"])
    parser.add_argument("--macro-runtime-mode", default="macro-context-only", choices=["macro-context-only"])
    parser.add_argument(
        "--local-model-type",
        default="syscall2vec_1dcnn_deepsvdd",
        choices=["syscall2vec_1dcnn_deepsvdd"],
    )
    parser.add_argument("--local-runtime-mode", default="local", choices=["local"])
    parser.add_argument("--output", default=None, help="Write rendered YAML to this path")
    parser.add_argument("--build", action="store_true", help="Build the runtime and agent Docker images")
    parser.add_argument("--push", action="store_true", help="Push built images after build")
    parser.add_argument(
        "--load-workers",
        action="store_true",
        help=(
            "Import built images into worker-node containerd via loader pods. "
            "Fallback path only; for large runtime images prefer publishing to the local registry "
            "and updating deployments to the registry ref."
        ),
    )
    parser.add_argument("--apply", action="store_true", help="kubectl apply the rendered manifest")
    parser.add_argument("--dry-run", action="store_true", help="Validate manifest with kubectl apply --dry-run=client")
    args = parser.parse_args()

    if (
        args.image_pull_policy == "IfNotPresent"
        and (
            _is_mutable_image_ref(args.python_runtime_image)
            or _is_mutable_image_ref(args.agent_image)
        )
    ):
        print(
            "[WARN] Mutable image tag with IfNotPresent can leave the cluster on stale code. "
            "Prefer a unique tag per rollout or use --image-pull-policy Always.",
            file=sys.stderr,
        )

    if args.build:
        rc = build_image(args.python_runtime_image, DOCKER_DIR / "runtime.Dockerfile")
        if rc != 0:
            return rc
        rc = build_image(args.agent_image, DOCKER_DIR / "agent.Dockerfile")
        if rc != 0:
            return rc
        if args.push:
            for tag in (args.python_runtime_image, args.agent_image):
                rc = run(["docker", "push", tag])
                if rc != 0:
                    return rc

    if args.load_workers:
        for tag in (args.python_runtime_image, args.agent_image):
            rc = load_image_to_workers(tag)
            if rc != 0:
                return rc

    manifest = render_manifest(
        runtime_namespace=args.runtime_namespace,
        workload_namespace=args.workload_namespace,
        python_runtime_image=args.python_runtime_image,
        agent_image=args.agent_image,
        image_pull_policy=args.image_pull_policy,
        macro_runtime_mode=args.macro_runtime_mode,
        local_model_type=args.local_model_type,
        local_runtime_mode=args.local_runtime_mode,
    )

    if args.output:
        Path(args.output).write_text(manifest, encoding="utf-8")

    if args.dry_run:
        rc = run(["kubectl", "apply", "--dry-run=client", "-f", "-"], input_text=manifest)
        if rc != 0:
            return rc

    if args.apply:
        return run(["kubectl", "apply", "-f", "-"], input_text=manifest)

    if not args.output:
        sys.stdout.write(manifest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
