from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Short always-on namespace-wide live demo against Google Boutique background traffic"
    )
    parser.add_argument("--config", default=None)
    parser.add_argument("--namespace", default="google-boutique")
    parser.add_argument("--output", default=None)
    parser.add_argument("--macro-runtime-mode", choices=["macro-context-only"], default="macro-context-only")
    parser.add_argument("--detection-window", type=float, default=8.0)
    args = parser.parse_args()

    output = (
        Path(args.output)
        if args.output
        else ROOT_DIR / "prototype" / "artifacts" / "reports" / "live_namespace_wide_demo.json"
    )

    command = [
        sys.executable,
        str(ROOT_DIR / "prototype" / "scripts" / "run_live_shared_comparison.py"),
        "--namespace",
        args.namespace,
        "--pod-prefix",
        "live-namespace-demo",
        "--capture-scope",
        "namespace-wide",
        "--incluster-runtime",
        "--local-model-type",
        "syscall2vec_1dcnn_deepsvdd",
        "--local-runtime-mode",
        "local",
        "--macro-runtime-mode",
        args.macro_runtime_mode,
        "--detection-window",
        str(args.detection_window),
        "--benchmark-block",
        "macro_value",
        "--scenario-id",
        "maintenance-api-contact-context",
        "--scenario-id",
        "webapp-api-contact-context",
        "--scenario-id",
        "benign-netcat-port-probe",
        "--scenario-id",
        "netcat-rce-alt",
        "--output",
        str(output),
    ]
    if args.config:
        command.extend(["--config", args.config])

    return subprocess.run(command, cwd=ROOT_DIR, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
