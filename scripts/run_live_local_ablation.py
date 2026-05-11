from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config


def python_executable() -> str:
    return sys.executable


def remap_dimension(reference_report: dict[str, Any], dimension_key: str) -> dict[str, dict[str, Any]]:
    return {
        "local": {},
        "falco": reference_report.get(dimension_key, {}).get("falco", {}),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Live local-only ablation on shared Kubernetes scenarios")
    parser.add_argument("--config", default=None)
    parser.add_argument("--namespace", default="default")
    parser.add_argument("--pod-prefix", default="live-local-ablation")
    parser.add_argument("--output", default=None)
    parser.add_argument("--shuffle-scenarios", action="store_true")
    parser.add_argument("--seed", type=int, default=20260313)
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    reports_dir = dirs["reports_dir"]
    runs_dir = reports_dir / "live_local_ablation_runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    output_path = Path(args.output) if args.output else reports_dir / "live_local_ablation.json"
    script_path = ROOT_DIR / "prototype" / "scripts" / "run_live_shared_comparison.py"

    run_specs = {
        "local": {
            "local_model_type": "syscall2vec_1dcnn_deepsvdd",
            "local_runtime_mode": "local",
            "output": runs_dir / "live_shared_local.json",
        },
    }

    started_at_dt = datetime.now(timezone.utc)
    started_at_ts = time.time()

    reports: dict[str, dict[str, Any]] = {}
    for label, spec in run_specs.items():
        command = [
            python_executable(),
            str(script_path),
            "--namespace",
            args.namespace,
            "--pod-prefix",
            f"{args.pod_prefix}-{label.replace('_', '-')}",
            "--macro-runtime-mode",
            "macro-context-only",
            "--local-model-type",
            str(spec["local_model_type"]),
            "--local-runtime-mode",
            str(spec["local_runtime_mode"]),
            "--output",
            str(spec["output"]),
            "--seed",
            str(args.seed),
        ]
        if args.shuffle_scenarios:
            command.append("--shuffle-scenarios")
        subprocess.run(command, cwd=ROOT_DIR, check=True)
        reports[label] = json.loads(Path(spec["output"]).read_text(encoding="utf-8"))

    neural_report = reports["local"]

    by_family = remap_dimension(neural_report, "by_family")
    by_family["local"] = neural_report.get("by_family", {}).get("local_fast_path", {})

    by_subfamily = remap_dimension(neural_report, "by_subfamily")
    by_subfamily["local"] = neural_report.get("by_subfamily", {}).get("local_fast_path", {})

    by_block = remap_dimension(neural_report, "by_block")
    by_block["local"] = neural_report.get("by_block", {}).get("local_fast_path", {})

    finished_at_dt = datetime.now(timezone.utc)
    finished_at_ts = time.time()
    report = {
        "started_at": started_at_dt.isoformat(),
        "finished_at": finished_at_dt.isoformat(),
        "duration_s": round(max(0.0, finished_at_ts - started_at_ts), 3),
        "namespace": args.namespace,
        "shuffle_scenarios": args.shuffle_scenarios,
        "seed": args.seed,
        "scenario_order": neural_report.get("scenario_order", []),
        "metrics": {
            "local": neural_report.get("metrics", {}).get("local_fast_path", {}),
            "falco": neural_report.get("metrics", {}).get("falco", {}),
        },
        "by_family": by_family,
        "by_subfamily": by_subfamily,
        "by_block": by_block,
        "runs": {
            "local": {
                "output": str(run_specs["local"]["output"]),
                "started_at": neural_report.get("started_at"),
                "finished_at": neural_report.get("finished_at"),
                "duration_s": neural_report.get("duration_s"),
            },
        },
    }
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("[INFO] Live local ablation completed")
    print(
        json.dumps(
            {
                "started_at": report["started_at"],
                "finished_at": report["finished_at"],
                "duration_s": report["duration_s"],
                "metrics": report["metrics"],
                "output": str(output_path),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
