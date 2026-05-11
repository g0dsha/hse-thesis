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


def remap_dimension(report: dict[str, Any], dimension_key: str) -> dict[str, dict[str, Any]]:
    return {
        "falco": report.get(dimension_key, {}).get("falco", {}),
        "local": report.get(dimension_key, {}).get("local_fast_path", {}),
        "macro_context_only": {},
        "macro_graph_only": {},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Live macro ablation: canonical context-only macro vs experimental graph-only macro")
    parser.add_argument("--config", default=None)
    parser.add_argument("--namespace", default="default")
    parser.add_argument("--pod-prefix", default="live-ablation")
    parser.add_argument("--output", default=None)
    parser.add_argument(
        "--local-model-type",
        default="syscall2vec_1dcnn_deepsvdd",
        choices=["syscall2vec_1dcnn_deepsvdd"],
    )
    parser.add_argument(
        "--local-runtime-mode",
        default="local",
        choices=["local"],
    )
    parser.add_argument("--shuffle-scenarios", action="store_true")
    parser.add_argument("--seed", type=int, default=20260312)
    parser.add_argument("--incluster-runtime", action="store_true")
    parser.add_argument("--incluster-runtime-namespace", default="prototype-runtime")
    parser.add_argument("--incluster-ssh-user", default="ansible")
    parser.add_argument("--incluster-ssh-key", default=str(ROOT_DIR / "prototype" / ".ssh" / "id_ansible"))
    parser.add_argument("--preferred-node", default=None)
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    reports_dir = dirs["reports_dir"]
    runs_dir = reports_dir / "live_macro_ablation_runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    output_path = Path(args.output) if args.output else reports_dir / "live_macro_ablation.json"
    script_path = ROOT_DIR / "prototype" / "scripts" / "run_live_shared_comparison.py"

    started_at_dt = datetime.now(timezone.utc)
    started_at_ts = time.time()

    mode_reports: dict[str, dict[str, Any]] = {}
    for mode in ("macro-context-only", "macro-graph-only"):
        run_output = runs_dir / f"live_shared_{mode.replace('-', '_')}.json"
        command = [
            python_executable(),
            str(script_path),
            "--namespace",
            args.namespace,
            "--pod-prefix",
            f"{args.pod_prefix}-{mode.replace('-', '-')}",
            "--macro-runtime-mode",
            mode,
            "--local-model-type",
            args.local_model_type,
            "--local-runtime-mode",
            args.local_runtime_mode,
            "--output",
            str(run_output),
            "--seed",
            str(args.seed),
        ]
        if args.shuffle_scenarios:
            command.append("--shuffle-scenarios")
        if args.incluster_runtime:
            command.extend(
                [
                    "--incluster-runtime",
                    "--incluster-runtime-namespace",
                    args.incluster_runtime_namespace,
                    "--incluster-ssh-user",
                    args.incluster_ssh_user,
                    "--incluster-ssh-key",
                    args.incluster_ssh_key,
                ]
            )
        if args.preferred_node:
            command.extend(["--preferred-node", args.preferred_node])
        subprocess.run(command, cwd=ROOT_DIR, check=True)
        mode_reports[mode] = json.loads(run_output.read_text(encoding="utf-8"))

    context_only_report = mode_reports["macro-context-only"]
    graph_only_report = mode_reports["macro-graph-only"]

    by_family = remap_dimension(context_only_report, "by_family")
    by_subfamily = remap_dimension(context_only_report, "by_subfamily")
    by_block = remap_dimension(context_only_report, "by_block")
    by_family["macro_context_only"] = context_only_report.get("by_family", {}).get("dual_path", {})
    by_family["macro_graph_only"] = graph_only_report.get("by_family", {}).get("dual_path", {})
    by_subfamily["macro_context_only"] = context_only_report.get("by_subfamily", {}).get("dual_path", {})
    by_subfamily["macro_graph_only"] = graph_only_report.get("by_subfamily", {}).get("dual_path", {})
    by_block["macro_context_only"] = context_only_report.get("by_block", {}).get("dual_path", {})
    by_block["macro_graph_only"] = graph_only_report.get("by_block", {}).get("dual_path", {})

    finished_at_dt = datetime.now(timezone.utc)
    finished_at_ts = time.time()
    report = {
        "started_at": started_at_dt.isoformat(),
        "finished_at": finished_at_dt.isoformat(),
        "duration_s": round(max(0.0, finished_at_ts - started_at_ts), 3),
        "namespace": args.namespace,
        "local_model_type": args.local_model_type,
        "local_runtime_mode": args.local_runtime_mode,
        "shuffle_scenarios": args.shuffle_scenarios,
        "seed": args.seed,
        "scenario_order": context_only_report.get("scenario_order", []),
        "metrics": {
            "falco": context_only_report.get("metrics", {}).get("falco", {}),
            "local": context_only_report.get("metrics", {}).get("local_fast_path", {}),
            "macro_context_only": context_only_report.get("metrics", {}).get("dual_path", {}),
            "macro_graph_only": graph_only_report.get("metrics", {}).get("dual_path", {}),
        },
        "by_family": by_family,
        "by_subfamily": by_subfamily,
        "by_block": by_block,
        "runs": {
            "macro_graph_only": {
                "output": str(runs_dir / "live_shared_macro_graph_only.json"),
                "started_at": graph_only_report.get("started_at"),
                "finished_at": graph_only_report.get("finished_at"),
                "duration_s": graph_only_report.get("duration_s"),
            },
            "macro_context_only": {
                "output": str(runs_dir / "live_shared_macro_context_only.json"),
                "started_at": context_only_report.get("started_at"),
                "finished_at": context_only_report.get("finished_at"),
                "duration_s": context_only_report.get("duration_s"),
            },
        },
    }
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = {
        "started_at": report["started_at"],
        "finished_at": report["finished_at"],
        "duration_s": report["duration_s"],
        "metrics": report["metrics"],
        "output": str(output_path),
    }
    print("[INFO] Live macro ablation completed")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
