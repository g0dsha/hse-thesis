from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config, resolve_path


SEMANTIC_TAGS = {
    "remote_exec",
    "credential_access",
    "k8s_credentials_access",
    "ssh_material_access",
    "k8s_api_contact",
}


def _quantile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("cannot compute quantile for empty sample")
    idx = min(len(ordered) - 1, max(0, int(math.ceil(q * len(ordered)) - 1)))
    return float(ordered[idx])


def _load_report(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _default_reports(reports_dir: Path) -> list[Path]:
    candidates = [
        reports_dir / "live_shared_localclean_network_cp4.json",
        reports_dir / "live_shared_macro_localhost_consolidation_check.json",
        reports_dir / "live_shared_macro_maintenance_consolidation_check.json",
        reports_dir / "live_shared_builder_noise_trim_check.json",
    ]
    return [path for path in candidates if path.exists()]


def _eligible_macro_record(record: dict[str, Any], macro_record: dict[str, Any]) -> bool:
    if str(record.get("label", "")).lower() != "benign":
        return False
    tags = {str(value) for value in (macro_record.get("local_reason_tags") or [])}
    if tags.intersection(SEMANTIC_TAGS):
        return False
    indicators = dict(macro_record.get("indicators", {}))
    if any(
        bool(indicators.get(key, False))
        for key in (
            "startup_context",
            "expected_control_plane_context",
            "expected_k8s_credentials_context",
            "workload_drift_candidate",
        )
    ):
        return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Calibrate macro unexplained-anomaly threshold from benign live reports")
    parser.add_argument("--config", default=None)
    parser.add_argument("--report", action="append", default=[], help="Live report JSON to include (repeatable)")
    parser.add_argument("--macro-quantile", type=float, default=0.95)
    parser.add_argument("--macro-margin", type=float, default=0.02)
    parser.add_argument("--local-min", type=float, default=18.0)
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    calibration_dir = resolve_path(config.get("training", {}).get("calibration_dir", "artifacts/calibration"))
    output_path = Path(args.output) if args.output else calibration_dir / "macro_unexplained_profile.json"

    report_paths = [Path(value) for value in args.report] if args.report else _default_reports(dirs["reports_dir"])
    if not report_paths:
        raise ValueError("no report paths available for macro unexplained calibration")

    selected: list[dict[str, Any]] = []
    for report_path in report_paths:
        report = _load_report(report_path)
        for record in report.get("records", []):
            for macro_record in record.get("macro_records", []):
                if not _eligible_macro_record(record, macro_record):
                    continue
                selected.append(
                    {
                        "report": str(report_path),
                        "scenario_id": record.get("scenario_id"),
                        "macro_score": float(macro_record.get("macro_score", 0.0)),
                        "local_score": float(macro_record.get("local_score", 0.0)),
                        "tags": list(macro_record.get("local_reason_tags", [])),
                    }
                )

    if not selected:
        raise ValueError("no eligible benign macro windows found for calibration")

    macro_values = [row["macro_score"] for row in selected]
    local_values = [row["local_score"] for row in selected]
    macro_q = _quantile(macro_values, args.macro_quantile)
    profile = {
        "profile_version": 1,
        "selection": "benign windows with no semantic tags and no expected/startup/drift context",
        "source_reports": [str(path) for path in report_paths],
        "selected_windows": len(selected),
        "macro_score_quantile": args.macro_quantile,
        "macro_score_quantile_value": macro_q,
        "macro_score_margin": args.macro_margin,
        "macro_score_min": min(0.999, macro_q + args.macro_margin),
        "local_score_q95": _quantile(local_values, 0.95),
        "local_score_min": args.local_min,
        "examples": sorted(selected, key=lambda row: row["macro_score"], reverse=True)[:10],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(profile, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(profile, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
