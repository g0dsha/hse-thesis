from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.run_live_shared_comparison import metric_summary, metrics_by_dimension


def load_report(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def normalize_records(report_path: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    stem = report_path.stem
    records: list[dict[str, Any]] = []
    for record in report.get("records", []):
        item = dict(record)
        item["source_report"] = stem
        item["source_report_path"] = str(report_path)
        item["source_group"] = "atomic" if "atomic" in stem else "live"
        item["source_block"] = str(item.get("block", item.get("benchmark_block", "unknown")) or "unknown")
        records.append(item)
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description="Combine multiple validation reports into one extended benchmark report")
    parser.add_argument("--output", required=True)
    parser.add_argument("--report", action="append", required=True, help="Path to an existing validation report JSON")
    args = parser.parse_args()

    report_paths = [Path(value).resolve() for value in args.report]
    reports = [(path, load_report(path)) for path in report_paths]

    combined_records: list[dict[str, Any]] = []
    for path, report in reports:
        combined_records.extend(normalize_records(path, report))

    generated_at = datetime.now(timezone.utc).isoformat()
    result = {
        "generated_at": generated_at,
        "report_count": len(report_paths),
        "record_count": len(combined_records),
        "source_reports": [str(path) for path in report_paths],
        "metrics": {
            "falco": metric_summary(combined_records, "falco_alert", "falco_detection_latency_s"),
            "local_fast_path": metric_summary(combined_records, "local_alert", "local_detection_latency_s"),
            "dual_path": metric_summary(combined_records, "dual_path_alert", "dual_path_detection_latency_s"),
            "dual_path_detection": metric_summary(
                combined_records,
                "dual_path_detected",
                "dual_path_detected_latency_s",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "by_source_group": {
            "falco": metrics_by_dimension(combined_records, "source_group", "falco_alert", "falco_detection_latency_s"),
            "local_fast_path": metrics_by_dimension(
                combined_records,
                "source_group",
                "local_alert",
                "local_detection_latency_s",
            ),
            "dual_path": metrics_by_dimension(
                combined_records,
                "source_group",
                "dual_path_alert",
                "dual_path_detection_latency_s",
            ),
            "dual_path_detection": metrics_by_dimension(
                combined_records,
                "source_group",
                "dual_path_detected",
                "dual_path_detected_latency_s",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "by_source_block": {
            "falco": metrics_by_dimension(combined_records, "source_block", "falco_alert", "falco_detection_latency_s"),
            "local_fast_path": metrics_by_dimension(
                combined_records,
                "source_block",
                "local_alert",
                "local_detection_latency_s",
            ),
            "dual_path": metrics_by_dimension(
                combined_records,
                "source_block",
                "dual_path_alert",
                "dual_path_detection_latency_s",
            ),
            "dual_path_detection": metrics_by_dimension(
                combined_records,
                "source_block",
                "dual_path_detected",
                "dual_path_detected_latency_s",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "by_family": {
            "falco": metrics_by_dimension(combined_records, "family", "falco_alert", "falco_detection_latency_s"),
            "local_fast_path": metrics_by_dimension(combined_records, "family", "local_alert", "local_detection_latency_s"),
            "dual_path": metrics_by_dimension(combined_records, "family", "dual_path_alert", "dual_path_detection_latency_s"),
            "dual_path_detection": metrics_by_dimension(
                combined_records,
                "family",
                "dual_path_detected",
                "dual_path_detected_latency_s",
                action_key="dual_path_action",
                positive_actions={"ISOLATE", "ESCALATE"},
            ),
        },
        "records": combined_records,
    }

    output_path = Path(args.output).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(str(output_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
