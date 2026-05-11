from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))


def decision_bucket(record: dict[str, Any]) -> str:
    label = str(record.get("label", "")).strip().lower()
    detected = bool(record.get("dual_path_detected", False))
    if label == "benign" and detected:
        return "fp"
    if label != "benign" and not detected:
        return "fn"
    if label == "benign" and not detected:
        return "tn"
    return "tp"


def compact_macro_summary(record: dict[str, Any]) -> dict[str, Any]:
    macros = list(record.get("macro_records") or [])
    if not macros:
        return {}
    last = macros[-1]
    return {
        "local_score": last.get("local_score"),
        "action": last.get("action"),
        "combined_score": last.get("combined_score"),
        "adaptive_threshold": last.get("adaptive_threshold"),
        "indicators": last.get("indicators", {}),
        "rule_breakdown": last.get("rule_breakdown", {}),
    }


def markdown_report(report: dict[str, Any], fp_records: list[dict[str, Any]], fn_records: list[dict[str, Any]]) -> str:
    lines: list[str] = []
    lines.append("# Graph Value Live Error Audit")
    lines.append("")
    lines.append(f"- Source report: `{report['source_report']}`")
    lines.append(f"- FP count: `{len(fp_records)}`")
    lines.append(f"- FN count: `{len(fn_records)}`")
    lines.append("")
    lines.append("## False Positives")
    lines.append("")
    if not fp_records:
        lines.append("- none")
    for item in fp_records:
        lines.append(f"- `{item['scenario_id']}`")
        lines.append(f"  label: benign")
        lines.append(f"  execution: `{item.get('execution_result','')[:240]}`")
        lines.append(f"  macro: `{json.dumps(item.get('macro_summary', {}), ensure_ascii=False)}`")
    lines.append("")
    lines.append("## False Negatives")
    lines.append("")
    if not fn_records:
        lines.append("- none")
    for item in fn_records:
        lines.append(f"- `{item['scenario_id']}`")
        lines.append(f"  label: suspicious")
        lines.append(f"  execution: `{item.get('execution_result','')[:240]}`")
        lines.append(f"  macro: `{json.dumps(item.get('macro_summary', {}), ensure_ascii=False)}`")
    lines.append("")
    lines.append("## Interpretation")
    lines.append("")
    lines.append("- `FP` currently concentrate on benign writable-path / script-execution maintenance activity.")
    lines.append("- `FN` currently concentrate on suspicious scenarios where graph/context indicators stay near-zero despite clear local novelty.")
    lines.append("- The macro layer is still strongest on service-account and credential-followed-by-network chains; it remains weak on host-probe and namespace-tooling style escape analogs.")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze FP/FN errors in graph_value live validation report")
    parser.add_argument("--report", required=True)
    parser.add_argument("--json-output", required=True)
    parser.add_argument("--md-output", required=True)
    args = parser.parse_args()

    report_path = Path(args.report).resolve()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    records = list(report.get("records", []))

    fp_records: list[dict[str, Any]] = []
    fn_records: list[dict[str, Any]] = []
    for record in records:
        bucket = decision_bucket(record)
        item = {
            "scenario_id": record.get("scenario_id"),
            "label": record.get("label"),
            "subfamily": record.get("subfamily"),
            "execution_result": record.get("execution_result"),
            "falco_alert": record.get("falco_alert"),
            "local_alert": record.get("local_alert"),
            "dual_path_detected": record.get("dual_path_detected"),
            "dual_path_action": record.get("dual_path_action"),
            "macro_summary": compact_macro_summary(record),
        }
        if bucket == "fp":
            fp_records.append(item)
        elif bucket == "fn":
            fn_records.append(item)

    result = {
        "source_report": str(report_path),
        "fp_count": len(fp_records),
        "fn_count": len(fn_records),
        "false_positives": fp_records,
        "false_negatives": fn_records,
    }

    json_output = Path(args.json_output).resolve()
    md_output = Path(args.md_output).resolve()
    json_output.parent.mkdir(parents=True, exist_ok=True)
    md_output.parent.mkdir(parents=True, exist_ok=True)
    json_output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    md_output.write_text(markdown_report(result, fp_records, fn_records), encoding="utf-8")
    print(str(json_output))
    print(str(md_output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
