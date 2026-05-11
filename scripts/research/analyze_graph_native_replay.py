#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean


def _outcome(label_id: int, predicted_label: int) -> str:
    if label_id == 1 and predicted_label == 1:
        return "TP"
    if label_id == 0 and predicted_label == 0:
        return "TN"
    if label_id == 0 and predicted_label == 1:
        return "FP"
    return "FN"


def _avg(rows: list[dict], key: str) -> float | None:
    values = [row[key] for row in rows if isinstance(row.get(key), (int, float))]
    if not values:
        return None
    return float(mean(values))


def build_analysis(report: dict) -> dict:
    artifact_rows: list[dict] = []
    scenario_rows: list[dict] = []
    scenario_counter: Counter[str] = Counter()
    active_relief_counter: Counter[str] = Counter()
    scenario_family_counter: Counter[tuple[str, str]] = Counter()

    for scenario in report.get("scenarios", []):
        scenario_id = str(scenario.get("scenario_id", "unknown"))
        label_id = int(scenario.get("label_id", 0))
        predicted_label = int(scenario.get("predicted_label", 0))
        outcome = _outcome(label_id, predicted_label)
        family = scenario_id.split("-", 1)[0] if "-" in scenario_id else scenario_id
        scenario_counter[outcome] += 1
        scenario_family_counter[(outcome, family)] += 1

        scenario_scores = []
        scenario_structural = []
        scenario_local = []
        scenario_relief = []

        for artifact in scenario.get("artifact_results", []):
            details = artifact.get("decision_details") or {}
            relief = details.get("graph_context_relief") or {}
            active_relief = sorted(
                key for key, value in relief.items() if key != "total" and isinstance(value, (int, float)) and value > 0
            )
            active_relief_key = ",".join(active_relief) if active_relief else "none"
            active_relief_counter[f"{outcome}:{active_relief_key}"] += 1

            row = {
                "scenario_id": scenario_id,
                "family": family,
                "label_id": label_id,
                "predicted_label": predicted_label,
                "outcome": outcome,
                "action": artifact.get("action"),
                "score": details.get("graph_native_score", artifact.get("macro_score")),
                "raw_score": details.get("graph_native_raw_score"),
                "structural_score": details.get("structural_score"),
                "local_norm": details.get("graph_native_local_norm"),
                "threshold": details.get("graph_native_threshold"),
                "relief_total": relief.get("total"),
                "active_relief": active_relief,
                "graph_path": artifact.get("graph_path"),
            }
            artifact_rows.append(row)
            if isinstance(row["score"], (int, float)):
                scenario_scores.append(float(row["score"]))
            if isinstance(row["structural_score"], (int, float)):
                scenario_structural.append(float(row["structural_score"]))
            if isinstance(row["local_norm"], (int, float)):
                scenario_local.append(float(row["local_norm"]))
            if isinstance(row["relief_total"], (int, float)):
                scenario_relief.append(float(row["relief_total"]))

        scenario_rows.append(
            {
                "scenario_id": scenario_id,
                "family": family,
                "label_id": label_id,
                "predicted_label": predicted_label,
                "outcome": outcome,
                "scenario_action": scenario.get("scenario_action"),
                "artifact_count": len(scenario.get("artifact_results", [])),
                "avg_score": float(mean(scenario_scores)) if scenario_scores else None,
                "avg_structural_score": float(mean(scenario_structural)) if scenario_structural else None,
                "avg_local_norm": float(mean(scenario_local)) if scenario_local else None,
                "avg_relief_total": float(mean(scenario_relief)) if scenario_relief else None,
            }
        )

    artifact_summary = {}
    for outcome in ("TP", "FP", "TN", "FN"):
        rows = [row for row in artifact_rows if row["outcome"] == outcome]
        artifact_summary[outcome] = {
            "count": len(rows),
            "avg_score": _avg(rows, "score"),
            "avg_raw_score": _avg(rows, "raw_score"),
            "avg_structural_score": _avg(rows, "structural_score"),
            "avg_local_norm": _avg(rows, "local_norm"),
            "avg_relief_total": _avg(rows, "relief_total"),
        }

    scenario_summary = {}
    for outcome in ("TP", "FP", "TN", "FN"):
        rows = [row for row in scenario_rows if row["outcome"] == outcome]
        scenario_summary[outcome] = {
            "count": len(rows),
            "avg_score": _avg(rows, "avg_score"),
            "avg_structural_score": _avg(rows, "avg_structural_score"),
            "avg_local_norm": _avg(rows, "avg_local_norm"),
            "avg_relief_total": _avg(rows, "avg_relief_total"),
        }

    top_fp = sorted(
        (row for row in scenario_rows if row["outcome"] == "FP"),
        key=lambda row: (row["avg_score"] is not None, row["avg_score"]),
        reverse=True,
    )[:20]
    top_fn = sorted(
        (row for row in scenario_rows if row["outcome"] == "FN"),
        key=lambda row: (row["avg_score"] is not None, row["avg_score"] if row["avg_score"] is not None else -1.0),
        reverse=True,
    )[:20]

    families_by_outcome: dict[str, list[dict]] = defaultdict(list)
    for (outcome, family), count in scenario_family_counter.items():
        families_by_outcome[outcome].append({"family": family, "count": count})
    for outcome in families_by_outcome:
        families_by_outcome[outcome].sort(key=lambda row: (-row["count"], row["family"]))

    return {
        "mode": report.get("mode"),
        "target": report.get("target"),
        "profile": report.get("profile"),
        "scenario_metrics": {
            "tp": report.get("tp"),
            "fp": report.get("fp"),
            "tn": report.get("tn"),
            "fn": report.get("fn"),
            "precision": report.get("precision"),
            "recall": report.get("recall"),
            "fpr": report.get("fpr"),
            "balanced_accuracy": report.get("balanced_accuracy"),
        },
        "scenario_summary": scenario_summary,
        "artifact_summary": artifact_summary,
        "scenario_counts": dict(scenario_counter),
        "active_relief_counts": dict(active_relief_counter),
        "families_by_outcome": dict(families_by_outcome),
        "top_fp_scenarios": top_fp,
        "top_fn_scenarios": top_fn,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze graph-native replay report.")
    parser.add_argument("--report", required=True, help="Path to graph-native replay JSON report.")
    parser.add_argument("--output", help="Optional output path. Defaults to <report>.analysis.json")
    args = parser.parse_args()

    report_path = Path(args.report).resolve()
    with report_path.open("r", encoding="utf-8") as handle:
        report = json.load(handle)

    analysis = build_analysis(report)
    output_path = Path(args.output).resolve() if args.output else report_path.with_suffix(".analysis.json")
    output_path.write_text(json.dumps(analysis, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"report": str(report_path), "analysis": str(output_path)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
