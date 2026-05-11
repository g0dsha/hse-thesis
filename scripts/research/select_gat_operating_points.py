from __future__ import annotations

import argparse
import json
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Select recommended operating points from a GAT threshold sweep.")
    parser.add_argument("--sweep", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args()


def choose_best_balanced(rows: list[dict]) -> dict:
    return max(rows, key=lambda row: (float(row.get("balanced_accuracy", 0.0)), -float(row.get("fpr", 1.0))))


def choose_high_recall(rows: list[dict]) -> dict:
    candidates = [row for row in rows if float(row.get("precision", 0.0)) >= 0.6]
    if not candidates:
        candidates = rows
    return max(candidates, key=lambda row: (float(row.get("recall", 0.0)), -float(row.get("fpr", 1.0))))


def choose_low_fpr(rows: list[dict]) -> dict:
    candidates = [row for row in rows if float(row.get("recall", 0.0)) >= 0.5]
    if not candidates:
        candidates = rows
    return max(candidates, key=lambda row: (-float(row.get("fpr", 1.0)), float(row.get("balanced_accuracy", 0.0))))


def compact(row: dict) -> dict:
    return {
        key: row.get(key)
        for key in ("threshold", "tp", "fp", "tn", "fn", "precision", "recall", "fpr", "balanced_accuracy")
    }


def main() -> int:
    args = parse_args()
    sweep = json.loads(args.sweep.read_text(encoding="utf-8"))
    result = {
        "source_sweep": str(args.sweep),
        "recommended_operating_points": {
            "balanced": compact(choose_best_balanced(sweep)),
            "high_recall": compact(choose_high_recall(sweep)),
            "low_fpr": compact(choose_low_fpr(sweep)),
        },
    }
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
