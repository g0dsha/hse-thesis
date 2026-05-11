from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Analyze correlation hints in macro replay report.")
    parser.add_argument("--report", required=True, type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))

    hint_counts: Counter[str] = Counter()
    scenario_map: dict[str, list[str]] = defaultdict(list)

    for scenario in report.get("scenarios", []):
        scenario_id = str(scenario.get("scenario_id", "unknown"))
        seen_hints: set[str] = set()
        for artifact in scenario.get("artifact_results", []):
            decision_details = artifact.get("decision_details") or {}
            hint = str(decision_details.get("correlation_hint", "none"))
            hint_counts[hint] += 1
            if hint and hint not in seen_hints:
                scenario_map[hint].append(scenario_id)
                seen_hints.add(hint)

    summary = {
        "report": str(args.report),
        "hint_counts": dict(sorted(hint_counts.items(), key=lambda item: (-item[1], item[0]))),
        "hint_scenarios": {hint: sorted(values) for hint, values in sorted(scenario_map.items())},
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
