from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import display_path, load_runtime_config, resolve_path


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def normalize_row(row: dict[str, Any], source: str, label: str) -> dict[str, Any] | None:
    syscall_ids = row.get("syscall_ids", [])
    timestamps_ms = row.get("timestamps_ms", [])
    if not syscall_ids or not timestamps_ms:
        return None
    binaries = row.get("binaries") or ([row.get("binary")] * len(syscall_ids) if row.get("binary") else [])
    commands = row.get("commands") or binaries
    return {
        "pod_name": row.get("pod_name", "unknown"),
        "namespace": row.get("namespace", "default"),
        "binary": row.get("binary") or (binaries[-1] if binaries else ""),
        "binaries": binaries,
        "commands": commands,
        "exe_path": row.get("exe_path") or row.get("binary") or (binaries[-1] if binaries else ""),
        "parent_exe": row.get("parent_exe", ""),
        "parent_exe_path": row.get("parent_exe_path", ""),
        "file_target_templates": row.get("file_target_templates", []),
        "network_target_templates": row.get("network_target_templates", []),
        "syscall_ids": syscall_ids,
        "timestamps_ms": timestamps_ms,
        "label": label,
        "source": source,
    }


def dedupe(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for row in rows:
        key = json.dumps(
            {
                "binary": row.get("binary"),
                "binaries": row.get("binaries", []),
                "commands": row.get("commands", []),
                "exe_path": row.get("exe_path"),
                "parent_exe": row.get("parent_exe"),
                "parent_exe_path": row.get("parent_exe_path"),
                "file_target_templates": row.get("file_target_templates", []),
                "network_target_templates": row.get("network_target_templates", []),
                "syscall_ids": row.get("syscall_ids", []),
                "timestamps_ms": row.get("timestamps_ms", []),
                "label": row.get("label"),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    return unique


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build benign train/calibration corpora for neural local model")
    parser.add_argument("--config", default=None)
    parser.add_argument("--train-output", default=None)
    parser.add_argument("--calibration-output", default=None)
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dataset_dir = resolve_path(config.get("training", {}).get("dataset_dir", "datasets"))
    train_output = Path(args.train_output) if args.train_output else dataset_dir / "local_runtime.benign_train.jsonl"
    calibration_output = Path(args.calibration_output) if args.calibration_output else dataset_dir / "local_runtime.benign_calibration.jsonl"

    train_rows: list[dict[str, Any]] = []
    calibration_rows: list[dict[str, Any]] = []

    sample_path = dataset_dir / "local_runtime.sample.jsonl"
    for row in read_jsonl(sample_path):
        normalized = normalize_row(row, display_path(sample_path), "benign")
        if normalized:
            train_rows.append(normalized)
            calibration_rows.append(normalized)

    comparison_path = dataset_dir / "comparison_scenarios.jsonl"
    for row in read_jsonl(comparison_path):
        label = str(row.get("label", ""))
        if label == "benign":
            normalized = normalize_row(row, display_path(comparison_path), "benign")
            if normalized:
                train_rows.append(normalized)
                calibration_rows.append(normalized)
        elif label == "benign_drift":
            normalized = normalize_row(row, display_path(comparison_path), "benign_drift")
            if normalized:
                calibration_rows.append(normalized)

    boutique_live_path = dataset_dir / "local_runtime.boutique_live.jsonl"
    for row in read_jsonl(boutique_live_path):
        normalized = normalize_row(row, display_path(boutique_live_path), "benign")
        if normalized:
            normalized["service_role"] = row.get("service_role", "")
            train_rows.append(normalized)
            calibration_rows.append(normalized)

    raw_dir = resolve_path(config.get("environment", {}).get("raw_results_dir", "artifacts/raw"))
    for path in sorted(raw_dir.glob("*.jsonl")):
        for row in read_jsonl(path):
            label = str(row.get("label", ""))
            if label not in {"benign", "benign_drift"}:
                continue
            normalized = normalize_row(row, display_path(path), label)
            if normalized:
                if label == "benign":
                    train_rows.append(normalized)
                calibration_rows.append(normalized)

    train_rows = dedupe(train_rows)
    calibration_rows = dedupe(calibration_rows)
    write_jsonl(train_output, train_rows)
    write_jsonl(calibration_output, calibration_rows)

    print(
        json.dumps(
            {
                "train_output": display_path(train_output),
                "calibration_output": display_path(calibration_output),
                "train_rows": len(train_rows),
                "calibration_rows": len(calibration_rows),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
