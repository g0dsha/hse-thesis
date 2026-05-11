from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[4]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

import torch

from prototype.scripts.runtime_config import display_path, load_runtime_config, resolve_path
from prototype.src.proposed_bpf.local_model_service.neural_model import (
    compute_threshold,
    load_neural_artifacts,
    model_metadata_path,
    preprocess_batch,
    squared_distances,
)


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def filter_rows(rows: list[dict], label: str) -> list[dict]:
    return [row for row in rows if str(row.get("label", "")).strip().lower() == label]


def main() -> int:
    parser = argparse.ArgumentParser(description="Calibrate neural local threshold on benign one-class corpus")
    parser.add_argument("--config", default=None)
    parser.add_argument("--dataset", default=None)
    parser.add_argument("--quantile", type=float, default=0.95)
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    training_cfg = config.get("training", {})
    dataset_dir = resolve_path(training_cfg.get("dataset_dir", "datasets"))
    dataset_path = Path(args.dataset) if args.dataset else dataset_dir / "local_runtime.benign_calibration.jsonl"
    calibration_dir = resolve_path(training_cfg.get("calibration_dir", "artifacts/calibration"))
    metadata_path = model_metadata_path(calibration_dir)

    rows = read_jsonl(dataset_path)
    if not rows:
        raise ValueError(f"no calibration rows found in {dataset_path}")

    model, metadata = load_neural_artifacts(metadata_path)
    token_vocab = metadata.get("token_vocab", {})
    seq_length = int(metadata.get("architecture", {}).get("seq_length", 64))
    benign_rows = filter_rows(rows, "benign")
    drift_rows = filter_rows(rows, "benign_drift")
    calibration_rows = benign_rows or rows
    inputs = preprocess_batch(calibration_rows, seq_length=seq_length, token_vocab=token_vocab)
    center = torch.tensor(metadata.get("center", []), dtype=torch.float32)
    threshold = compute_threshold(model, inputs, center, quantile=args.quantile)

    with torch.no_grad():
        distances = squared_distances(model(inputs), center).cpu()
    drift_band_upper = None
    drift_q95 = None
    drift_max = None
    if drift_rows:
        drift_inputs = preprocess_batch(drift_rows, seq_length=seq_length, token_vocab=token_vocab)
        with torch.no_grad():
            drift_distances = squared_distances(model(drift_inputs), center).cpu()
        drift_q95 = float(torch.quantile(drift_distances, 0.95).item())
        drift_max = float(torch.max(drift_distances).item())
        drift_band_upper = float(drift_q95 / max(float(threshold), 1e-6))

    metadata["threshold"] = float(threshold)
    metadata["effective_threshold"] = float(threshold)
    metadata["threshold_quantile"] = float(args.quantile)
    metadata["calibration_dataset"] = display_path(dataset_path)
    metadata["calibration_samples"] = len(calibration_rows)
    metadata["calibration_benign_samples"] = len(benign_rows)
    metadata["calibration_benign_drift_samples"] = len(drift_rows)
    metadata["calibration_threshold_source"] = "benign_only" if benign_rows else "mixed"
    metadata["calibration_distance_mean"] = float(torch.mean(distances).item())
    metadata["calibration_distance_max"] = float(torch.max(distances).item())
    if drift_q95 is not None:
        metadata["drift_distance_q95"] = drift_q95
        metadata["drift_distance_max"] = drift_max
        metadata["drift_band_upper"] = drift_band_upper
    metadata_path.write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")

    print(
        json.dumps(
            {
                "metadata_path": str(metadata_path),
                "dataset": display_path(dataset_path),
                "calibration_samples": len(calibration_rows),
                "benign_samples": len(benign_rows),
                "benign_drift_samples": len(drift_rows),
                "threshold": float(threshold),
                "distance_mean": metadata["calibration_distance_mean"],
                "distance_max": metadata["calibration_distance_max"],
                "drift_band_upper": drift_band_upper,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
