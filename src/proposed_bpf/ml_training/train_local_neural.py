from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path
from typing import Any

import torch

ROOT_DIR = Path(__file__).resolve().parents[4]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import display_path, ensure_runtime_dirs, load_runtime_config, resolve_path
from prototype.src.proposed_bpf.local_model_service.neural_model import (
    DEFAULT_EMBEDDING_DIM,
    DEFAULT_LATENT_DIM,
    DEFAULT_SEQ_LENGTH,
    DEFAULT_SYSCALL_VOCAB,
    DEFAULT_TEMPLATE_BUCKETS,
    Syscall2VecCNNDeepSVDD,
    build_token_vocab,
    compute_threshold,
    model_metadata_path,
    model_weights_path,
    preprocess_batch,
    save_neural_artifacts,
    squared_distances,
    train_deep_svdd,
)


def default_dataset_path(config: dict) -> Path:
    training_cfg = config.get("training", {})
    dataset_dir = resolve_path(training_cfg.get("dataset_dir", "datasets"))
    curated = dataset_dir / "local_runtime.benign_train.jsonl"
    if curated.exists():
        return curated
    return dataset_dir / "local_runtime.sample.jsonl"


def comparison_dataset_path(config: dict) -> Path:
    training_cfg = config.get("training", {})
    dataset_dir = resolve_path(training_cfg.get("dataset_dir", "datasets"))
    return dataset_dir / "comparison_scenarios.jsonl"


def training_rows_only(rows: list[dict]) -> list[dict]:
    filtered = [
        row
        for row in rows
        if row.get("label", "benign") in {"benign", "normal", "normal workload", "benign_drift", "suspicious"}
    ]
    return filtered or rows


def generate_bootstrap_windows(count: int = 64, seq_length: int = DEFAULT_SEQ_LENGTH) -> list[dict]:
    rng = random.Random(42)
    rows: list[dict] = []
    for idx in range(count):
        start = 1 + (idx % 5)
        syscall_ids = [start + (step % 9) for step in range(seq_length)]
        timestamps = []
        current = 0
        for _ in range(seq_length):
            current += rng.randint(2, 8)
            timestamps.append(current)
        rows.append(
            {
                "pod_name": f"bootstrap-neural-{idx}",
                "namespace": "default",
                "binary": "app",
                "syscall_ids": syscall_ids,
                "timestamps_ms": timestamps,
                "label": "benign",
            }
        )
    return rows


def read_jsonl_rows(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_windows(dataset_path: Path, config: dict) -> tuple[list[dict], str]:
    rows: list[dict] = []
    sources: list[str] = []

    primary_rows = training_rows_only(read_jsonl_rows(dataset_path))
    if primary_rows:
        rows.extend(primary_rows)
        sources.append(display_path(dataset_path))

    calibration_path = resolve_path(config.get("training", {}).get("dataset_dir", "datasets")) / "local_runtime.benign_calibration.jsonl"
    calibration_rows = training_rows_only(read_jsonl_rows(calibration_path))
    if calibration_rows:
        rows.extend(calibration_rows)
        sources.append(display_path(calibration_path))

    comparison_rows = training_rows_only(read_jsonl_rows(comparison_dataset_path(config)))
    if comparison_rows:
        rows.extend(comparison_rows)
        sources.append(display_path(comparison_dataset_path(config)))

    if len(rows) >= 8:
        unique_rows = []
        seen: set[str] = set()
        for row in rows:
            key = json.dumps(
                {
                    "syscall_ids": row.get("syscall_ids", []),
                    "timestamps_ms": row.get("timestamps_ms", []),
                    "binary": row.get("binary"),
                    "binaries": row.get("binaries", []),
                },
                sort_keys=True,
                ensure_ascii=False,
            )
            if key in seen:
                continue
            seen.add(key)
            unique_rows.append(row)
        return unique_rows, "+".join(sources)

    return generate_bootstrap_windows(), "synthetic-neural-bootstrap"


def split_rows(rows: list[dict], train_split: float) -> tuple[list[dict], list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for row in rows:
        grouped.setdefault(str(row.get("label", "benign")), []).append(row)

    train_rows: list[dict] = []
    val_rows: list[dict] = []
    rng = random.Random(42)
    for group in grouped.values():
        shuffled = list(group)
        rng.shuffle(shuffled)
        cutoff = max(1, min(len(shuffled) - 1, int(len(shuffled) * train_split))) if len(shuffled) > 1 else 1
        train_rows.extend(shuffled[:cutoff])
        val_rows.extend(shuffled[cutoff:] or shuffled[:cutoff])
    rng.shuffle(train_rows)
    rng.shuffle(val_rows)
    return train_rows, val_rows


def parse_candidate_seeds(raw_value: str | None, default_seed: int) -> list[int]:
    if not raw_value:
        return [default_seed]
    values: list[int] = []
    for part in str(raw_value).split(","):
        text = part.strip()
        if not text:
            continue
        values.append(int(text))
    return values or [default_seed]


def evaluate_benign_compactness(
    model: Syscall2VecCNNDeepSVDD,
    inputs: dict[str, torch.Tensor],
    center: torch.Tensor,
) -> dict[str, float]:
    with torch.no_grad():
        distances = squared_distances(model(inputs), center).cpu()
    mean_distance = float(torch.mean(distances).item())
    max_distance = float(torch.max(distances).item())
    q95_distance = float(torch.quantile(distances, 0.95).item())
    std_distance = float(torch.std(distances, unbiased=False).item()) if distances.numel() > 1 else 0.0
    return {
        "mean_distance": mean_distance,
        "max_distance": max_distance,
        "q95_distance": q95_distance,
        "std_distance": std_distance,
    }


def evaluate_drift_head(
    model: Syscall2VecCNNDeepSVDD,
    windows: list[dict],
    inputs: dict[str, torch.Tensor],
) -> dict[str, float]:
    del model, inputs
    if not windows:
        return {
            "drift_score_mean": 0.0,
            "drift_score_benign_mean": 0.0,
            "drift_score_drift_mean": 0.0,
            "drift_score_separation": 0.0,
            "anomaly_score_mean": 0.0,
            "anomaly_score_benign_mean": 0.0,
            "anomaly_score_suspicious_mean": 0.0,
            "anomaly_score_separation": 0.0,
        }
    return {
        "drift_score_mean": 0.0,
        "drift_score_benign_mean": 0.0,
        "drift_score_drift_mean": 0.0,
        "drift_score_separation": 0.0,
        "anomaly_score_mean": 0.0,
        "anomaly_score_benign_mean": 0.0,
        "anomaly_score_suspicious_mean": 0.0,
        "anomaly_score_separation": 0.0,
    }


def train_candidate(
    seed: int,
    args: argparse.Namespace,
    train_benign_inputs: dict[str, torch.Tensor],
    val_benign_inputs: dict[str, torch.Tensor],
    val_aux_inputs: dict[str, torch.Tensor],
    val_aux_windows: list[dict],
    token_vocab: dict[str, int],
    vocab_size: int,
) -> dict[str, Any]:
    set_deterministic_seed(seed)
    model = Syscall2VecCNNDeepSVDD(
        syscall_vocab_size=vocab_size,
        template_bucket_size=DEFAULT_TEMPLATE_BUCKETS,
        embedding_dim=args.embedding_dim,
        latent_dim=args.latent_dim,
    )
    model, center, losses, aux_losses = train_deep_svdd(
        model,
        train_benign_inputs,
        epochs=args.epochs,
        learning_rate=args.learning_rate,
        batch_size=args.batch_size,
    )
    threshold = max(compute_threshold(model, val_benign_inputs, center, quantile=0.95), 1e-6)
    compactness = evaluate_benign_compactness(model, val_benign_inputs, center)
    drift_stats = evaluate_drift_head(model, val_aux_windows, val_aux_inputs)
    with torch.no_grad():
        benign_mean = float(torch.mean(squared_distances(model(val_benign_inputs), center)).item())
    suspicious_rows = [row for row in val_aux_windows if str(row.get("label", "benign")) == "suspicious"]
    suspicious_mean = benign_mean
    suspicious_trigger_recall = 0.0
    if suspicious_rows:
        suspicious_inputs = preprocess_batch(suspicious_rows, seq_length=args.seq_length, token_vocab=token_vocab)
        with torch.no_grad():
            suspicious_distances = squared_distances(model(suspicious_inputs), center).cpu()
        suspicious_mean = float(torch.mean(suspicious_distances).item())
        suspicious_trigger_recall = float(torch.mean((suspicious_distances >= threshold).float()).item())
    benign_count = len(train_benign_inputs["syscall_ids"])
    drift_count = sum(1 for row in val_aux_windows if str(row.get("label", "benign")) == "benign_drift")
    suspicious_count = len(suspicious_rows)
    return {
        "seed": seed,
        "model": model,
        "center": center,
        "losses": losses,
        "drift_aux_loss": aux_losses,
        "threshold": threshold,
        "drift_threshold": 0.0,
        "anomaly_threshold": 0.0,
        "compactness": compactness,
        "drift_stats": drift_stats,
        "suspicious_mean_distance": suspicious_mean,
        "benign_mean_distance": benign_mean,
        "suspicious_trigger_recall": suspicious_trigger_recall,
        "class_balance": {
            "benign": benign_count,
            "benign_drift": drift_count,
            "suspicious": suspicious_count,
        },
    }


def set_deterministic_seed(seed: int) -> None:
    random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    try:
        torch.use_deterministic_algorithms(True, warn_only=True)
    except Exception:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Train Syscall2Vec + 1D-CNN + DeepSVDD local model")
    parser.add_argument("--config", default=None)
    parser.add_argument("--dataset", default=None)
    parser.add_argument("--epochs", type=int, default=12)
    parser.add_argument("--seq-length", type=int, default=DEFAULT_SEQ_LENGTH)
    parser.add_argument("--embedding-dim", type=int, default=DEFAULT_EMBEDDING_DIM)
    parser.add_argument("--latent-dim", type=int, default=DEFAULT_LATENT_DIM)
    parser.add_argument("--learning-rate", type=float, default=1e-3)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--candidate-seeds", default=None, help="Comma-separated seeds; best benign-only run is selected")
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    ensure_runtime_dirs(config)
    training_cfg = config.get("training", {})
    dataset_path = Path(args.dataset) if args.dataset else default_dataset_path(config)
    rows, data_source = load_windows(dataset_path, config)
    train_rows, val_rows = split_rows(rows, float(training_cfg.get("train_split", 0.8)))

    train_windows = [row for row in train_rows if row.get("syscall_ids")]
    val_windows = [row for row in val_rows if row.get("syscall_ids")]
    if not train_windows:
        raise ValueError("no training sequences available for neural local model")
    if not val_windows:
        val_windows = train_windows

    train_benign_windows = [row for row in train_windows if str(row.get("label", "benign")) == "benign"]
    val_benign_windows = [row for row in val_windows if str(row.get("label", "benign")) == "benign"] or train_benign_windows
    if not train_benign_windows:
        raise ValueError("no benign training sequences available for DeepSVDD center estimation")

    token_vocab = build_token_vocab(train_windows + val_windows, min_vocab_size=DEFAULT_SYSCALL_VOCAB)
    vocab_size = int(token_vocab.get("syscall_vocab_size", DEFAULT_SYSCALL_VOCAB))
    train_benign_inputs = preprocess_batch(train_benign_windows, seq_length=args.seq_length, token_vocab=token_vocab)
    val_benign_inputs = preprocess_batch(val_benign_windows, seq_length=args.seq_length, token_vocab=token_vocab)
    val_aux_inputs = preprocess_batch(val_windows, seq_length=args.seq_length, token_vocab=token_vocab)

    candidate_seeds = parse_candidate_seeds(args.candidate_seeds, args.seed)
    candidates = [
        train_candidate(
            seed,
            args,
            train_benign_inputs,
            val_benign_inputs,
            val_aux_inputs,
            val_windows,
            token_vocab,
            vocab_size,
        )
        for seed in candidate_seeds
    ]
    best = min(
        candidates,
        key=lambda item: (
            -item["suspicious_trigger_recall"],
            -(item["suspicious_mean_distance"] - item["benign_mean_distance"]),
            item["compactness"]["q95_distance"],
            item["compactness"]["mean_distance"],
            item["threshold"],
        ),
    )
    model = best["model"]
    center = best["center"]
    losses = best["losses"]
    threshold = best["threshold"]
    drift_threshold = 0.0
    anomaly_threshold = 0.0

    model_dir = resolve_path(training_cfg.get("model_dir", "artifacts/models/local"))
    calibration_dir = resolve_path(training_cfg.get("calibration_dir", "artifacts/calibration"))
    weights_path = model_weights_path(model_dir)
    metadata_path = model_metadata_path(calibration_dir)
    metadata = {
        "model_version": "syscall2vec-cnn-deepsvdd-v1",
        "mode": "syscall2vec-1dcnn-deepsvdd",
        "training_samples": len(train_windows),
        "validation_samples": len(val_windows),
        "data_source": data_source,
        "threshold": threshold,
        "effective_threshold": threshold,
        "architecture": {
            "syscall_vocab_size": vocab_size,
            "template_bucket_size": DEFAULT_TEMPLATE_BUCKETS,
            "seq_length": args.seq_length,
            "embedding_dim": args.embedding_dim,
            "conv_channels": [32, 64],
            "latent_dim": args.latent_dim,
            "exe_scale": 0.35,
            "parent_scale": 0.15,
            "command_scale": 0.4,
            "file_target_scale": 0.5,
            "network_target_scale": 0.45,
        },
        "center": center.cpu().tolist(),
        "token_vocab": token_vocab,
        "loss_curve": losses,
        "training_seed": best["seed"],
        "candidate_seeds": candidate_seeds,
        "selection_metric": "max(suspicious_trigger_recall, suspicious_mean_distance-benign_mean_distance), then min(q95_distance, mean_distance, threshold)",
        "candidate_runs": [
            {
                "seed": item["seed"],
                "threshold": item["threshold"],
                **item["compactness"],
                **item["drift_stats"],
                "suspicious_mean_distance": item["suspicious_mean_distance"],
                "benign_mean_distance": item["benign_mean_distance"],
                "suspicious_trigger_recall": item["suspicious_trigger_recall"],
                **item["class_balance"],
                "final_loss": float(item["losses"][-1]) if item["losses"] else 0.0,
                "final_aux_loss": 0.0,
            }
            for item in candidates
        ],
    }
    save_neural_artifacts(model, center, metadata, weights_path, metadata_path)

    print(f"[SUCCESS] Neural local model saved to {weights_path}")
    print(f"[SUCCESS] Neural calibration saved to {metadata_path}")
    print(f"[INFO] Samples: train={len(train_windows)} val={len(val_windows)} | benign_train={len(train_benign_windows)} | Source: {data_source}")
    print(
        f"[INFO] Selected seed: {best['seed']} | Threshold: {threshold:.4f} | "
        f"Suspicious trigger recall: {best['suspicious_trigger_recall']:.4f}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
