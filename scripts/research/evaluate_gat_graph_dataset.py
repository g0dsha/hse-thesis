from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import torch

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.src.proposed_bpf.macro_agent.scoring import (
    calibrated_macro_score,
    decision_threshold_from_profile,
)
from prototype.src.proposed_bpf.research.macro_agent import trainer_vm


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate GAT graph dataset against a saved profile.")
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--target", default="focus", choices=("focus", "primary-process", "process-centered"))
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--sweep-output", type=Path, default=None)
    return parser.parse_args()


def load_rows(dataset_path: Path) -> list[dict]:
    rows: list[dict] = []
    for line in dataset_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def normalize_label(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return 1 if int(value) != 0 else 0
    text = str(value).strip().lower()
    if text in {"1", "true", "malicious", "suspicious", "attack", "anomalous"}:
        return 1
    return 0


def select_target_embedding(outputs: torch.Tensor, row: dict, target: str) -> torch.Tensor:
    focus_index = int(row.get("focus_index", 0))
    primary_process_index = row.get("primary_process_index")
    process_indices = [int(value) for value in row.get("process_indices", []) if isinstance(value, int)]

    if target == "primary-process" and isinstance(primary_process_index, int):
        if 0 <= primary_process_index < outputs.shape[0]:
            return outputs[primary_process_index]

    if target == "process-centered":
        valid = [idx for idx in process_indices if 0 <= idx < outputs.shape[0]]
        if valid:
            return torch.mean(outputs[valid], dim=0)
        if isinstance(primary_process_index, int) and 0 <= primary_process_index < outputs.shape[0]:
            return outputs[primary_process_index]

    return outputs[focus_index]


def row_distance(model: trainer_vm.GATAnomalyDetector, row: dict, target: str) -> float:
    x = torch.tensor(row["x"], dtype=torch.float)
    edge_index = torch.tensor(row["edge_index"], dtype=torch.long)
    outputs = model(x, edge_index)
    compensated_outputs = outputs - torch.mean(outputs, dim=0)
    target_embedding = select_target_embedding(compensated_outputs, row, target)
    return float(torch.sum(target_embedding**2).item())


def row_probability(model: trainer_vm.GATAnomalyDetector, row: dict, target: str, params: dict) -> float:
    x = torch.tensor(row["x"], dtype=torch.float)
    edge_index = torch.tensor(row["edge_index"], dtype=torch.long)
    outputs = model(x, edge_index)
    target_embedding = select_target_embedding(outputs, row, target)
    stats = params or {}
    use_structural_aux = bool((stats.get("stats") or {}).get("use_structural_aux", False))
    if use_structural_aux:
        aux = trainer_vm._structural_feature_tensor(row)
        return float(torch.sigmoid(model.aux_score_head(torch.cat([target_embedding, aux], dim=0)).reshape(())).item())
    return float(torch.sigmoid(model.score_head(target_embedding).reshape(())).item())


def main() -> int:
    args = parse_args()
    params = json.loads(args.profile.read_text(encoding="utf-8"))
    rows = load_rows(args.dataset)

    model = trainer_vm.GATAnomalyDetector(trainer_vm.INPUT_DIM, trainer_vm.HIDDEN_DIM, trainer_vm.LATENT_DIM)
    state_dict = {key: torch.tensor(value) for key, value in params["model_state"].items()}
    model.load_state_dict(state_dict, strict=False)
    model.eval()

    threshold = float(args.threshold) if args.threshold is not None else decision_threshold_from_profile(params)
    score_mode = str((params.get("stats") or {}).get("score_mode", "distance")).strip().lower() or "distance"

    score_values: list[float] = []
    distance_values: list[float] = []
    scored_samples: list[dict] = []

    with torch.no_grad():
        for row in rows:
            label = normalize_label(row.get("label", row.get("label_id", 0)))
            if score_mode == "classifier":
                distance = 0.0
                score = row_probability(model, row, args.target, params)
            else:
                distance = row_distance(model, row, args.target)
                score = calibrated_macro_score(distance, params=params, profile=None)
            score_values.append(float(score))
            distance_values.append(float(distance))
            scored_samples.append(
                {
                    "scenario_id": row.get("scenario_id"),
                    "label_id": label,
                    "macro_score": float(score),
                    "distance": float(distance),
                }
            )

    def evaluate_threshold(value: float) -> dict:
        tp = fp = tn = fn = 0
        samples: list[dict] = []
        for sample in scored_samples:
            pred = 1 if float(sample["macro_score"]) >= float(value) else 0
            label = int(sample["label_id"])
            if pred == 1 and label == 1:
                tp += 1
            elif pred == 1 and label == 0:
                fp += 1
            elif pred == 0 and label == 0:
                tn += 1
            else:
                fn += 1
            sample_row = dict(sample)
            sample_row["predicted_label"] = pred
            samples.append(sample_row)
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        tnr = tn / (tn + fp) if (tn + fp) else 0.0
        balanced_accuracy = (recall + tnr) / 2.0
        return {
            "threshold": float(value),
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "fpr": fpr,
            "balanced_accuracy": balanced_accuracy,
            "samples": samples,
        }

    result = evaluate_threshold(threshold)

    sweep = None
    if args.sweep_output is not None:
        thresholds = sorted({0.0, 0.25, 0.5, 0.75, 1.0, *[round(value, 6) for value in score_values]})
        sweep = [evaluate_threshold(value) for value in thresholds]
        args.sweep_output.write_text(json.dumps(sweep, ensure_ascii=False, indent=2), encoding="utf-8")

    result.update(
        {
            "dataset": str(args.dataset),
            "profile": str(args.profile),
            "target": args.target,
            "score_mode": score_mode,
            "distance_min": min(distance_values) if distance_values else None,
            "distance_max": max(distance_values) if distance_values else None,
            "score_min": min(score_values) if score_values else None,
            "score_max": max(score_values) if score_values else None,
            "sweep_output": str(args.sweep_output) if args.sweep_output is not None else None,
        }
    )
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("tp", "fp", "tn", "fn", "precision", "recall", "fpr", "balanced_accuracy", "score_min", "score_max", "threshold")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
