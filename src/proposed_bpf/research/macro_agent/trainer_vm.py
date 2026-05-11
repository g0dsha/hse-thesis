import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GATConv
import json
import os
import time
import numpy as np
from collections import Counter

from prototype.src.proposed_bpf.macro_agent.scoring import macro_score_from_distance
from prototype.src.proposed_bpf.graph_builder.builder import STRUCTURAL_FEATURE_VECTOR_KEYS

# --- GAT ARCHITECTURE (Must match controller) ---
INPUT_DIM = 64
HIDDEN_DIM = 24
LATENT_DIM = 16
AUX_DIM = len(STRUCTURAL_FEATURE_VECTOR_KEYS)

class GATAnomalyDetector(nn.Module):
    def __init__(self, in_channels, hidden_channels, out_channels):
        super(GATAnomalyDetector, self).__init__()
        self.conv1 = GATConv(in_channels, hidden_channels, heads=2, concat=True)
        self.conv2 = GATConv(hidden_channels * 2, out_channels, heads=1, concat=False)
        self.fc = nn.Linear(out_channels, out_channels)
        self.score_head = nn.Linear(out_channels, 1)
        self.aux_score_head = nn.Linear(out_channels + AUX_DIM, 1)

    def forward(self, x, edge_index):
        x = F.elu(self.conv1(x, edge_index))
        x = self.conv2(x, edge_index)
        x = self.fc(x)
        return F.normalize(x, p=2, dim=1) # L2 Normalization for stable SVDD


def _load_samples(data_dict: dict) -> list[dict]:
    samples = data_dict.get("samples")
    if isinstance(samples, list) and samples:
        return [sample for sample in samples if isinstance(sample, dict)]

    # Backward compatibility with the old single-snapshot format.
    if "x" in data_dict and "edge_index" in data_dict:
        return [
            {
                "x": data_dict["x"],
                "edge_index": data_dict["edge_index"],
                "focus_index": 0,
                "label": 0,
                "metadata": {"legacy_single_snapshot": True},
            }
        ]
    return []


def _tensorize_sample(sample: dict) -> tuple[torch.Tensor, torch.Tensor, int, int]:
    x = torch.tensor(sample["x"], dtype=torch.float)
    edge_index = torch.tensor(sample["edge_index"], dtype=torch.long)
    focus_index = int(sample.get("focus_index", 0))
    label = _normalize_label(sample.get("label", sample.get("label_id", 0)))
    return x, edge_index, focus_index, label


def _normalize_label(value) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return 1 if int(value) != 0 else 0
    text = str(value).strip().lower()
    if text in {"1", "true", "malicious", "suspicious", "attack", "anomalous"}:
        return 1
    return 0


def _embedding_target(outputs: torch.Tensor, sample: dict) -> torch.Tensor:
    objective = str(os.environ.get("PROTO_GAT_OBJECTIVE", "focus")).strip().lower() or "focus"
    primary_process_index = sample.get("primary_process_index")
    process_indices = [int(value) for value in sample.get("process_indices", []) if isinstance(value, int)]
    if objective in {"process", "process-primary", "primary-process"} and isinstance(primary_process_index, int):
        if 0 <= primary_process_index < outputs.shape[0]:
            return outputs[primary_process_index]
    if objective in {"process-mean", "process-centered", "process_centered"} and process_indices:
        valid = [idx for idx in process_indices if 0 <= idx < outputs.shape[0]]
        if valid:
            return torch.mean(outputs[valid], dim=0)
    focus_index = int(sample.get("focus_index", 0))
    return outputs[focus_index]


def _focus_embedding(model: GATAnomalyDetector, sample: dict) -> torch.Tensor:
    x, edge_index, focus_index, _ = _tensorize_sample(sample)
    outputs = model(x, edge_index)
    return _embedding_target(outputs, sample)


def _runtime_style_distance(model: GATAnomalyDetector, sample: dict) -> float:
    x, edge_index, _, _ = _tensorize_sample(sample)
    outputs = model(x, edge_index)
    batch_mean = torch.mean(outputs, dim=0)
    compensated_outputs = outputs - batch_mean
    target = _embedding_target(compensated_outputs, sample)
    return float(torch.sum(target**2).item())


def _sample_probability(model: GATAnomalyDetector, sample: dict) -> float:
    x, edge_index, _, _ = _tensorize_sample(sample)
    outputs = model(x, edge_index)
    target = _embedding_target(outputs, sample)
    if _use_structural_aux():
        aux = _structural_feature_tensor(sample)
        head_input = torch.cat([target, aux], dim=0)
        logit = model.aux_score_head(head_input).reshape(())
    else:
        logit = model.score_head(target).reshape(())
    return float(torch.sigmoid(logit).item())


def _use_structural_aux() -> bool:
    raw = str(os.environ.get("PROTO_GAT_USE_STRUCTURAL_AUX", "")).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _structural_feature_tensor(sample: dict) -> torch.Tensor:
    raw = sample.get("structural_features") or []
    values = [float(value) for value in raw[:AUX_DIM]]
    if len(values) < AUX_DIM:
        values.extend([0.0] * (AUX_DIM - len(values)))
    return torch.tensor(values, dtype=torch.float)


def _family_weights() -> dict[str, float]:
    raw = str(os.environ.get("PROTO_GAT_FAMILY_WEIGHTS", "")).strip()
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return {str(key): float(value) for key, value in parsed.items()}
        except Exception:
            pass
    return {
        "credential_access": 1.35,
        "remote_exec": 1.25,
        "context_sensitive": 1.30,
        "benign_drift_vs_steady_attack": 1.20,
    }


def _sample_family(sample: dict) -> str:
    value = sample.get("family")
    if value:
        return str(value)
    metadata = sample.get("metadata") or {}
    return str(metadata.get("family", ""))


def _sample_scenario_key(sample: dict) -> str:
    value = sample.get("scenario_id")
    if value:
        return str(value)
    metadata = sample.get("metadata") or {}
    scenario_id = metadata.get("scenario_id")
    if scenario_id:
        return str(scenario_id)
    graph_path = sample.get("graph_path")
    if graph_path:
        return str(graph_path)
    return "unknown-scenario"


def _scenario_sample_counts(samples: list[dict]) -> dict[str, int]:
    counts = Counter(_sample_scenario_key(sample) for sample in samples)
    return {str(key): int(value) for key, value in counts.items()}


def _sample_weight(
    sample: dict,
    family_weights: dict[str, float],
    scenario_counts: dict[str, int] | None = None,
    scenario_balance_power: float = 0.0,
) -> float:
    family = _sample_family(sample)
    weight = float(family_weights.get(family, 1.0))
    if scenario_counts and scenario_balance_power > 0.0:
        scenario_key = _sample_scenario_key(sample)
        count = max(1, int(scenario_counts.get(scenario_key, 1)))
        weight *= float(count) ** (-float(scenario_balance_power))
    return weight


def _focal_binary_loss(logits: torch.Tensor, labels: torch.Tensor, pos_weight: torch.Tensor, gamma: float) -> torch.Tensor:
    bce = F.binary_cross_entropy_with_logits(logits, labels, pos_weight=pos_weight, reduction="none")
    probs = torch.sigmoid(logits)
    pt = torch.where(labels > 0.5, probs, 1.0 - probs)
    modulating = (1.0 - pt).pow(max(float(gamma), 0.0))
    return modulating * bce


def _classifier_loss_vector(
    logits: torch.Tensor,
    labels: torch.Tensor,
    *,
    pos_weight: torch.Tensor,
    classifier_loss_name: str,
    focal_gamma: float,
) -> torch.Tensor:
    if classifier_loss_name == "focal":
        return _focal_binary_loss(logits, labels, pos_weight=pos_weight, gamma=focal_gamma)
    return F.binary_cross_entropy_with_logits(logits, labels, pos_weight=pos_weight, reduction="none")


def _macro_score_from_distance(distance: float, p95: float, p99: float) -> float:
    return macro_score_from_distance(distance=float(distance), p95=float(p95), p99=float(p99))


def _calibrate_decision_threshold(model: GATAnomalyDetector, samples: list[dict], distance_stats: dict[str, float]) -> dict[str, float]:
    labeled: list[tuple[float, int]] = []
    p95 = float(distance_stats["p95"])
    p99 = float(distance_stats["p99"])
    score_mode = str(os.environ.get("PROTO_GAT_SCORE_MODE", "distance")).strip().lower() or "distance"
    with torch.no_grad():
        for sample in samples:
            _, _, _, label = _tensorize_sample(sample)
            if score_mode == "classifier":
                score = _sample_probability(model, sample)
            else:
                x, edge_index, _, _ = _tensorize_sample(sample)
                outputs = model(x, edge_index)
                batch_mean = torch.mean(outputs, dim=0)
                compensated_outputs = outputs - batch_mean
                target = _embedding_target(compensated_outputs, sample)
                dist = float(torch.sum(target**2).item())
                score = _macro_score_from_distance(dist, p95, p99)
            labeled.append((score, int(label)))

    thresholds = sorted({0.0, 0.25, 0.5, 0.75, 1.0, *[round(score, 6) for score, _ in labeled]})
    best = {
        "decision_threshold_score": 0.75,
        "balanced_accuracy": 0.0,
        "precision": 0.0,
        "recall": 0.0,
        "fpr": 1.0,
    }
    for threshold in thresholds:
        tp = fp = tn = fn = 0
        for score, label in labeled:
            pred = 1 if score >= threshold else 0
            if pred == 1 and label == 1:
                tp += 1
            elif pred == 1 and label == 0:
                fp += 1
            elif pred == 0 and label == 0:
                tn += 1
            else:
                fn += 1
        tpr = tp / (tp + fn) if (tp + fn) else 0.0
        tnr = tn / (tn + fp) if (tn + fp) else 0.0
        balanced_accuracy = (tpr + tnr) / 2.0
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tpr
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        candidate = {
            "decision_threshold_score": float(threshold),
            "balanced_accuracy": float(balanced_accuracy),
            "precision": float(precision),
            "recall": float(recall),
            "fpr": float(fpr),
        }
        if (
            candidate["balanced_accuracy"] > best["balanced_accuracy"]
            or (
                candidate["balanced_accuracy"] == best["balanced_accuracy"]
                and candidate["fpr"] < best["fpr"]
            )
        ):
            best = candidate
    best["score_mode"] = score_mode
    return best


def run_training():
    if not os.path.exists("telemetry_snapshot.json"):
        print("[ERROR] No telemetry data found on VM.")
        return

    # Load data from snapshot
    with open("telemetry_snapshot.json", "r") as f:
        data_dict = json.load(f)

    samples = _load_samples(data_dict)
    if not samples:
        print("[ERROR] No graph samples found in training snapshot.")
        return

    benign_samples = [sample for sample in samples if _normalize_label(sample.get("label", sample.get("label_id", 0))) == 0]
    if not benign_samples:
        print("[ERROR] No benign graph samples available for GAT calibration.")
        return

    sample_nodes = sum(len(sample.get("x", [])) for sample in benign_samples)
    sample_edges = sum(len(sample.get("edge_index", [[], []])[0]) for sample in benign_samples)
    print(f"[*] Training on {len(benign_samples)} benign graph samples ({sample_nodes} nodes, {sample_edges} edges in total)...")

    model = GATAnomalyDetector(INPUT_DIM, HIDDEN_DIM, LATENT_DIM)
    optimizer = torch.optim.Adam(model.parameters(), lr=0.01)

    # Deep SVDD Calibration
    model.train()
    with torch.no_grad():
        initial_focus_vectors = [_focus_embedding(model, sample) for sample in benign_samples]
        center = torch.stack(initial_focus_vectors).mean(dim=0)

    epochs = max(1, int(os.environ.get("PROTO_GAT_EPOCHS", "50")))
    for epoch in range(epochs):
        optimizer.zero_grad()
        focus_losses = []
        for sample in benign_samples:
            focus_vec = _focus_embedding(model, sample)
            focus_losses.append(torch.sum((focus_vec - center) ** 2))
        loss = torch.stack(focus_losses).mean()
        loss.backward()
        optimizer.step()
        if epoch % 10 == 0:
            print(f"  Epoch {epoch}, Loss: {loss.item():.6f}")

    training_mode = str(os.environ.get("PROTO_GAT_TRAINING_MODE", "svdd")).strip().lower() or "svdd"
    score_mode = str(os.environ.get("PROTO_GAT_SCORE_MODE", "distance")).strip().lower() or "distance"
    classifier_loss = None
    supervised_epochs = max(0, int(os.environ.get("PROTO_GAT_SUPERVISED_EPOCHS", "30")))
    if training_mode in {"hybrid-supervised", "supervised", "supervised-head"} or score_mode == "classifier":
        model.train()
        pos_count = sum(_normalize_label(sample.get("label", sample.get("label_id", 0))) for sample in samples)
        neg_count = max(1, len(samples) - pos_count)
        pos_weight = torch.tensor([neg_count / max(pos_count, 1)], dtype=torch.float)
        classifier_loss_name = str(os.environ.get("PROTO_GAT_CLASSIFIER_LOSS", "bce")).strip().lower() or "bce"
        focal_gamma = float(os.environ.get("PROTO_GAT_FOCAL_GAMMA", "2.0"))
        family_weights = _family_weights()
        scenario_balance_power = max(0.0, float(os.environ.get("PROTO_GAT_SCENARIO_BALANCE_POWER", "0.0")))
        scenario_counts = _scenario_sample_counts(samples) if scenario_balance_power > 0.0 else {}
        supervised_optimizer = torch.optim.Adam(model.parameters(), lr=0.005)
        alpha = float(os.environ.get("PROTO_GAT_SVDD_ALPHA", "0.25"))
        for epoch in range(supervised_epochs):
            supervised_optimizer.zero_grad()
            logits = []
            labels = []
            sample_weights = []
            benign_penalties = []
            for sample in samples:
                x, edge_index, _, _ = _tensorize_sample(sample)
                outputs = model(x, edge_index)
                target = _embedding_target(outputs, sample)
                if _use_structural_aux():
                    aux = _structural_feature_tensor(sample)
                    logits.append(model.aux_score_head(torch.cat([target, aux], dim=0)).reshape(()))
                else:
                    logits.append(model.score_head(target).reshape(()))
                labels.append(float(_normalize_label(sample.get("label", sample.get("label_id", 0)))))
                sample_weights.append(
                    _sample_weight(
                        sample,
                        family_weights,
                        scenario_counts=scenario_counts,
                        scenario_balance_power=scenario_balance_power,
                    )
                )
                if _normalize_label(sample.get("label", sample.get("label_id", 0))) == 0:
                    benign_penalties.append(torch.sum((target - center) ** 2))
            logit_tensor = torch.stack(logits)
            label_tensor = torch.tensor(labels, dtype=torch.float)
            weight_tensor = torch.tensor(sample_weights, dtype=torch.float)
            cls_vector = _classifier_loss_vector(
                logit_tensor,
                label_tensor,
                pos_weight=pos_weight,
                classifier_loss_name=classifier_loss_name,
                focal_gamma=focal_gamma,
            )
            cls_loss = torch.sum(cls_vector * weight_tensor) / max(float(torch.sum(weight_tensor).item()), 1e-6)
            svdd_penalty = torch.stack(benign_penalties).mean() if benign_penalties else torch.tensor(0.0)
            classifier_loss = cls_loss + (alpha * svdd_penalty if training_mode == "hybrid-supervised" else 0.0)
            classifier_loss.backward()
            supervised_optimizer.step()
            if epoch % 10 == 0:
                print(f"  Supervised epoch {epoch}, Loss: {classifier_loss.item():.6f}")

    model.eval()
    with torch.no_grad():
        distances = np.array([_runtime_style_distance(model, sample) for sample in benign_samples], dtype=float)

    distance_stats = {
        "min": float(np.min(distances)),
        "max": float(np.max(distances)),
        "mean": float(np.mean(distances)),
        "std": float(np.std(distances)),
        "p90": float(np.quantile(distances, 0.90)),
        "p95": float(np.quantile(distances, 0.95)),
        "p99": float(np.quantile(distances, 0.99)),
    }
    threshold_stats = _calibrate_decision_threshold(model, samples, distance_stats)

    # Output calibration results
    results = {
        "center": center.detach().numpy().tolist(),
        "model_state": {k: v.cpu().detach().numpy().tolist() for k, v in model.state_dict().items()},
        "timestamp": time.time(),
        "stats": {
            "samples": len(samples),
            "benign_samples": len(benign_samples),
            "nodes_total": sample_nodes,
            "edges_total": sample_edges,
            "epochs": epochs,
            "supervised_epochs": supervised_epochs if classifier_loss is not None else 0,
            "objective": str(os.environ.get("PROTO_GAT_OBJECTIVE", "focus")).strip().lower() or "focus",
            "training_mode": training_mode,
            "score_mode": score_mode,
            "use_structural_aux": _use_structural_aux(),
            "classifier_loss_name": classifier_loss_name if classifier_loss is not None else None,
            "focal_gamma": focal_gamma if classifier_loss is not None and classifier_loss_name == "focal" else None,
            "family_weights": family_weights if classifier_loss is not None else None,
            "scenario_balance_power": scenario_balance_power if classifier_loss is not None else None,
            "scenario_count_min": (min(scenario_counts.values()) if classifier_loss is not None and scenario_counts else None),
            "scenario_count_max": (max(scenario_counts.values()) if classifier_loss is not None and scenario_counts else None),
            "scenario_count_unique": (len(scenario_counts) if classifier_loss is not None and scenario_counts else None),
            "final_loss": loss.item(),
            "final_classifier_loss": None if classifier_loss is None else float(classifier_loss.item()),
        },
        "distance_stats": distance_stats,
        "decision_threshold": threshold_stats,
    }
    
    with open("gat_model_profile_vm.json", "w") as f:
        json.dump(results, f, indent=4)
    
    print("[SUCCESS] Training complete on Linux VM.")

if __name__ == "__main__":
    run_training()
