from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import GATConv

from prototype.scripts.runtime_config import load_runtime_config, resolve_path
from prototype.src.proposed_bpf.graph_builder.builder import snapshot_to_tensors
from prototype.src.proposed_bpf.graph_builder.models import GraphEdge, GraphNode, GraphSnapshot

INPUT_DIM = 64
HIDDEN_DIM = 24
LATENT_DIM = 16


def quantile(values: list[float], q: float) -> float:
    ordered = sorted(float(value) for value in values)
    if not ordered:
        raise ValueError("empty values")
    if len(ordered) == 1:
        return ordered[0]
    position = q * (len(ordered) - 1)
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


class ClusterGAT(torch.nn.Module):
    def __init__(self, in_channels: int, hidden_channels: int, out_channels: int):
        super().__init__()
        self.conv1 = GATConv(in_channels, hidden_channels, heads=2, concat=True)
        self.conv2 = GATConv(hidden_channels * 2, out_channels, heads=1, concat=False)
        self.fc = nn.Linear(out_channels, out_channels)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor) -> torch.Tensor:
        x = F.elu(self.conv1(x, edge_index))
        x = self.conv2(x, edge_index)
        x = self.fc(x)
        return F.normalize(x, p=2, dim=1)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Calibrate macro graph distance profile from benign graph artifacts.")
    parser.add_argument(
        "--report",
        action="append",
        dest="reports",
        required=True,
        help="Path to a live comparison report JSON. Can be specified multiple times.",
    )
    parser.add_argument(
        "--output",
        default="prototype/artifacts/calibration/macro_distance_profile.json",
        help="Output path for the calibrated macro distance profile.",
    )
    return parser.parse_args()


def load_model_params() -> dict:
    config = load_runtime_config()
    training_cfg = config.get("training", {})
    calibration_dir = resolve_path(training_cfg.get("calibration_dir", "artifacts/calibration"))
    paths = [
        Path(__file__).resolve().parents[1] / "src/proposed_bpf/macro_agent/model_params.json",
        calibration_dir / "gat_model_profile.json",
    ]
    for path in paths:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    raise FileNotFoundError("macro model_params.json not found")


def load_model(params: dict) -> ClusterGAT:
    model = ClusterGAT(INPUT_DIM, HIDDEN_DIM, LATENT_DIM)
    state_dict = {k: torch.tensor(v) for k, v in params["model_state"].items()}
    model.load_state_dict(state_dict)
    model.eval()
    return model


def graph_artifact_from_file(path: Path) -> tuple[dict, GraphSnapshot]:
    data = json.loads(path.read_text(encoding="utf-8"))
    snapshot_data = data["snapshot"]
    nodes = [GraphNode(**node) for node in snapshot_data["nodes"]]
    edges = [GraphEdge(**edge) for edge in snapshot_data["edges"]]
    snapshot = GraphSnapshot(
        focus_node_id=snapshot_data["focus_node_id"],
        nodes=nodes,
        edges=edges,
        metadata=snapshot_data.get("metadata", {}),
    )
    return data, snapshot


def graph_paths_from_record(record: dict) -> list[Path]:
    paths = [Path(value) for value in record.get("replay_graph_paths", []) if value]
    if paths:
        return paths
    macro_records = record.get("macro_records", []) or []
    return [Path(item["graph_path"]) for item in macro_records if item.get("graph_path")]


def benign_records_from_report(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    records = data.get("records", [])
    return [record for record in records if record.get("label") == "benign"]


def graph_distance(model: ClusterGAT, artifact: dict, snapshot: GraphSnapshot) -> float:
    x_raw, edge_raw, focus_index = snapshot_to_tensors(snapshot)
    x = torch.tensor(x_raw, dtype=torch.float32)
    edge_index = torch.tensor(edge_raw, dtype=torch.long)
    local_score = float((artifact.get("payload") or {}).get("score", 0.0))
    if local_score > 0.9 and focus_index < len(x):
        x[focus_index] = -x[focus_index]
    with torch.no_grad():
        outputs = model(x, edge_index)
        batch_mean = torch.mean(outputs, dim=0)
        compensated_outputs = outputs - batch_mean
        node_output = compensated_outputs[focus_index]
        return float(torch.sum(node_output**2).item())


def main() -> int:
    args = parse_args()
    params = load_model_params()
    model = load_model(params)

    distances: list[float] = []
    source_graphs: list[str] = []
    for raw_report in args.reports:
        report_path = Path(raw_report).resolve()
        for record in benign_records_from_report(report_path):
            for graph_path in graph_paths_from_record(record):
                if not graph_path.exists():
                    continue
                artifact, snapshot = graph_artifact_from_file(graph_path)
                distances.append(graph_distance(model, artifact, snapshot))
                source_graphs.append(str(graph_path))

    if not distances:
        raise SystemExit("No benign graph artifacts found for calibration")

    profile = {
        "profile_version": "macro-distance-v1",
        "selected_graphs": len(source_graphs),
        "source_reports": [str(Path(value).resolve()) for value in args.reports],
        "min": float(min(distances)),
        "max": float(max(distances)),
        "mean": float(statistics.fmean(distances)),
        "std": float(statistics.pstdev(distances) if len(distances) > 1 else 0.0),
        "p90": float(quantile(distances, 0.90)),
        "p95": float(quantile(distances, 0.95)),
        "p99": float(quantile(distances, 0.99)),
        "examples": source_graphs[:10],
    }

    output_path = Path(args.output).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(profile, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(profile, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
