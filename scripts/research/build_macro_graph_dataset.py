from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config
from prototype.src.proposed_bpf.graph_builder.builder import (
    build_triggered_graph,
    graph_structural_feature_vector,
    snapshot_primary_process_index,
    snapshot_process_indices,
    snapshot_to_tensors,
)
from prototype.src.proposed_bpf.graph_builder.models import GraphEdge, GraphNode, GraphSnapshot, TriggerContext


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def resolve_graph_artifact_path(raw_value: str, config: dict[str, Any]) -> Path:
    candidate = Path(str(raw_value).strip())
    if candidate.exists():
        return candidate

    runtime_dirs = ensure_runtime_dirs(config)
    raw_graph_dir = runtime_dirs["raw_graph_dir"]
    by_name = raw_graph_dir / candidate.name
    if by_name.exists():
        return by_name

    replay_runs_dir = raw_graph_dir.parent / "replay_graph_runs"
    stem = candidate.stem
    if replay_runs_dir.exists():
        exact_candidates = sorted(replay_runs_dir.rglob(candidate.name))
        if exact_candidates:
            return exact_candidates[0]
        suffix_candidates = sorted(replay_runs_dir.rglob(f"{stem}_*.json"))
        if suffix_candidates:
            return suffix_candidates[0]
    raise FileNotFoundError(f"graph artifact not found: {raw_value}")


def load_live_records(report_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    report = read_json(report_path)
    records = list(report.get("records", []))
    if not records:
        raise ValueError(f"no scenario records found in {report_path}")
    return report, records


def default_report_path(reports_dir: Path) -> Path:
    candidates = [
        reports_dir / "live_macro_ablation_runs" / "live_shared_macro_context_only_fixed.json",
        reports_dir / "live_macro_ablation_runs" / "live_shared_macro_context_only.json",
        reports_dir / "live_shared_comparison.json",
    ]
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]


def choose_macro_record(record: dict[str, Any]) -> dict[str, Any] | None:
    macro_records = list(record.get("macro_records", []))
    if not macro_records:
        return None
    for item in macro_records:
        if str(item.get("action", "")).upper() == "ISOLATE":
            return item
    return macro_records[-1]


def iter_record_graph_sources(
    record: dict[str, Any],
    *,
    selection_mode: str,
) -> list[dict[str, Any]]:
    mode = str(selection_mode or "chosen-macro-record").strip().lower() or "chosen-macro-record"
    if mode == "all-replay-paths":
        rows: list[dict[str, Any]] = []
        seen: set[str] = set()
        for index, raw_path in enumerate(record.get("replay_graph_paths") or []):
            path_value = str(raw_path or "").strip()
            if not path_value or path_value in seen:
                continue
            seen.add(path_value)
            rows.append(
                {
                    "graph_path": path_value,
                    "action": None,
                    "local_score": None,
                    "adaptive_threshold": None,
                    "local_reason_tags": [],
                    "artifact_index": index,
                    "artifact_source": "replay_graph_paths",
                }
            )
        return rows

    macro_record = choose_macro_record(record)
    if macro_record is None:
        return []
    return [
        {
            "graph_path": str(macro_record.get("graph_path", "")).strip(),
            "action": macro_record.get("action"),
            "local_score": macro_record.get("local_score"),
            "adaptive_threshold": macro_record.get("adaptive_threshold"),
            "local_reason_tags": list(macro_record.get("local_reason_tags", [])),
            "artifact_index": 0,
            "artifact_source": "chosen_macro_record",
        }
    ]


def scenario_label_id(label: str | None) -> int:
    normalized = str(label or "").strip().lower()
    return 0 if normalized in {"benign", "allow"} else 1


def parse_snapshot(snapshot_dict: dict[str, Any]) -> GraphSnapshot:
    nodes = [GraphNode(**node) for node in list(snapshot_dict.get("nodes", []))]
    edges = [GraphEdge(**edge) for edge in list(snapshot_dict.get("edges", []))]
    return GraphSnapshot(
        focus_node_id=str(snapshot_dict.get("focus_node_id", "")),
        nodes=nodes,
        edges=edges,
        metadata=dict(snapshot_dict.get("metadata", {})),
    )


def _artifact_trigger_context(artifact: dict[str, Any]) -> TriggerContext:
    payload = dict(artifact.get("payload", {}))
    return TriggerContext(
        pod_name=str(payload.get("pod_name", "unknown-pod")),
        namespace=str(payload.get("namespace", "default")),
        local_score=float(payload.get("score", 0.0)),
        binary=str(payload.get("binary", "unknown")),
        exe_path=str(payload.get("exe_path", "")),
        cwd=str(payload.get("cwd", "")),
        exe_inode=str(payload.get("exe_inode", "")),
        parent_exe=str(payload.get("parent_exe", "")),
        parent_exe_path=str(payload.get("parent_exe_path", "")),
        local_reason_tags=[str(value) for value in payload.get("local_reason_tags", [])],
        local_commands=[str(value).lower() for value in payload.get("local_commands", [])],
        file_target_templates=[str(value).lower() for value in (payload.get("file_target_templates") or payload.get("file_targets") or [])],
        network_target_templates=[str(value).lower() for value in (payload.get("network_target_templates") or payload.get("network_targets") or [])],
        container_id=str(payload.get("container_id", "")),
        node_name=str(payload.get("node_name", "")),
        timestamp=int(float(payload.get("timestamp", 0) or 0)),
    )


def snapshot_to_dict(snapshot: GraphSnapshot) -> dict[str, Any]:
    return {
        "focus_node_id": snapshot.focus_node_id,
        "nodes": [
            {
                "node_id": node.node_id,
                "kind": node.kind,
                "label": node.label,
                "features": node.features,
                "attrs": node.attrs,
            }
            for node in snapshot.nodes
        ],
        "edges": [
            {
                "source": edge.source,
                "target": edge.target,
                "kind": edge.kind,
                "attrs": edge.attrs,
            }
            for edge in snapshot.edges
        ],
        "metadata": snapshot.metadata,
    }


def build_row(
    run_report: dict[str, Any],
    scenario_record: dict[str, Any],
    graph_source: dict[str, Any],
    config: dict[str, Any],
    rebuild_from_payload: bool = False,
    focus_entity: str = "pod",
) -> dict[str, Any]:
    graph_path = resolve_graph_artifact_path(str(graph_source.get("graph_path", "")).strip(), config)
    artifact = read_json(graph_path)
    if rebuild_from_payload:
        rebuild_config = dict(config)
        graph_cfg = dict(rebuild_config.get("graph_builder", {}))
        graph_cfg["offline_payload_rebuild"] = True
        graph_cfg["max_neighbor_pods"] = 0
        graph_cfg["focus_entity"] = str(focus_entity or "pod").strip().lower() or "pod"
        rebuild_config["graph_builder"] = graph_cfg
        snapshot_obj = build_triggered_graph(_artifact_trigger_context(artifact), rebuild_config)
        snapshot = snapshot_to_dict(snapshot_obj)
    else:
        snapshot = artifact.get("snapshot", {})
        snapshot_obj = parse_snapshot(snapshot)
    x, edge_index, focus_index = snapshot_to_tensors(snapshot_obj)
    process_indices = snapshot_process_indices(snapshot_obj)
    primary_process_index = snapshot_primary_process_index(snapshot_obj)
    graph_nodes = list(snapshot.get("nodes", []))
    graph_edges = list(snapshot.get("edges", []))
    payload = dict(artifact.get("payload", {}))
    return {
        "source_report": str(run_report.get("output", "")) if run_report.get("output") else "",
        "scenario_id": scenario_record.get("scenario_id"),
        "scenario_artifact_index": int(graph_source.get("artifact_index", 0)),
        "scenario_artifact_source": str(graph_source.get("artifact_source", "unknown")),
        "label": scenario_record.get("label"),
        "label_id": scenario_label_id(scenario_record.get("label")),
        "family": scenario_record.get("family"),
        "subfamily": scenario_record.get("subfamily"),
        "benchmark_block": scenario_record.get("benchmark_block", "general"),
        "namespace": scenario_record.get("namespace"),
        "pod_name": scenario_record.get("pod_name"),
        "container_id": scenario_record.get("container_id", ""),
        "local_model_type": run_report.get("local_model_type", "unknown"),
        "local_runtime_mode": run_report.get("local_runtime_mode", "unknown"),
        "macro_runtime_mode": run_report.get("macro_runtime_mode", "unknown"),
        "local_score": float(payload.get("score", graph_source.get("local_score", 0.0) or 0.0)),
        "local_reason_tags": list(graph_source.get("local_reason_tags", [])),
        "local_commands": list(payload.get("local_commands", [])),
        "action": graph_source.get("action"),
        "adaptive_threshold": float(graph_source.get("adaptive_threshold", artifact.get("adaptive_threshold", 0.0) or 0.0) or 0.0),
        "graph_path": str(graph_path),
        "focus_node_id": snapshot.get("focus_node_id"),
        "graph_node_count": len(graph_nodes),
        "graph_edge_count": len(graph_edges),
        "x": x,
        "edge_index": edge_index,
        "focus_index": focus_index,
        "process_indices": process_indices,
        "primary_process_index": primary_process_index,
        "structural_features": graph_structural_feature_vector(snapshot_obj),
        "snapshot": snapshot,
        "indicators": artifact.get("indicators", {}),
        "rule_breakdown": artifact.get("rule_breakdown", {}),
        "graph_metadata": snapshot.get("metadata", {}),
    }


def action_label_id(action: str | None) -> int:
    normalized = str(action or "").strip().upper()
    return 0 if normalized in {"ALLOW", "RECALIBRATE"} else 1


def build_row_from_graph_artifact(
    graph_path: Path,
    config: dict[str, Any],
    rebuild_from_payload: bool = False,
    focus_entity: str = "pod",
) -> dict[str, Any]:
    artifact = read_json(graph_path)
    if rebuild_from_payload:
        rebuild_config = dict(config)
        graph_cfg = dict(rebuild_config.get("graph_builder", {}))
        graph_cfg["offline_payload_rebuild"] = True
        graph_cfg["max_neighbor_pods"] = 0
        graph_cfg["focus_entity"] = str(focus_entity or "pod").strip().lower() or "pod"
        rebuild_config["graph_builder"] = graph_cfg
        snapshot_obj = build_triggered_graph(_artifact_trigger_context(artifact), rebuild_config)
        snapshot = snapshot_to_dict(snapshot_obj)
    else:
        snapshot = dict(artifact.get("snapshot", {}))
        snapshot_obj = parse_snapshot(snapshot)
    x, edge_index, focus_index = snapshot_to_tensors(snapshot_obj)
    process_indices = snapshot_process_indices(snapshot_obj)
    primary_process_index = snapshot_primary_process_index(snapshot_obj)
    payload = dict(artifact.get("payload", {}))
    action = str(artifact.get("action", "")).strip().upper()
    metadata = dict(snapshot.get("metadata", {}))
    graph_nodes = list(snapshot.get("nodes", []))
    graph_edges = list(snapshot.get("edges", []))
    return {
        "source_report": "",
        "scenario_id": graph_path.stem,
        "label": "benign" if action_label_id(action) == 0 else "suspicious",
        "label_id": action_label_id(action),
        "family": "raw_graph_artifact",
        "subfamily": action.lower() or "unknown",
        "benchmark_block": "raw_graphs",
        "namespace": metadata.get("namespace", payload.get("namespace", "")),
        "pod_name": metadata.get("pod_name", payload.get("pod_name", "")),
        "container_id": payload.get("container_id", ""),
        "local_model_type": "unknown",
        "local_runtime_mode": "unknown",
        "macro_runtime_mode": "unknown",
        "local_score": float(payload.get("score", 0.0)),
        "local_reason_tags": list(payload.get("local_reason_tags", [])),
        "local_commands": list(payload.get("local_commands", [])),
        "action": action,
        "adaptive_threshold": float(artifact.get("adaptive_threshold", 0.0)),
        "graph_path": str(graph_path),
        "focus_node_id": snapshot.get("focus_node_id"),
        "graph_node_count": len(graph_nodes),
        "graph_edge_count": len(graph_edges),
        "x": x,
        "edge_index": edge_index,
        "focus_index": focus_index,
        "process_indices": process_indices,
        "primary_process_index": primary_process_index,
        "structural_features": graph_structural_feature_vector(snapshot_obj),
        "snapshot": snapshot,
        "indicators": artifact.get("indicators", {}),
        "rule_breakdown": artifact.get("rule_breakdown", {}),
        "graph_metadata": metadata,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build trigger-centric graph dataset from live macro artifacts")
    parser.add_argument("--config", default=None)
    parser.add_argument("--report", default=None, help="Path to a live shared comparison report or current macro-context-only run report")
    parser.add_argument("--graphs-dir", default=None, help="Directory with raw graph artifacts (*.json) to build dataset directly")
    parser.add_argument(
        "--record-graph-selection",
        default="chosen-macro-record",
        choices=("chosen-macro-record", "all-replay-paths"),
        help="How to select graph artifacts from each scenario record when building from a report",
    )
    parser.add_argument("--rebuild-from-payload", action="store_true", help="Rebuild graph snapshots from artifact payload using current graph builder")
    parser.add_argument("--focus-entity", default="pod", help="Focus entity for rebuilt snapshots: pod or process")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    output_path = Path(args.output) if args.output else ROOT_DIR / "prototype" / "datasets" / "graph_snapshots.live.jsonl"

    rows: list[dict[str, Any]] = []
    skipped = 0
    summary_source = ""
    if args.graphs_dir:
        graphs_dir = Path(args.graphs_dir)
        summary_source = str(graphs_dir)
        for graph_path in sorted(graphs_dir.glob("*.json")):
            try:
                rows.append(
                    build_row_from_graph_artifact(
                        graph_path,
                        config,
                        rebuild_from_payload=args.rebuild_from_payload,
                        focus_entity=args.focus_entity,
                    )
                )
            except Exception:
                skipped += 1
        if not rows:
            raise ValueError(f"no graph dataset rows could be built from {graphs_dir}")
    else:
        default_report = default_report_path(dirs["reports_dir"])
        report_path = Path(args.report) if args.report else default_report
        summary_source = str(report_path)
        run_report, records = load_live_records(report_path)
        for record in records:
            graph_sources = iter_record_graph_sources(record, selection_mode=args.record_graph_selection)
            if not graph_sources:
                skipped += 1
                continue
            for graph_source in graph_sources:
                try:
                    rows.append(
                        build_row(
                            run_report,
                            record,
                            graph_source,
                            config,
                            rebuild_from_payload=args.rebuild_from_payload,
                            focus_entity=args.focus_entity,
                        )
                    )
                except FileNotFoundError:
                    skipped += 1

        if not rows:
            raise ValueError(f"no graph dataset rows could be built from {report_path}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    summary = {
        "source": summary_source,
        "output": str(output_path),
        "rows": len(rows),
        "skipped": skipped,
        "record_graph_selection": str(args.record_graph_selection),
        "rebuild_from_payload": bool(args.rebuild_from_payload),
        "focus_entity": str(args.focus_entity),
        "labels": sorted({str(row.get('label', 'unknown')) for row in rows}),
        "families": sorted({str(row.get('family', 'unknown')) for row in rows}),
        "blocks": sorted({str(row.get('benchmark_block', 'general')) for row in rows}),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
