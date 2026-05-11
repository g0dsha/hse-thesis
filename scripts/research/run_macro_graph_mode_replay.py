from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[3]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))


POSITIVE_ACTIONS = {"ESCALATE", "ISOLATE"}
ACTION_SEVERITY = {"ALLOW": 0, "RECALIBRATE": 1, "ESCALATE": 2, "ISOLATE": 3, None: -1}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Replay graph artifacts through macro graph runtime modes.")
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--mode", required=True, choices=("macro-graph-only", "macro-graph-fusion"))
    parser.add_argument("--target", default="process-centered", choices=("focus", "primary-process", "process-centered"))
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--fusion-macro-weight", type=float)
    parser.add_argument("--fusion-structural-weight", type=float)
    parser.add_argument("--fusion-correlation-weight", type=float)
    parser.add_argument("--fusion-local-weight", type=float)
    parser.add_argument("--graph-only-macro-weight", type=float)
    parser.add_argument("--graph-only-structural-weight", type=float)
    parser.add_argument("--graph-only-correlation-weight", type=float)
    parser.add_argument(
        "--scenario-aggregation",
        default="artifact-action-max",
        choices=("artifact-action-max", "score-redundancy-penalty"),
    )
    parser.add_argument("--aggregation-soft-threshold", type=float, default=0.45)
    parser.add_argument("--aggregation-redundancy-penalty", type=float, default=0.04)
    parser.add_argument("--aggregation-penalty-cap", type=float, default=0.12)
    return parser.parse_args()


def normalize_label(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return 1 if int(value) != 0 else 0
    return 0 if str(value).strip().lower() == "benign" else 1


def strongest_action(actions: list[str | None]) -> str | None:
    if not actions:
        return None
    return max(actions, key=lambda value: ACTION_SEVERITY.get(value, -1))


def action_to_prediction(action: str | None) -> int:
    return 1 if action in POSITIVE_ACTIONS else 0


def _artifact_score(artifact_result: dict) -> float:
    try:
        return float(((artifact_result.get("decision_details") or {}).get("graph_native_score")) or -1.0)
    except Exception:
        return -1.0


def _artifact_threshold(artifact_result: dict) -> float | None:
    try:
        value = ((artifact_result.get("decision_details") or {}).get("graph_native_threshold"))
        return None if value is None else float(value)
    except Exception:
        return None


def _artifact_signature(artifact_result: dict) -> tuple[str, ...]:
    decision_details = artifact_result.get("decision_details") or {}
    process_explanations = decision_details.get("process_explanations") or []
    motifs = sorted(
        {
            str(motif).strip().lower()
            for item in process_explanations
            for motif in (item.get("motifs") or [])
            if str(motif).strip()
        }
    )
    return tuple(motifs)


def aggregate_scenario_score(
    artifact_results: list[dict],
    *,
    mode: str,
    soft_threshold: float,
    redundancy_penalty: float,
    penalty_cap: float,
) -> dict[str, object]:
    if not artifact_results:
        return {
            "mode": mode,
            "score": -1.0,
            "threshold": None,
            "details": {"artifact_count": 0},
        }

    thresholds = [value for value in (_artifact_threshold(item) for item in artifact_results) if value is not None]
    scenario_threshold = max(thresholds) if thresholds else None
    scores = [_artifact_score(item) for item in artifact_results]
    base_score = max(scores) if scores else -1.0

    if mode == "artifact-action-max":
        return {
            "mode": mode,
            "score": float(base_score),
            "threshold": scenario_threshold,
            "details": {
                "artifact_count": len(artifact_results),
                "base_score": float(base_score),
            },
        }

    signatures = [
        _artifact_signature(item)
        for item, score in zip(artifact_results, scores)
        if score >= soft_threshold
    ]
    redundancy = 0
    if signatures:
        counts: dict[tuple[str, ...], int] = {}
        for signature in signatures:
            counts[signature] = int(counts.get(signature, 0)) + 1
        redundancy = sum(max(0, count - 1) for count in counts.values())
    penalty = min(float(penalty_cap), float(redundancy_penalty) * float(redundancy))
    adjusted_score = max(0.0, float(base_score) - penalty)
    return {
        "mode": mode,
        "score": float(adjusted_score),
        "threshold": scenario_threshold,
        "details": {
            "artifact_count": len(artifact_results),
            "base_score": float(base_score),
            "redundancy_count": int(redundancy),
            "penalty": float(penalty),
            "soft_threshold": float(soft_threshold),
            "redundancy_penalty": float(redundancy_penalty),
            "penalty_cap": float(penalty_cap),
        },
    }


def main() -> int:
    args = parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))

    macro_agent_dir = ROOT_DIR / "prototype" / "src" / "proposed_bpf" / "macro_agent"
    model_params_path = macro_agent_dir / "model_params.json"
    model_params_backup = model_params_path.read_text(encoding="utf-8") if model_params_path.exists() else None
    shutil.copyfile(args.profile, model_params_path)

    try:
        os.environ["PROTO_MACRO_RUNTIME_MODE"] = args.mode
        os.environ["PROTO_GAT_INFERENCE_TARGET"] = args.target
        if args.fusion_macro_weight is not None:
            os.environ["PROTO_GRAPH_FUSION_MACRO_WEIGHT"] = str(args.fusion_macro_weight)
        if args.fusion_structural_weight is not None:
            os.environ["PROTO_GRAPH_FUSION_STRUCTURAL_WEIGHT"] = str(args.fusion_structural_weight)
        if args.fusion_correlation_weight is not None:
            os.environ["PROTO_GRAPH_FUSION_CORRELATION_WEIGHT"] = str(args.fusion_correlation_weight)
        if args.fusion_local_weight is not None:
            os.environ["PROTO_GRAPH_FUSION_LOCAL_WEIGHT"] = str(args.fusion_local_weight)
        if args.graph_only_macro_weight is not None:
            os.environ["PROTO_GRAPH_ONLY_MACRO_WEIGHT"] = str(args.graph_only_macro_weight)
        if args.graph_only_structural_weight is not None:
            os.environ["PROTO_GRAPH_ONLY_STRUCTURAL_WEIGHT"] = str(args.graph_only_structural_weight)
        if args.graph_only_correlation_weight is not None:
            os.environ["PROTO_GRAPH_ONLY_CORRELATION_WEIGHT"] = str(args.graph_only_correlation_weight)
        module = importlib.import_module("prototype.src.proposed_bpf.macro_agent.gat_trigger")
        module = importlib.reload(module)
        client = module.app.test_client()

        scenario_rows: list[dict] = []
        tp = fp = tn = fn = 0
        overall_tp = overall_fp = overall_tn = overall_fn = 0
        invalid_suspicious = 0
        invalid_breakdown: dict[str, int] = {}

        for record in report.get("records", []):
            artifact_results: list[dict] = []
            actions: list[str | None] = []
            for graph_path in record.get("replay_graph_paths") or []:
                path = Path(graph_path)
                if not path.exists():
                    continue
                artifact = json.loads(path.read_text(encoding="utf-8"))
                payload = dict(artifact.get("payload") or {})
                response = client.post("/api/v1/trigger", json=payload)
                data = response.get_json() or {}
                action = data.get("action")
                actions.append(action)
                artifact_results.append(
                    {
                        "graph_path": str(path),
                        "status_code": int(response.status_code),
                        "action": action,
                        "macro_score": data.get("macro_score"),
                        "combined_score": data.get("combined_score"),
                        "decision_details": data.get("decision_details"),
                    }
                )

            aggregation = aggregate_scenario_score(
                artifact_results,
                mode=args.scenario_aggregation,
                soft_threshold=float(args.aggregation_soft_threshold),
                redundancy_penalty=float(args.aggregation_redundancy_penalty),
                penalty_cap=float(args.aggregation_penalty_cap),
            )
            scenario_score = float(aggregation["score"])
            scenario_threshold = aggregation.get("threshold")
            if args.scenario_aggregation == "artifact-action-max":
                scenario_action = strongest_action(actions)
                pred = action_to_prediction(scenario_action)
            else:
                pred = 0
                if scenario_threshold is not None and scenario_score >= float(scenario_threshold):
                    pred = 1
                scenario_action = strongest_action([action for action in actions if action in POSITIVE_ACTIONS]) if pred else "ALLOW"
            label_id = normalize_label(record.get("label"))
            if pred == 1 and label_id == 1:
                overall_tp += 1
            elif pred == 1 and label_id == 0:
                overall_fp += 1
            elif pred == 0 and label_id == 0:
                overall_tn += 1
            else:
                overall_fn += 1

            scenario_invalid_reasons = list(record.get("scenario_invalid_reasons") or [])
            replay_valid = True
            if label_id == 1:
                if not bool(record.get("local_alert", False)):
                    replay_valid = False
                    scenario_invalid_reasons.append("no_upstream_local_trigger")
                if int(record.get("local_anomalous_windows_after_eval_count", 0) or 0) <= 0:
                    replay_valid = False
                    scenario_invalid_reasons.append("no_upstream_anomalous_window")
                if not artifact_results:
                    replay_valid = False
                    scenario_invalid_reasons.append("no_replay_artifact_result")
            if replay_valid:
                if pred == 1 and label_id == 1:
                    tp += 1
                elif pred == 1 and label_id == 0:
                    fp += 1
                elif pred == 0 and label_id == 0:
                    tn += 1
                else:
                    fn += 1
            elif label_id == 1:
                invalid_suspicious += 1
                for reason in sorted(set(scenario_invalid_reasons)):
                    invalid_breakdown[reason] = int(invalid_breakdown.get(reason, 0)) + 1
            scenario_rows.append(
                {
                    "scenario_id": record.get("scenario_id"),
                    "label": record.get("label"),
                    "label_id": label_id,
                    "predicted_label": pred,
                    "scenario_action": scenario_action,
                    "scenario_score": scenario_score,
                    "scenario_threshold": scenario_threshold,
                    "scenario_score_details": aggregation.get("details") or {},
                    "replay_valid": replay_valid,
                    "scenario_invalid_reasons": sorted(set(scenario_invalid_reasons)),
                    "artifact_results": artifact_results,
                }
            )

        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        tnr = tn / (tn + fp) if (tn + fp) else 0.0
        balanced_accuracy = (recall + tnr) / 2.0

        result = {
            "source_report": str(args.report),
            "profile": str(args.profile),
            "mode": args.mode,
            "target": args.target,
            "scenario_aggregation": args.scenario_aggregation,
            "weight_config": {
                "fusion_macro_weight": args.fusion_macro_weight,
                "fusion_structural_weight": args.fusion_structural_weight,
                "fusion_correlation_weight": args.fusion_correlation_weight,
                "fusion_local_weight": args.fusion_local_weight,
                "graph_only_macro_weight": args.graph_only_macro_weight,
                "graph_only_structural_weight": args.graph_only_structural_weight,
                "graph_only_correlation_weight": args.graph_only_correlation_weight,
            },
            "aggregation_config": {
                "soft_threshold": args.aggregation_soft_threshold,
                "redundancy_penalty": args.aggregation_redundancy_penalty,
                "penalty_cap": args.aggregation_penalty_cap,
            },
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "overall_tp": overall_tp,
            "overall_fp": overall_fp,
            "overall_tn": overall_tn,
            "overall_fn": overall_fn,
            "invalid_suspicious_scenarios": invalid_suspicious,
            "invalid_suspicious_breakdown": invalid_breakdown,
            "precision": precision,
            "recall": recall,
            "fpr": fpr,
            "balanced_accuracy": balanced_accuracy,
            "scenarios": scenario_rows,
        }
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({k: result[k] for k in ("mode", "tp", "fp", "tn", "fn", "precision", "recall", "fpr", "balanced_accuracy")}, ensure_ascii=False, indent=2))
        return 0
    finally:
        if model_params_backup is None:
            if model_params_path.exists():
                model_params_path.unlink()
        else:
            model_params_path.write_text(model_params_backup, encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
