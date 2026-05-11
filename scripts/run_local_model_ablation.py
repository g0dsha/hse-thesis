from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config
from prototype.src.proposed_bpf.ml_training.calibrate_local_neural_threshold import main as calibrate_local_neural_threshold_main
from prototype.src.proposed_bpf.ml_training.train_local_neural import main as train_local_neural_main


def load_scenarios(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def metric_summary(records: list[dict[str, Any]], alert_key: str) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for record in records:
        expected_attack = record["label"] == "suspicious"
        observed = bool(record.get(alert_key, False))
        if expected_attack and observed:
            tp += 1
        elif expected_attack and not observed:
            fn += 1
        elif not expected_attack and observed:
            fp += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
    }


def metrics_by_label(records: list[dict[str, Any]], alert_key: str) -> dict[str, dict[str, Any]]:
    labels = sorted({record["label"] for record in records})
    return {
        label: metric_summary([record for record in records if record["label"] == label], alert_key)
        for label in labels
    }


def novelty_trigger_summary(records: list[dict[str, Any]], alert_key: str) -> dict[str, Any]:
    steady = [record for record in records if record["label"] == "benign"]
    novelty = [record for record in records if record["label"] in {"benign_drift", "suspicious"}]
    suspicious = [record for record in records if record["label"] == "suspicious"]

    steady_triggered = sum(1 for record in steady if bool(record.get(alert_key, False)))
    novelty_triggered = sum(1 for record in novelty if bool(record.get(alert_key, False)))
    suspicious_triggered = sum(1 for record in suspicious if bool(record.get(alert_key, False)))

    return {
        "steady_benign_fpr": round(steady_triggered / len(steady), 4) if steady else 0.0,
        "novelty_recall": round(novelty_triggered / len(novelty), 4) if novelty else 0.0,
        "suspicious_trigger_recall": round(suspicious_triggered / len(suspicious), 4) if suspicious else 0.0,
        "steady_benign_count": len(steady),
        "novelty_count": len(novelty),
        "suspicious_count": len(suspicious),
    }


def predict_with_mode(mode: str, scenario: dict[str, Any], config_path: str | None, runtime_mode: str = "local") -> dict[str, Any]:
    if config_path:
        os.environ["PROTO_CONFIG"] = config_path
    else:
        os.environ.pop("PROTO_CONFIG", None)
    os.environ["PROTO_LOCAL_MODEL_TYPE"] = mode
    os.environ["PROTO_LOCAL_RUNTIME_MODE"] = runtime_mode
    import prototype.src.proposed_bpf.local_model_service.runtime as runtime

    runtime = importlib.reload(runtime)
    return runtime.predict_window(
        pod_name=scenario["pod_name"],
        namespace=scenario.get("namespace", "default"),
        binary=scenario.get("binary"),
        binaries=scenario.get("binaries", []),
        commands=scenario.get("commands", []) or scenario.get("binaries", []),
        exe_path=scenario.get("exe_path"),
        parent_exe=scenario.get("parent_exe"),
        parent_exe_path=scenario.get("parent_exe_path"),
        file_target_templates=scenario.get("file_target_templates", []),
        network_target_templates=scenario.get("network_target_templates", []),
        syscall_ids=scenario.get("syscall_ids", []),
        timestamps_ms=scenario.get("timestamps_ms", []),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Controlled local model evaluation for the neural local runtime")
    parser.add_argument("--config", default=None)
    parser.add_argument("--dataset", default=str(ROOT_DIR / "prototype" / "datasets" / "comparison_scenarios.jsonl"))
    parser.add_argument("--output", default=None)
    parser.add_argument("--skip-train", action="store_true")
    parser.add_argument("--candidate-seeds", default="42,43,44")
    args = parser.parse_args()

    config = load_runtime_config(args.config)
    dirs = ensure_runtime_dirs(config)
    output_path = Path(args.output) if args.output else dirs["reports_dir"] / "local_model_ablation.json"
    dataset_path = Path(args.dataset)
    scenarios = load_scenarios(dataset_path)

    if not args.skip_train:
        from prototype.scripts.build_local_benign_dataset import main as build_local_benign_dataset_main

        sys.argv = ["build_local_benign_dataset.py"]
        build_local_benign_dataset_main()
        sys.argv = ["train_local_neural.py", "--epochs", "1", "--candidate-seeds", str(args.candidate_seeds)]
        train_local_neural_main()
        sys.argv = ["calibrate_local_neural_threshold.py", "--quantile", "0.95"]
        calibrate_local_neural_threshold_main()

    records: list[dict[str, Any]] = []
    for scenario in scenarios:
        neural_primary_result = predict_with_mode(
            "syscall2vec_1dcnn_deepsvdd",
            scenario,
            args.config or str(ROOT_DIR / "prototype" / "configs" / "runtime.neural.example.yaml"),
            runtime_mode="local",
        )
        records.append(
            {
                "scenario_id": scenario["scenario_id"],
                "label": scenario["label"],
                "neural_primary_score": neural_primary_result["score"],
                "neural_primary_svdd_score": neural_primary_result.get("svdd_score", neural_primary_result["score"]),
                "neural_primary_drift_score": neural_primary_result.get("drift_score", 0.0),
                "neural_primary_anomaly_score": neural_primary_result.get("anomaly_score", 0.0),
                "neural_primary_alert": bool(neural_primary_result["is_anomaly"]),
                "neural_primary_risk_band": neural_primary_result.get("risk_band", "steady_benign"),
                "neural_primary_reason_tags": neural_primary_result.get("reason_tags", []),
                "neural_primary_runtime_mode": neural_primary_result.get("runtime_mode", "local"),
                "neural_primary_threshold": neural_primary_result.get("threshold"),
            }
        )

    report = {
        "dataset": str(dataset_path),
        "scenario_count": len(records),
        "local": metric_summary(records, "neural_primary_alert"),
        "novelty_trigger_metrics": {
            "local": novelty_trigger_summary(records, "neural_primary_alert"),
        },
        "by_label": {
            "local": metrics_by_label(records, "neural_primary_alert"),
        },
        "records": records,
    }
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(
        json.dumps(
            {k: report[k] for k in ("scenario_count", "local")},
            ensure_ascii=False,
            indent=2,
        )
    )
    print(f"[INFO] Report saved to {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
