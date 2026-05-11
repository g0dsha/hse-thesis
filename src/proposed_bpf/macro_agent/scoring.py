from __future__ import annotations

from typing import Any


def macro_score_from_distance(distance: float, p95: float, p99: float, std: float | None = None) -> float:
    p95 = float(p95)
    p99 = float(p99)
    if p99 <= p95:
        fallback_scale = max(float(std or 0.0), 1e-6)
        p99 = p95 + fallback_scale
    normalized = (float(distance) - p95) / max(p99 - p95, 1e-6)
    return max(0.0, min(1.0, normalized))


def calibrated_macro_score(
    distance: float,
    params: dict[str, Any] | None = None,
    profile: dict[str, Any] | None = None,
) -> float:
    raw_stats: dict[str, Any] = {}
    if isinstance(params, dict):
        raw_stats = params.get("distance_stats") or params.get("dist_stats") or {}
    if isinstance(profile, dict) and profile:
        raw_stats = {
            "p95": profile.get("p95", raw_stats.get("p95")),
            "p99": profile.get("p99", raw_stats.get("p99")),
            "mean": profile.get("mean", raw_stats.get("mean")),
            "std": profile.get("std", raw_stats.get("std")),
        }

    p95 = raw_stats.get("p95")
    p99 = raw_stats.get("p99")
    if p95 is None or p99 is None:
        baseline = max(float(raw_stats.get("mean", 0.1)), 1e-6)
        scale = max(float(raw_stats.get("std", 0.05)), 1e-6)
        normalized = (float(distance) - baseline) / scale
        return max(0.0, min(1.0, normalized))

    return macro_score_from_distance(
        distance=float(distance),
        p95=float(p95),
        p99=float(p99),
        std=float(raw_stats.get("std", 0.0)),
    )


def decision_threshold_from_profile(params: dict[str, Any] | None, default: float = 0.75) -> float:
    if not isinstance(params, dict):
        return float(default)
    threshold_block = params.get("decision_threshold") or {}
    value = threshold_block.get("decision_threshold_score")
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)
