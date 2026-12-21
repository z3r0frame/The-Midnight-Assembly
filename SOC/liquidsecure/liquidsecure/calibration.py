"""Threshold calibration and threshold-free evaluation helpers.

Thresholds are calibrated on benign validation scores only. Attack detection
power (ADP) is threshold-free: for each labelled attack it measures how many
benign incidents score below the attack incident (Bilot et al., USENIX
Security 2025).
"""

from __future__ import annotations

import math
from statistics import mean, pstdev


def conformal_quantile(scores: list[float], alpha: float) -> float:
    """Finite-sample conformal quantile at level 1 - alpha.

    Returns the smallest score whose rank covers the requested level. When
    the sample is too small, returns the maximum score.
    """
    if not scores:
        raise ValueError("scores must not be empty")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must be in (0, 1)")
    ordered = sorted(scores)
    n = len(ordered)
    k = math.ceil((n + 1) * (1.0 - alpha))
    if k > n:
        return ordered[-1]
    return ordered[max(k - 1, 0)]


def min_calibration_samples(target_fpr: float) -> int:
    """Smallest benign calibration sample that can certify ``target_fpr``."""
    if not 0.0 < target_fpr < 1.0:
        raise ValueError("target_fpr must be in (0, 1)")
    return math.ceil((1.0 - target_fpr) / target_fpr)


def threshold_for_fpr(benign_scores: list[float], target_fpr: float = 0.05) -> float:
    """Threshold for strict ``score > threshold`` detection at ``target_fpr``.

    Uses the finite-sample conformal order statistic. When the sample is too
    small to certify the target rate, the threshold is placed strictly above
    the maximum benign score, so no calibration alarm is kept as a detection.
    """
    if not benign_scores:
        raise ValueError("benign_scores must not be empty")
    if not 0.0 < target_fpr < 1.0:
        raise ValueError("target_fpr must be in (0, 1)")
    ordered = sorted(benign_scores)
    n = len(ordered)
    k = math.ceil((n + 1) * (1.0 - target_fpr))
    if k > n:
        return math.nextafter(ordered[-1], math.inf)
    return ordered[k - 1]


def attack_detection_power(
    attack_scores: list[float],
    benign_scores: list[float],
) -> float:
    """Threshold-free detection power in [0, 1].

    ``attack_scores`` holds one score per attack (for example the highest
    risk score of the incident linked to it). ``benign_scores`` holds scores
    of incidents with no attack evidence. ADP is the mean fraction of benign
    scores below the attack score.
    """
    if not attack_scores:
        return 0.0
    if not benign_scores:
        return 1.0
    fractions = []
    for attack in attack_scores:
        below = sum(1 for b in benign_scores if b < attack)
        fractions.append(below / len(benign_scores))
    return sum(fractions) / len(fractions)


def stability_stats(values: list[float]) -> dict[str, float]:
    """Mean and population standard deviation across runs or seeds."""
    if not values:
        return {"mean": 0.0, "std": 0.0, "min": 0.0, "max": 0.0}
    return {
        "mean": mean(values),
        "std": pstdev(values),
        "min": min(values),
        "max": max(values),
    }


def mean_interval_width(intervals: list[tuple[float, float]]) -> float:
    if not intervals:
        return 0.0
    return sum(hi - lo for lo, hi in intervals) / len(intervals)
