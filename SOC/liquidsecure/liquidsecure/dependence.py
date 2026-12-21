"""Dependence-aware probability fusion and linkage auditing.

Naive noisy-OR assumes sensors fail independently. That is often wrong when
sensors share logging, hosts, or misconfigurations. These helpers return
Fréchet-style bounds under arbitrary dependence and audit overlap from
verified samples (CROSS-TRACE, 2026).
"""

from __future__ import annotations

import math
from statistics import NormalDist


def clamp_probability(value: float) -> float:
    return min(1.0, max(0.0, float(value)))


def noisy_or(probabilities: list[float] | tuple[float, ...]) -> float:
    """Point estimate under an independence assumption."""
    product = 1.0
    for p in probabilities:
        product *= 1.0 - clamp_probability(p)
    return clamp_probability(1.0 - product)


def union_bounds(probabilities: list[float] | tuple[float, ...]) -> tuple[float, float]:
    """Fréchet bounds for P(union) under arbitrary dependence.

    Lower bound is ``max(p_i)``; upper bound is ``min(1, sum(p_i))``.
    """
    probs = [clamp_probability(p) for p in probabilities]
    if not probs:
        return 0.0, 0.0
    return max(probs), min(1.0, sum(probs))


def overlap_bounds(p_a: float, p_b: float) -> tuple[float, float]:
    """Possible values of P(A and B) given both marginals."""
    p_a = clamp_probability(p_a)
    p_b = clamp_probability(p_b)
    return max(0.0, p_a + p_b - 1.0), min(p_a, p_b)


def bounded_or(p_a: float, p_b: float, overlap: float) -> float:
    """P(A or B) given a chosen overlap P(A and B)."""
    p_a = clamp_probability(p_a)
    p_b = clamp_probability(p_b)
    lo, hi = overlap_bounds(p_a, p_b)
    if not lo - 1e-12 <= overlap <= hi + 1e-12:
        raise ValueError("overlap outside valid bounds")
    return clamp_probability(p_a + p_b - overlap)


def pairwise_union_interval(p_a: float, p_b: float) -> tuple[float, float]:
    return union_bounds([p_a, p_b])


def overlap_count_bounds(records: int, h_alarms: int, c_alarms: int) -> tuple[int, int]:
    """Logical bounds on how many records have both alarms."""
    if records < 0 or h_alarms < 0 or c_alarms < 0:
        raise ValueError("counts must be non-negative")
    if h_alarms > records or c_alarms > records:
        raise ValueError("alarm count cannot exceed record count")
    lo = max(0, h_alarms + c_alarms - records)
    hi = min(h_alarms, c_alarms)
    return lo, hi


def or_fpr_interval(
    benign_records: int,
    h_alarms: int,
    c_alarms: int,
    overlap_lo: int,
    overlap_hi: int,
) -> tuple[float, float]:
    """Interval for the false-positive rate of OR fusion.

    P(OR alarm) = (h + c - overlap) / N. A larger overlap gives a lower rate.
    """
    if benign_records <= 0:
        raise ValueError("benign_records must be positive")
    logical_lo, logical_hi = overlap_count_bounds(benign_records, h_alarms, c_alarms)
    lo = max(logical_lo, min(overlap_lo, overlap_hi))
    hi = min(logical_hi, max(overlap_lo, overlap_hi))
    low_rate = clamp_probability((h_alarms + c_alarms - hi) / benign_records)
    high_rate = clamp_probability((h_alarms + c_alarms - lo) / benign_records)
    return low_rate, high_rate


def wilson_interval(successes: int, n: int, z: float | None = None, confidence: float = 0.95) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion."""
    if n <= 0:
        return 0.0, 1.0
    if z is None:
        z = NormalDist().inv_cdf(0.5 + confidence / 2.0)
    p = successes / n
    denom = 1.0 + z * z / n
    centre = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


class LinkageAudit:
    """Bound the overlap of two alert sources from verified samples.

    The audit samples first-source alarm indices, verifies whether the second
    source also fired on the same record, and narrows the overlap count with a
    Wilson interval intersected with logical bounds.
    """

    def __init__(self, benign_records: int, h_alarms: int, c_alarms: int) -> None:
        self.benign_records = benign_records
        self.h_alarms = h_alarms
        self.c_alarms = c_alarms
        self.logical_bounds = overlap_count_bounds(benign_records, h_alarms, c_alarms)
        self._inspected = 0
        self._overlaps = 0

    def inspect(self, overlaps_found: int) -> None:
        """Record one verified first-source alarm (0 = no overlap, 1 = overlap)."""
        if overlaps_found not in (0, 1):
            raise ValueError("overlaps_found must be 0 or 1")
        self._inspected += 1
        self._overlaps += overlaps_found

    def inspect_many(self, inspected: int, overlaps: int) -> None:
        if inspected < 0 or overlaps < 0 or overlaps > inspected:
            raise ValueError("invalid inspection counts")
        if inspected > self.h_alarms:
            raise ValueError("cannot inspect more records than first-source alarms")
        self._inspected += inspected
        self._overlaps += overlaps

    def overlap_bounds(self, confidence: float = 0.95) -> tuple[int, int]:
        logical_lo, logical_hi = self.logical_bounds
        if self._inspected <= 0:
            return logical_lo, logical_hi
        rate_lo, rate_hi = wilson_interval(self._overlaps, self._inspected, confidence=confidence)
        lo = max(logical_lo, int(math.floor(rate_lo * self.h_alarms)))
        hi = min(logical_hi, int(math.ceil(rate_hi * self.h_alarms)))
        if lo > hi:
            lo = hi
        return lo, hi

    def or_fpr_bounds(self, confidence: float = 0.95) -> tuple[float, float]:
        lo, hi = self.overlap_bounds(confidence=confidence)
        return or_fpr_interval(self.benign_records, self.h_alarms, self.c_alarms, lo, hi)

    def unresolved(self) -> bool:
        lo, hi = self.overlap_bounds()
        return lo != hi
