"""Drift detection and online adaptation helpers."""

from __future__ import annotations


class PageHinkleyDetector:
    """Detect shifts in a stream of scores with the Page-Hinkley test."""

    def __init__(self, delta: float = 0.01, threshold: float = 0.5) -> None:
        if delta < 0.0 or threshold <= 0.0:
            raise ValueError("delta must be >= 0 and threshold must be > 0")
        self.delta = delta
        self.threshold = threshold
        self._mean = 0.0
        self._n = 0
        self._cumulative = 0.0
        self.drift_detected = False

    def update(self, value: float) -> bool:
        self._n += 1
        if self._n == 1:
            self._mean = value
        else:
            self._mean += (value - self._mean) / self._n
        self._cumulative += value - self._mean - self.delta
        self._cumulative = max(0.0, self._cumulative)
        self.drift_detected = self._cumulative > self.threshold
        return self.drift_detected

    def reset(self) -> None:
        self._mean = 0.0
        self._n = 0
        self._cumulative = 0.0
        self.drift_detected = False


def blend_row(
    old: dict[str, float],
    observed: dict[str, float],
    learning_rate: float = 0.1,
) -> dict[str, float]:
    """Blend a probability row with empirical observations and renormalize."""
    if not 0.0 <= learning_rate <= 1.0:
        raise ValueError("learning_rate must be in [0, 1]")
    keys = set(old) | set(observed)
    blended = {
        key: (1.0 - learning_rate) * old.get(key, 0.0) + learning_rate * observed.get(key, 0.0)
        for key in keys
    }
    total = sum(blended.values())
    if total <= 0.0:
        n = len(keys)
        return {key: 1.0 / n for key in keys}
    return {key: value / total for key, value in blended.items()}
