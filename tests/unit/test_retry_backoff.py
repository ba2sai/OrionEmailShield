"""Unit tests for exponential backoff with jitter and Retry-After handling."""

from __future__ import annotations

from apps.worker.retry import BackoffPolicy, compute_retry_delay


class _FixedRng:
    def __init__(self, value: float) -> None:
        self._value = value

    def uniform(self, a: float, b: float) -> float:
        del a, b
        return self._value


def test_exponential_backoff_growth_and_max_cap() -> None:
    policy = BackoffPolicy(
        base_delay_seconds=2.0,
        multiplier=2.0,
        max_delay_seconds=30.0,
        jitter_ratio=0.2,
    )
    zero_jitter = _FixedRng(0.0)
    assert compute_retry_delay(1, policy, rng=zero_jitter) == 2.0
    assert compute_retry_delay(2, policy, rng=zero_jitter) == 4.0
    assert compute_retry_delay(3, policy, rng=zero_jitter) == 8.0
    assert compute_retry_delay(6, policy, rng=zero_jitter) == 30.0


def test_backoff_respects_jitter_and_retry_after_cap() -> None:
    policy = BackoffPolicy(
        base_delay_seconds=5.0,
        multiplier=2.0,
        max_delay_seconds=60.0,
        jitter_ratio=0.2,
    )
    assert compute_retry_delay(1, policy, rng=_FixedRng(1.0)) == 6.0
    assert compute_retry_delay(1, policy, retry_after_seconds=45.0, rng=_FixedRng(0.0)) == 45.0
    assert compute_retry_delay(1, policy, retry_after_seconds=999.0, rng=_FixedRng(0.0)) == 60.0
