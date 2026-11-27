"""Exponential backoff with jitter and Retry-After support for resilient workers (S12)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Protocol


class RandomUniform(Protocol):
    """Minimal RNG protocol allowing deterministic tests without insecure PRNG defaults."""

    def uniform(self, a: float, b: float) -> float: ...


@dataclass(frozen=True, slots=True)
class BackoffPolicy:
    """Bounded exponential retry policy."""

    base_delay_seconds: float = 2.0
    multiplier: float = 2.0
    max_delay_seconds: float = 300.0
    jitter_ratio: float = 0.2
    max_attempts: int = 5


_SYSTEM_RNG = secrets.SystemRandom()


def compute_retry_delay(
    attempt: int,
    policy: BackoffPolicy,
    *,
    retry_after_seconds: float | None = None,
    rng: RandomUniform | None = None,
) -> float:
    """Compute bounded exponential backoff with jitter, honoring Retry-After headers."""
    safe_attempt = max(1, attempt)
    raw_backoff = policy.base_delay_seconds * (policy.multiplier ** (safe_attempt - 1))
    capped_backoff = min(policy.max_delay_seconds, raw_backoff)

    generator = rng or _SYSTEM_RNG
    jitter_span = capped_backoff * max(0.0, min(1.0, policy.jitter_ratio))
    jittered = capped_backoff + generator.uniform(-jitter_span, jitter_span)
    delay = max(0.0, min(policy.max_delay_seconds, jittered))

    if retry_after_seconds is not None and retry_after_seconds > 0:
        delay = min(policy.max_delay_seconds, max(delay, retry_after_seconds))

    return round(delay, 3)
