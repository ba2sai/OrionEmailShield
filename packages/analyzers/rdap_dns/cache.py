"""Positive and negative TTL cache abstractions for passive RDAP/DNS lookups."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any, Protocol


class RedisCacheClientLike(Protocol):
    """Minimal Redis string get/setex subset."""

    def get(self, name: str) -> Any: ...
    def setex(self, name: str, time: int, value: str | bytes) -> Any: ...


class DomainIntelCache(ABC):
    """Cache interface storing serialized RDAP/DNS DTO JSON by normalized key."""

    @abstractmethod
    def get(self, key: str) -> str | None:
        """Return cached JSON payload if present and unexpired, else None."""

    @abstractmethod
    def set(self, key: str, value: str, ttl_seconds: int) -> None:
        """Store JSON payload for ``ttl_seconds``."""


class InMemoryDomainIntelCache(DomainIntelCache):
    """Deterministic in-memory TTL cache supporting injectable monotonic clock for tests."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock = clock or time.monotonic
        self._entries: dict[str, tuple[float, str]] = {}

    def get(self, key: str) -> str | None:
        item = self._entries.get(key)
        if item is None:
            return None
        expires_at, payload = item
        if self._clock() >= expires_at:
            self._entries.pop(key, None)
            return None
        return payload

    def set(self, key: str, value: str, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            self._entries.pop(key, None)
            return
        self._entries[key] = (self._clock() + float(ttl_seconds), value)


class RedisDomainIntelCache(DomainIntelCache):
    """Tenant-namespaced Redis TTL cache for RDAP/DNS intelligence."""

    def __init__(self, client: RedisCacheClientLike, tenant_id: str) -> None:
        clean_tenant = tenant_id.strip()
        if not clean_tenant:
            raise ValueError("tenant_id must be non-empty.")
        self._client = client
        self._prefix = f"orion:{clean_tenant}:intel:"

    def get(self, key: str) -> str | None:
        raw = self._client.get(f"{self._prefix}{key}")
        if raw is None:
            return None
        return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)

    def set(self, key: str, value: str, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        self._client.setex(f"{self._prefix}{key}", ttl_seconds, value)
