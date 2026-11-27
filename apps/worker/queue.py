"""Tenant-scoped durable job queue and DLQ abstractions (Redis + deterministic in-memory)."""

from __future__ import annotations

import json
import uuid
from abc import ABC, abstractmethod
from collections import deque
from typing import Any, Protocol


class RedisClientLike(Protocol):
    """Minimal Redis client subset used by RedisJobQueue (accepts sync redis.Redis)."""

    def rpush(self, name: str, *values: str | bytes) -> Any: ...
    def blpop(self, keys: list[str] | tuple[str, ...] | str, timeout: int = 0) -> Any: ...
    def lpop(self, name: str, count: int | None = None) -> Any: ...
    def llen(self, name: str) -> Any: ...
    def ping(self) -> Any: ...


class JobQueue(ABC):
    """Queue contract carrying ONLY job UUIDs and redacted DLQ codes (never mail bodies)."""

    @abstractmethod
    def enqueue(self, job_id: uuid.UUID) -> None:
        """Push a job UUID onto the work queue."""

    @abstractmethod
    def dequeue(self, *, timeout_seconds: int = 0) -> uuid.UUID | None:
        """Pop the next job UUID from the work queue, or return None if empty/timed out."""

    @abstractmethod
    def push_dlq(self, job_id: uuid.UUID, *, reason_code: str) -> None:
        """Record a dead-lettered job reference with a sanitized reason code."""

    @abstractmethod
    def queue_length(self) -> int:
        """Return current pending queue depth."""

    @abstractmethod
    def dlq_length(self) -> int:
        """Return current DLQ depth."""

    @abstractmethod
    def healthcheck(self) -> bool:
        """Check queue backend liveness."""


class InMemoryJobQueue(JobQueue):
    """Deterministic in-memory queue for offline unit and failure-injection tests."""

    def __init__(self, tenant_id: str) -> None:
        self.tenant_id = tenant_id
        self._jobs: deque[uuid.UUID] = deque()
        self._dlq: deque[tuple[uuid.UUID, str]] = deque()

    def enqueue(self, job_id: uuid.UUID) -> None:
        self._jobs.append(job_id)

    def dequeue(self, *, timeout_seconds: int = 0) -> uuid.UUID | None:
        del timeout_seconds
        if not self._jobs:
            return None
        return self._jobs.popleft()

    def push_dlq(self, job_id: uuid.UUID, *, reason_code: str) -> None:
        self._dlq.append((job_id, reason_code[:64]))

    def queue_length(self) -> int:
        return len(self._jobs)

    def dlq_length(self) -> int:
        return len(self._dlq)

    def healthcheck(self) -> bool:
        return True


class RedisJobQueue(JobQueue):
    """Redis-backed queue carrying strictly job UUIDs and redacted DLQ envelopes."""

    def __init__(self, client: RedisClientLike, tenant_id: str) -> None:
        clean_tenant = tenant_id.strip()
        if not clean_tenant:
            raise ValueError("tenant_id must be non-empty.")
        self._client = client
        self.tenant_id = clean_tenant
        self.jobs_key = f"orion:{clean_tenant}:jobs"
        self.dlq_key = f"orion:{clean_tenant}:dlq"

    def enqueue(self, job_id: uuid.UUID) -> None:
        self._client.rpush(self.jobs_key, str(job_id))

    def dequeue(self, *, timeout_seconds: int = 0) -> uuid.UUID | None:
        raw: Any
        if timeout_seconds > 0:
            popped = self._client.blpop([self.jobs_key], timeout=timeout_seconds)
            if not popped:
                return None
            raw = popped[1]
        else:
            raw = self._client.lpop(self.jobs_key)
            if raw is None:
                return None

        text = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
        return uuid.UUID(text)

    def push_dlq(self, job_id: uuid.UUID, *, reason_code: str) -> None:
        envelope = json.dumps({"job_id": str(job_id), "reason_code": reason_code[:64]})
        self._client.rpush(self.dlq_key, envelope)

    def queue_length(self) -> int:
        return int(self._client.llen(self.jobs_key))

    def dlq_length(self) -> int:
        return int(self._client.llen(self.dlq_key))

    def healthcheck(self) -> bool:
        return bool(self._client.ping())
