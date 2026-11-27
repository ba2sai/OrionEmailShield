"""ClamAV clamd TCP INSTREAM client and deterministic offline mock (S06/S12/S14)."""

from __future__ import annotations

import hashlib
import socket
import struct
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import UTC, datetime

from packages.analyzers.rdap_dns.policy import SsrfBlockedError
from packages.analyzers.scanners.models import ClamAvScanResult, ClamAvStatus, ClamAvVersionInfo
from packages.privacy.redaction import redact_sensitive_text

DEFAULT_ALLOWED_CLAMAV_HOSTS: frozenset[str] = frozenset({"clamav", "127.0.0.1", "localhost"})

# Official EICAR test file SHA-256 (avoids embedding literal EICAR bytes in source files)
_EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
_STREAM_CHUNK_BYTES = 65_536
_MAX_RESPONSE_BYTES = 4096


class ClamAvScanner(ABC):
    """Abstract malware scanner interface (streaming bytes, never executing payloads)."""

    @abstractmethod
    def scan_bytes(self, payload: bytes) -> ClamAvScanResult:
        """Scan bytes and return a fail-closed ClamAvScanResult."""

    @abstractmethod
    def check_version(self) -> ClamAvVersionInfo:
        """Inspect ClamAV version and signature database age."""

    @abstractmethod
    def ping(self) -> bool:
        """Return True if ClamAV daemon responds to PING."""


def _parse_clamd_scan_reply(reply: str) -> tuple[ClamAvStatus, str | None, bool, str]:
    clean = reply.rstrip("\x00\r\n ").strip()
    if not clean:
        return "error", None, False, "empty_clamd_response"

    if clean.endswith("OK"):
        return "clean", None, False, ""

    if clean.endswith("FOUND"):
        body = clean[: -len("FOUND")].strip()
        sig = body.split(":", 1)[1].strip() if ":" in body else body
        sig_lower = sig.lower()
        if "encrypted" in sig_lower:
            return "unanalyzable_encrypted", sig[:256], False, "encrypted_archive_or_document"
        if "limits.exceeded" in sig_lower or "exceeded" in sig_lower:
            return "unanalyzable_limit_exceeded", sig[:256], False, "clamd_limits_exceeded"
        is_eicar = "eicar" in sig_lower
        return "malware_confirmed", sig[:256], is_eicar, "malware_signature_detected"

    return "error", None, False, redact_sensitive_text(clean)[:512]


def _parse_clamd_version(
    raw: str,
    *,
    now: datetime,
    max_signature_age_hours: float,
) -> ClamAvVersionInfo:
    clean = raw.rstrip("\x00\r\n ").strip()
    if not clean or "/" not in clean:
        return ClamAvVersionInfo(
            healthy=False,
            raw_version=clean[:256],
            signatures_stale=True,
            checked_at_utc=now,
            detail_redacted="unparseable_clamd_version",
        )

    parts = [p.strip() for p in clean.split("/", 2)]
    db_version = parts[1] if len(parts) > 1 and parts[1] else None
    db_ts: datetime | None = None
    age_hours: float | None = None
    stale = True

    if len(parts) == 3 and parts[2]:
        for fmt in ("%a %b %d %H:%M:%S %Y", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
            try:
                parsed = datetime.strptime(parts[2], fmt).replace(tzinfo=UTC)
                db_ts = parsed
                age_hours = max(0.0, round((now - parsed).total_seconds() / 3600.0, 2))
                stale = age_hours > max_signature_age_hours
                break
            except ValueError:
                continue

    return ClamAvVersionInfo(
        healthy=True,
        raw_version=clean[:256],
        database_version=db_version,
        database_timestamp_utc=db_ts,
        signature_age_hours=age_hours,
        signatures_stale=stale,
        checked_at_utc=now,
        detail_redacted="" if not stale else "clamav_signatures_stale_or_unparseable",
    )


class ClamdTcpScanner(ClamAvScanner):
    """Bounded TCP INSTREAM client for an isolated clamd container."""

    def __init__(
        self,
        *,
        host: str = "clamav",
        port: int = 3310,
        allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_CLAMAV_HOSTS,
        max_stream_bytes: int = 25_000_000,
        timeout_seconds: float = 10.0,
        max_signature_age_hours: float = 48.0,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.allowed_hosts = allowed_hosts
        self.max_stream_bytes = max_stream_bytes
        self.timeout_seconds = timeout_seconds
        self.max_signature_age_hours = max_signature_age_hours
        self._clock = clock or (lambda: datetime.now(UTC))

    def _validate_host(self) -> None:
        clean_host = self.host.strip().lower().rstrip(".")
        normalized_allow = {h.strip().lower().rstrip(".") for h in self.allowed_hosts}
        if not clean_host or clean_host not in normalized_allow:
            raise SsrfBlockedError(f"ClamAV host '{self.host}' is not in allowed_hosts.")

    def _read_bounded_reply(self, sock: socket.socket) -> str:
        chunks = bytearray()
        while len(chunks) < _MAX_RESPONSE_BYTES:
            data = sock.recv(_MAX_RESPONSE_BYTES - len(chunks))
            if not data:
                break
            chunks.extend(data)
            if b"\x00" in data or b"\n" in data:
                break
        return bytes(chunks).decode("utf-8", errors="replace")

    def scan_bytes(self, payload: bytes) -> ClamAvScanResult:
        now = self._clock()
        sha256_hex = hashlib.sha256(payload).hexdigest()
        source = f"clamav:{self.host}:{self.port}"

        if len(payload) > self.max_stream_bytes:
            return ClamAvScanResult(
                status="unanalyzable_limit_exceeded",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(payload),
                source=source,
                scanned_at_utc=now,
                detail_redacted="payload_exceeds_max_stream_bytes",
            )

        try:
            self._validate_host()
        except SsrfBlockedError as exc:
            return ClamAvScanResult(
                status="error",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(payload),
                source=source,
                scanned_at_utc=now,
                detail_redacted=redact_sensitive_text(f"ssrf_blocked: {exc}")[:512],
            )

        try:
            with socket.create_connection(
                (self.host, self.port),
                timeout=self.timeout_seconds,
            ) as sock:
                sock.settimeout(self.timeout_seconds)
                sock.sendall(b"zINSTREAM\x00")
                offset = 0
                total = len(payload)
                while offset < total:
                    chunk = payload[offset : offset + _STREAM_CHUNK_BYTES]
                    sock.sendall(struct.pack("!I", len(chunk)))
                    sock.sendall(chunk)
                    offset += len(chunk)
                sock.sendall(struct.pack("!I", 0))
                raw_reply = self._read_bounded_reply(sock)
        except TimeoutError:
            return ClamAvScanResult(
                status="timeout",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(payload),
                source=source,
                scanned_at_utc=now,
                detail_redacted="clamd_socket_timeout",
            )
        except OSError as exc:
            return ClamAvScanResult(
                status="error",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(payload),
                source=source,
                scanned_at_utc=now,
                detail_redacted=redact_sensitive_text(f"clamd_socket_error: {exc}")[:512],
            )

        status, sig_name, is_eicar, detail = _parse_clamd_scan_reply(raw_reply)
        return ClamAvScanResult(
            status=status,
            payload_sha256=sha256_hex,
            payload_size_bytes=len(payload),
            signature_name=sig_name,
            is_eicar_test=(
                is_eicar or (sha256_hex == _EICAR_SHA256 and status == "malware_confirmed")
            ),
            source=source,
            scanned_at_utc=now,
            detail_redacted=detail,
        )

    def check_version(self) -> ClamAvVersionInfo:
        now = self._clock()
        try:
            self._validate_host()
            with socket.create_connection(
                (self.host, self.port),
                timeout=self.timeout_seconds,
            ) as sock:
                sock.settimeout(self.timeout_seconds)
                sock.sendall(b"zVERSION\x00")
                raw_reply = self._read_bounded_reply(sock)
        except SsrfBlockedError as exc:
            return ClamAvVersionInfo(
                healthy=False,
                signatures_stale=True,
                checked_at_utc=now,
                detail_redacted=redact_sensitive_text(f"ssrf_blocked: {exc}")[:512],
            )
        except (TimeoutError, OSError) as exc:
            return ClamAvVersionInfo(
                healthy=False,
                signatures_stale=True,
                checked_at_utc=now,
                detail_redacted=redact_sensitive_text(f"clamd_version_error: {exc}")[:512],
            )
        return _parse_clamd_version(
            raw_reply,
            now=now,
            max_signature_age_hours=self.max_signature_age_hours,
        )

    def ping(self) -> bool:
        try:
            self._validate_host()
            with socket.create_connection(
                (self.host, self.port),
                timeout=self.timeout_seconds,
            ) as sock:
                sock.settimeout(self.timeout_seconds)
                sock.sendall(b"zPING\x00")
                reply = self._read_bounded_reply(sock).rstrip("\x00\r\n ").strip()
                return reply == "PONG"
        except (SsrfBlockedError, TimeoutError, OSError):
            return False


class MockClamAvScanner(ClamAvScanner):
    """Deterministic offline ClamAV mock supporting EICAR SHA-256 and custom verdicts."""

    def __init__(
        self,
        *,
        verdicts_by_sha256: dict[str, tuple[ClamAvStatus, str | None]] | None = None,
        max_stream_bytes: int = 25_000_000,
        healthy: bool = True,
        signatures_stale: bool = False,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._verdicts = verdicts_by_sha256 or {}
        self.max_stream_bytes = max_stream_bytes
        self.healthy = healthy
        self.signatures_stale = signatures_stale
        self._clock = clock or (lambda: datetime.now(UTC))
        self.scanned_sha256s: list[str] = []

    def scan_bytes(self, payload: bytes) -> ClamAvScanResult:
        now = self._clock()
        sha256_hex = hashlib.sha256(payload).hexdigest()
        self.scanned_sha256s.append(sha256_hex)

        if len(payload) > self.max_stream_bytes:
            return ClamAvScanResult(
                status="unanalyzable_limit_exceeded",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(payload),
                source="mock_clamav",
                scanned_at_utc=now,
                detail_redacted="payload_exceeds_max_stream_bytes",
            )

        if sha256_hex == _EICAR_SHA256:
            return ClamAvScanResult(
                status="malware_confirmed",
                payload_sha256=sha256_hex,
                payload_size_bytes=len(payload),
                signature_name="Win.Test.EICAR_HDB-1",
                is_eicar_test=True,
                source="mock_clamav",
                scanned_at_utc=now,
                detail_redacted="eicar_test_signature_detected",
            )

        if sha256_hex in self._verdicts:
            status, sig = self._verdicts[sha256_hex]
            return ClamAvScanResult(
                status=status,
                payload_sha256=sha256_hex,
                payload_size_bytes=len(payload),
                signature_name=sig,
                source="mock_clamav",
                scanned_at_utc=now,
                detail_redacted=f"mock_{status}",
            )

        return ClamAvScanResult(
            status="clean",
            payload_sha256=sha256_hex,
            payload_size_bytes=len(payload),
            source="mock_clamav",
            scanned_at_utc=now,
        )

    def check_version(self) -> ClamAvVersionInfo:
        now = self._clock()
        return ClamAvVersionInfo(
            healthy=self.healthy,
            raw_version="ClamAV 1.4.0/27480/Mock",
            database_version="27480",
            database_timestamp_utc=now,
            signature_age_hours=0.0 if not self.signatures_stale else 72.0,
            signatures_stale=self.signatures_stale,
            checked_at_utc=now,
        )

    def ping(self) -> bool:
        return self.healthy
