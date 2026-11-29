"""SSRF-guarded local threat-feed synchronization & zero-network domain store (ADR-0010)."""

from __future__ import annotations

import ipaddress
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from packages.analyzers.blacklists.models import BlacklistHit
from packages.analyzers.rdap_dns.policy import validate_rdap_endpoint_url
from packages.normalization.domain import normalize_domain
from packages.privacy.redaction import redact_sensitive_text

DEFAULT_ALLOWED_FEED_HOSTS: frozenset[str] = frozenset(
    {
        "malware-filter.gitlab.io",
        "phishing.army",
    }
)

DEFAULT_THREAT_FEEDS: tuple[tuple[str, str], ...] = (
    (
        "urlhaus",
        "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt",
    ),
    (
        "phishing_army",
        "https://phishing.army/download/phishing_army_blocklist_extended.txt",
    ),
)

_SKIP_HOSTS = frozenset(
    {"localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback"}
)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_feed_domains(raw_text: str) -> set[str]:
    """Extract normalized public domains from hosts-file or one-domain-per-line feeds."""
    domains: set[str] = set()
    for line in raw_text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split()
        candidate = parts[1] if len(parts) >= 2 and _is_ip_literal(parts[0]) else parts[0]
        clean = candidate.strip().lower().rstrip(".")
        if not clean or clean in _SKIP_HOSTS or _is_ip_literal(clean):
            continue
        if any(ch in clean for ch in ("://", "/", "?", "#", "@")):
            continue
        norm = normalize_domain(clean)
        if not norm.normalization_error and norm.ascii_domain and norm.registrable_domain:
            domains.add(norm.ascii_domain)
    return domains


def _atomic_write_text(dest: Path, content: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_feed_", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_name, dest)
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def sync_threat_feeds(
    target_dir: Path,
    *,
    feeds: tuple[tuple[str, str], ...] = DEFAULT_THREAT_FEEDS,
    allowed_hosts: frozenset[str] = DEFAULT_ALLOWED_FEED_HOSTS,
    max_bytes: int = 20_000_000,
    timeout_seconds: float = 20.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, dict[str, object]]:
    """Fetch HTTPS allowlisted threat feeds without redirects and persist atomically."""
    target_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict[str, object]] = {}
    now_iso = datetime.now(UTC).isoformat()

    for feed_name, url in feeds:
        validate_rdap_endpoint_url(url, allowed_hosts)
        safe_name = "".join(c if c.isalnum() or c in {"_", "-"} else "_" for c in feed_name)
        host = (urlsplit(url).hostname or "").strip().lower()
        try:
            with (
                httpx.Client(
                    follow_redirects=False,
                    timeout=timeout_seconds,
                    transport=transport,
                ) as client,
                client.stream(
                    "GET", url, headers={"User-Agent": "OrionEmailShield-FeedSync/1.0"}
                ) as response,
            ):
                if 300 <= response.status_code < 400:
                    raise RuntimeError(f"Redirect blocked ({response.status_code}) for {host}.")
                response.raise_for_status()
                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(
                            f"Feed {safe_name} exceeded max_bytes ({max_bytes})."
                        )
                    chunks.append(chunk)
                raw_text = b"".join(chunks).decode("utf-8", errors="replace")
        except Exception as exc:
            results[safe_name] = {
                "status": "error",
                "source_host": host,
                "error_redacted": redact_sensitive_text(str(exc))[:240],
                "updated_at_utc": now_iso,
            }
            continue

        parsed = sorted(parse_feed_domains(raw_text))
        dest_file = target_dir / f"{safe_name}.domains.txt"
        _atomic_write_text(dest_file, "\n".join(parsed) + ("\n" if parsed else ""))
        results[safe_name] = {
            "status": "ok",
            "source_host": host,
            "domain_count": len(parsed),
            "file": dest_file.name,
            "updated_at_utc": now_iso,
        }

    manifest_path = target_dir / "manifest.json"
    _atomic_write_text(
        manifest_path,
        json.dumps({"updated_at_utc": now_iso, "feeds": results}, indent=2, sort_keys=True),
    )
    return results


class LocalDomainBlocklistStore:
    """In-memory cached local feed + manual denylist store with zero network I/O."""

    def __init__(
        self,
        *,
        feeds_dir: Path | None = None,
        manual_denylist_domains: frozenset[str] = frozenset(),
        protected_domains: frozenset[str] = frozenset(),
    ) -> None:
        self.feeds_dir = feeds_dir
        self.manual_denylist_domains = frozenset(
            d.strip().lower().rstrip(".") for d in manual_denylist_domains if d.strip()
        )
        self.protected_domains = frozenset(
            d.strip().lower().rstrip(".") for d in protected_domains if d.strip()
        )
        self._mtimes: dict[Path, int] = {}
        self._feed_domains: dict[str, frozenset[str]] = {}

    def _reload_if_needed(self) -> None:
        if self.feeds_dir is None or not self.feeds_dir.is_dir():
            self._mtimes = {}
            self._feed_domains = {}
            return

        files = sorted(self.feeds_dir.glob("*.domains.txt"))
        current_mtimes: dict[Path, int] = {}
        for path in files:
            try:
                current_mtimes[path] = path.stat().st_mtime_ns
            except OSError:
                continue

        if current_mtimes == self._mtimes:
            return

        loaded: dict[str, frozenset[str]] = {}
        for path in current_mtimes:
            feed_name = path.name[: -len(".domains.txt")]
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            entries = {
                line.strip().lower().rstrip(".")
                for line in text.splitlines()
                if line.strip() and not line.strip().startswith("#")
            }
            loaded[feed_name] = frozenset(entries)

        self._mtimes = current_mtimes
        self._feed_domains = loaded

    def lookup(
        self,
        domain_ascii: str,
        registrable_domain: str | None,
        *,
        observed_at_utc: datetime | None = None,
    ) -> list[BlacklistHit]:
        """Check local manual denylist + synced threat feeds in O(1)."""
        self._reload_if_needed()
        now = observed_at_utc or datetime.now(UTC)
        clean_dom = domain_ascii.strip().lower().rstrip(".")
        clean_reg = (registrable_domain or clean_dom).strip().lower().rstrip(".")
        candidates = {clean_dom, clean_reg} - {""}
        hits: list[BlacklistHit] = []

        if candidates & self.manual_denylist_domains:
            hits.append(
                BlacklistHit(
                    domain=clean_dom,
                    registrable_domain=clean_reg,
                    source="local_denylist",
                    category="manual_denylist",
                    severity="high",
                    detail_redacted=f"Matched local denylist ({clean_reg})",
                    observed_at_utc=now,
                )
            )

        is_protected = bool(candidates & self.protected_domains) or any(
            clean_dom.endswith(f".{p}") for p in self.protected_domains
        )
        if is_protected:
            return hits

        for feed_name, domain_set in sorted(self._feed_domains.items()):
            if candidates & domain_set:
                hits.append(
                    BlacklistHit(
                        domain=clean_dom,
                        registrable_domain=clean_reg,
                        source=f"feed:{feed_name}",
                        category="threat_feed",
                        severity="high",
                        detail_redacted=f"Matched local threat feed {feed_name} ({clean_reg})",
                        observed_at_utc=now,
                    )
                )

        return hits
