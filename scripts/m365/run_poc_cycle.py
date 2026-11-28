"""Run one bounded M365 PoC cycle (sync -> analyze -> alert -> optional reconcile/purge)."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from apps.worker.poc_runner import M365PocRunner
from apps.worker.processor import MessageJobWorker
from apps.worker.queue import InMemoryJobQueue, JobQueue, RedisJobQueue
from apps.worker.retry import BackoffPolicy
from packages.analyzers.ai import AiTriageService, load_ai_config_from_env
from packages.analyzers.blacklists import (
    DomainBlacklistService,
    load_blacklist_policy_from_env,
)
from packages.analyzers.rdap_dns import (
    DnspythonDnsProvider,
    DomainIntelCache,
    DomainIntelService,
    DomainLookupPolicy,
    HttpRdapProvider,
    InMemoryDomainIntelCache,
    RedisDomainIntelCache,
)
from packages.analyzers.scanners import ClamdTcpScanner, HttpRspamdScanner
from packages.connectors.base.models import AuthorizedMailbox, ProviderType
from packages.connectors.graph import GraphConnectorConfig, GraphMailConnector
from packages.notifications import CompositeAlertDispatcher, load_notification_config_from_env
from packages.rules import RuleEngine
from packages.storage import create_db_engine, create_session_factory


def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val or val.startswith("CHANGE_ME_"):
        raise RuntimeError(f"Environment variable {name} must be configured locally.")
    return val


def _parse_csv(name: str) -> tuple[str, ...]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _parse_mailbox_aliases(raw_env: str, mailbox_ids: tuple[str, ...]) -> dict[str, str]:
    """Map mailbox_id -> human-friendly local alias (pair syntax or positional CSV)."""
    clean = raw_env.strip()
    if not clean:
        return {}
    entries = [item.strip() for item in clean.split(",") if item.strip()]
    if not entries:
        return {}
    aliases: dict[str, str] = {}
    if all(":" in item for item in entries):
        for item in entries:
            mbx, alias = item.split(":", 1)
            mbx_clean = mbx.strip().lower()
            alias_clean = alias.strip()[:64]
            if mbx_clean and alias_clean and not alias_clean.startswith("CHANGE_ME_"):
                aliases[mbx_clean] = alias_clean
        return aliases

    for idx, mbx_id in enumerate(mailbox_ids):
        if idx < len(entries) and entries[idx] and not entries[idx].startswith("CHANGE_ME_"):
            aliases[mbx_id.strip().lower()] = entries[idx][:64]
    return aliases


def _parse_cutoff(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    parsed = datetime.fromisoformat(cleaned)
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Execute one Orion Email Shield M365 PoC sync/analyze/alert cycle."
    )
    parser.add_argument("--max-items", type=int, default=100, help="Max items per mailbox sync.")
    parser.add_argument("--max-jobs", type=int, default=200, help="Max analysis jobs per cycle.")
    parser.add_argument(
        "--reconcile",
        action="store_true",
        help="Run per-mailbox coverage reconciliation after processing jobs.",
    )
    parser.add_argument(
        "--purge-ttl",
        action="store_true",
        help="Purge expired DB records and stale ephemeral files.",
    )
    parser.add_argument(
        "--purge-only",
        action="store_true",
        help="Only run retention/ephemeral TTL purge without hitting Microsoft Graph.",
    )
    parser.add_argument(
        "--skip-scanners",
        action="store_true",
        help="Skip Rspamd/ClamAV network scanners (emergency degraded diagnostics only).",
    )
    parser.add_argument(
        "--in-memory-queue",
        action="store_true",
        help="Use InMemoryJobQueue/InMemoryDomainIntelCache instead of Redis.",
    )
    args = parser.parse_args(argv)

    tenant_id = _require_env("ORION_TENANT_ID")
    db_url = _require_env("ORION_DATABASE_URL")
    mailbox_ids = _parse_csv("ORION_M365_AUTHORIZED_MAILBOXES")
    if not mailbox_ids:
        raise RuntimeError("ORION_M365_AUTHORIZED_MAILBOXES must list at least one mailbox.")

    folders = _parse_csv("ORION_M365_FOLDERS") or ("Inbox",)
    cutoff_utc = _parse_cutoff(_require_env("ORION_M365_CUTOFF_UTC"))
    confidential_domains = frozenset(d.lower() for d in _parse_csv("ORION_CONFIDENTIAL_DOMAINS"))
    protected_domains = tuple(d.lower() for d in _parse_csv("ORION_PROTECTED_DOMAINS"))
    alias_map = _parse_mailbox_aliases(
        os.environ.get("ORION_M365_MAILBOX_ALIASES", ""),
        mailbox_ids,
    )

    mailboxes = tuple(
        AuthorizedMailbox(
            provider=ProviderType.M365,
            tenant_id=tenant_id,
            mailbox_id=mbx_id,
            address_pseudonym=alias_map.get(mbx_id.strip().lower(), f"poc-mbx-{idx + 1:02d}"),
            folders=folders,
        )
        for idx, mbx_id in enumerate(mailbox_ids)
    )

    connector = GraphMailConnector(
        GraphConnectorConfig(
            tenant_id=tenant_id,
            entra_tenant_id=_require_env("ORION_M365_ENTRA_TENANT_ID"),
            client_id=_require_env("ORION_M365_CLIENT_ID"),
            certificate_path=Path(_require_env("ORION_M365_CERT_PATH")),
            private_key_path=Path(_require_env("ORION_M365_KEY_PATH")),
            authorized_mailboxes=mailboxes,
        )
    )

    engine = create_db_engine(db_url)
    session_factory = create_session_factory(engine)
    redis_client = None

    try:
        queue: JobQueue
        intel_cache: DomainIntelCache
        if args.in_memory_queue:
            queue = InMemoryJobQueue(tenant_id=tenant_id)
            intel_cache = InMemoryDomainIntelCache()
        else:
            import redis

            redis_url = _require_env("ORION_REDIS_URL")
            redis_client = redis.Redis.from_url(redis_url)
            queue = RedisJobQueue(redis_client, tenant_id=tenant_id)
            intel_cache = RedisDomainIntelCache(redis_client, tenant_id=tenant_id)

        rdap_policy = DomainLookupPolicy(
            timeout_seconds=float(os.environ.get("ORION_RDAP_TIMEOUT_SECONDS", "3.0")),
            positive_ttl_seconds=int(os.environ.get("ORION_RDAP_POSITIVE_TTL_SECONDS", "86400")),
            negative_ttl_seconds=int(os.environ.get("ORION_RDAP_NEGATIVE_TTL_SECONDS", "900")),
            rate_limit_max_requests=int(os.environ.get("ORION_RDAP_RATE_LIMIT_MAX", "30")),
            rate_limit_window_seconds=float(
                os.environ.get("ORION_RDAP_RATE_LIMIT_WINDOW_SECONDS", "60")
            ),
            confidential_domains=confidential_domains,
        )
        domain_intel_svc = DomainIntelService(
            rdap_provider=HttpRdapProvider(),
            dns_provider=DnspythonDnsProvider(),
            cache=intel_cache,
            policy=rdap_policy,
        )

        clamav_scanner = None
        rspamd_scanner = None
        if not args.skip_scanners:
            clamav_scanner = ClamdTcpScanner(
                host=os.environ.get("ORION_CLAMAV_HOST", "127.0.0.1"),
                port=int(os.environ.get("ORION_CLAMAV_PORT", "3310")),
                max_stream_bytes=int(os.environ.get("ORION_CLAMAV_MAX_STREAM_BYTES", "25000000")),
                timeout_seconds=float(os.environ.get("ORION_CLAMAV_TIMEOUT_SECONDS", "10.0")),
                max_signature_age_hours=float(
                    os.environ.get("ORION_CLAMAV_MAX_SIG_AGE_HOURS", "48")
                ),
            )
            rspamd_scanner = HttpRspamdScanner(
                base_url=os.environ.get("ORION_RSPAMD_URL", "http://127.0.0.1:11333"),
                max_scan_bytes=int(os.environ.get("ORION_RSPAMD_MAX_SCAN_BYTES", "25000000")),
                timeout_seconds=float(os.environ.get("ORION_RSPAMD_TIMEOUT_SECONDS", "10.0")),
            )

        notif_cfg = load_notification_config_from_env(tenant_id=tenant_id)
        dispatcher = CompositeAlertDispatcher(notif_cfg)

        backoff = BackoffPolicy(
            max_attempts=int(os.environ.get("ORION_WORKER_MAX_ATTEMPTS", "5")),
        )
        ai_cfg = load_ai_config_from_env(
            confidential_domains=confidential_domains,
            protected_domains=frozenset(protected_domains),
        )
        ai_service = AiTriageService(ai_cfg) if ai_cfg.enabled else None
        blacklist_policy = load_blacklist_policy_from_env(
            confidential_domains=confidential_domains,
            protected_domains=frozenset(protected_domains),
        )
        blacklist_svc = DomainBlacklistService(blacklist_policy, cache=intel_cache)
        worker = MessageJobWorker(
            session_factory=session_factory,
            tenant_id=tenant_id,
            queue=queue,
            backoff_policy=backoff,
            max_mime_bytes=int(os.environ.get("ORION_MIME_MAX_RAW_BYTES", "25000000")),
            domain_intel_service=domain_intel_svc,
            blacklist_service=blacklist_svc,
            rspamd_scanner=rspamd_scanner,
            clamav_scanner=clamav_scanner,
            rule_engine=RuleEngine(),
            ai_service=ai_service,
            protected_domains=protected_domains,
        )

        eph_env = os.environ.get("ORION_EPHEMERAL_DIR", "").strip()
        ephemeral_dir = Path(eph_env) if eph_env else None
        if ephemeral_dir is not None:
            ephemeral_dir.mkdir(parents=True, exist_ok=True)

        runner = M365PocRunner(
            worker=worker,
            connector=connector,
            mailboxes=mailboxes,
            cutoff_utc=cutoff_utc,
            dispatcher=dispatcher,
            ephemeral_dir=ephemeral_dir,
            clamav_scanner=clamav_scanner,
            rspamd_scanner=rspamd_scanner,
        )
        summary = runner.run_cycle(
            max_items_per_mailbox=args.max_items,
            max_jobs=args.max_jobs,
            run_reconcile=args.reconcile,
            run_retention_purge=args.purge_ttl,
            purge_only=args.purge_only,
            findings_retention_days=int(os.environ.get("ORION_RETENTION_FINDINGS_DAYS", "90")),
            audit_retention_days=int(os.environ.get("ORION_RETENTION_AUDIT_DAYS", "180")),
            ephemeral_ttl_hours=float(os.environ.get("ORION_RAW_EPHEMERAL_TTL_HOURS", "24")),
        )
        print(summary.model_dump_json(indent=2))
        if (
            not args.purge_only
            and summary.mailboxes_attempted > 0
            and summary.mailboxes_synced == 0
        ):
            return 2
        return 0
    finally:
        if redis_client is not None:
            redis_client.close()
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
