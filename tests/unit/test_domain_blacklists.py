"""Offline unit tests for hybrid DNSBL, local threat feeds, R12 rule & worker pipeline."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config

from apps.worker.processor import MessageJobWorker
from apps.worker.queue import InMemoryJobQueue
from packages.analyzers.blacklists import (
    BlacklistHit,
    BlacklistPolicy,
    DnsblZoneQueryResult,
    DomainBlacklistService,
    LocalDomainBlocklistStore,
    MockDnsblProvider,
    classify_dnsbl_reply,
    load_blacklist_policy_from_env,
    parse_feed_domains,
    sync_threat_feeds,
)
from packages.analyzers.rdap_dns import InMemoryDomainIntelCache
from packages.connectors.base.models import (
    AuthorizedMailbox,
    ProviderType,
    RawMessageRef,
    SyncBatch,
    SyncCursor,
)
from packages.normalization.dto import (
    EmailAddressRef,
    HeaderSummary,
    NormalizedEmailDTO,
    TrustedAuthSummary,
)
from packages.rules import RuleEngine, RuleEvaluationContext
from packages.storage import StorageRepository, create_db_engine, create_session_factory

REPO_ROOT = Path(__file__).resolve().parents[2]


def _setup_migrated_sqlite(tmp_path: Path, db_name: str = "bl_unit.db") -> tuple[Any, Any]:
    db_url = f"sqlite:///{(tmp_path / db_name).as_posix()}"
    cfg = Config(str(REPO_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    return engine, create_session_factory(engine)


class _DummyBlacklistConnector:
    def __init__(self, raw_mime: bytes, ref: RawMessageRef) -> None:
        self._raw = raw_mime
        self._ref = ref

    def list_authorized_mailboxes(self, tenant_id: str) -> tuple[AuthorizedMailbox, ...]:
        del tenant_id
        return ()

    def initial_sync(
        self,
        mailbox: AuthorizedMailbox,
        cutoff_utc: datetime,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        del cutoff_utc, max_items
        return SyncBatch(
            items=(self._ref,),
            next_cursor=SyncCursor(
                provider=mailbox.provider,
                tenant_id=mailbox.tenant_id,
                mailbox_id=mailbox.mailbox_id,
                folder_id="Inbox",
                opaque_token="cursor-bl-1",
                updated_at_utc=datetime.now(UTC),
            ),
            has_more=False,
        )

    def sync(
        self,
        mailbox: AuthorizedMailbox,
        cursor: SyncCursor,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        del mailbox, cursor, max_items
        return SyncBatch(items=(), next_cursor=None, has_more=False)

    def fetch_message_mime(self, message_ref: RawMessageRef, *, max_bytes: int) -> bytes:
        del message_ref, max_bytes
        return self._raw

    def fetch_attachment(
        self,
        message_ref: RawMessageRef,
        attachment_id: str,
        *,
        max_bytes: int,
    ) -> bytes:
        del message_ref, attachment_id, max_bytes
        return b""

    def healthcheck(self) -> dict[str, str]:
        return {"status": "ok"}

    def revoke(self) -> None:
        return None


def test_classify_dnsbl_reply_decodes_uribl_spamhaus_and_surbl() -> None:
    st_u_black, hits_u = classify_dnsbl_reply("multi.uribl.com", ["127.0.0.2"])
    assert st_u_black == "listed"
    assert hits_u[0][0] == "uribl_black" and hits_u[0][1] == "high"

    st_u_grey, hits_g = classify_dnsbl_reply("multi.uribl.com", ["127.0.0.4"])
    assert st_u_grey == "listed"
    assert hits_g[0][0] == "uribl_grey" and hits_g[0][1] == "medium"

    st_u_multi, hits_m = classify_dnsbl_reply("multi.uribl.com", ["127.0.0.14"])
    assert st_u_multi == "listed"
    assert {cat for cat, _, _ in hits_m} == {"uribl_black", "uribl_red", "uribl_grey"}

    st_u_blk, hits_blk = classify_dnsbl_reply("multi.uribl.com", ["127.0.0.1"])
    assert st_u_blk == "rate_limited" and hits_blk == []

    st_sh, hits_sh = classify_dnsbl_reply("dbl.spamhaus.org", ["127.0.1.4"])
    assert st_sh == "listed"
    assert hits_sh[0][0] == "phishing" and hits_sh[0][1] == "high"

    st_sh_blk, hits_sh_blk = classify_dnsbl_reply("dbl.spamhaus.org", ["127.255.255.254"])
    assert st_sh_blk == "rate_limited" and hits_sh_blk == []

    st_su, hits_su = classify_dnsbl_reply("multi.surbl.org", ["127.0.0.8"])
    assert st_su == "listed"
    assert hits_su[0][0] == "phishing" and hits_su[0][1] == "high"

    st_su_blk, hits_su_blk = classify_dnsbl_reply("multi.surbl.org", ["127.0.0.1"])
    assert st_su_blk == "rate_limited" and hits_su_blk == []


def test_parse_sync_and_lookup_local_threat_feeds(tmp_path: Path) -> None:
    sample_hosts = (
        "# Abuse.ch test feed\n"
        "127.0.0.1 localhost\n"
        "0.0.0.0 BadPhish.Example\n"
        "127.0.0.1 malware-drop.test\n"
        "https://ignored-url.example/path\n"
    )
    parsed = parse_feed_domains(sample_hosts)
    assert parsed == {"badphish.example", "malware-drop.test"}

    def _mock_feed_transport(request: httpx.Request) -> httpx.Response:
        if request.url.host == "malware-filter.gitlab.io":
            return httpx.Response(200, text="127.0.0.1 payload-c2.example\n")
        return httpx.Response(200, text="phish-login.test\n")

    feeds_dir = tmp_path / "feeds"
    summary = sync_threat_feeds(
        feeds_dir,
        transport=httpx.MockTransport(_mock_feed_transport),
    )
    assert summary["urlhaus"]["status"] == "ok"
    assert summary["urlhaus"]["domain_count"] == 1
    assert summary["phishing_army"]["domain_count"] == 1
    manifest = json.loads((feeds_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["feeds"]["urlhaus"]["file"] == "urlhaus.domains.txt"

    store = LocalDomainBlocklistStore(
        feeds_dir=feeds_dir,
        manual_denylist_domains=frozenset({"blocked-manual.example"}),
        protected_domains=frozenset({"despacho.example"}),
    )
    hits_urlhaus = store.lookup("sub.payload-c2.example", "payload-c2.example")
    assert len(hits_urlhaus) == 1
    assert hits_urlhaus[0].source == "feed:urlhaus"
    assert hits_urlhaus[0].severity == "high"

    hits_manual = store.lookup("blocked-manual.example", "blocked-manual.example")
    assert len(hits_manual) == 1
    assert hits_manual[0].source == "local_denylist"


def test_hybrid_blacklist_service_cache_and_r12_rule(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    now = datetime.now(UTC)
    feeds_dir = tmp_path / "local_feeds"
    feeds_dir.mkdir()
    (feeds_dir / "phishing_army.domains.txt").write_text("known-phish.test\n", encoding="utf-8")

    monkeypatch.setenv("ORION_DNSBL_ENABLED", "true")
    monkeypatch.setenv("ORION_DNSBL_ZONES", "multi.uribl.com")
    monkeypatch.setenv("ORION_THREAT_FEEDS_DIR", str(feeds_dir))
    monkeypatch.setenv("ORION_LOCAL_DENYLIST_DOMAINS", "manual-bad.example")
    policy = load_blacklist_policy_from_env(
        confidential_domains=frozenset({"vip.example"}),
        protected_domains=frozenset({"despacho.example"}),
    ).model_copy(update={"allow_reserved_test_domains": True})

    provider = MockDnsblProvider(
        responses={
            ("listed-spam.example", "multi.uribl.com"): DnsblZoneQueryResult(
                zone_label="multi.uribl.com",
                status="listed",
                hits=(
                    BlacklistHit(
                        domain="listed-spam.example",
                        registrable_domain="listed-spam.example",
                        source="dnsbl:multi.uribl.com",
                        category="uribl_grey",
                        severity="medium",
                        detail_redacted="URIBL grey",
                        observed_at_utc=now,
                    ),
                ),
            ),
            ("slow-domain.example", "multi.uribl.com"): DnsblZoneQueryResult(
                zone_label="multi.uribl.com",
                status="timeout",
                detail_redacted="dnsbl_timeout:multi.uribl.com",
            ),
        }
    )
    cache = InMemoryDomainIntelCache()
    svc = DomainBlacklistService(
        policy,
        dnsbl_provider=provider,
        cache=cache,
        clock=lambda: now,
    )

    # First check queries DNSBL + local store
    res1 = svc.check_domains(["known-phish.test", "listed-spam.example", "clean.example"])
    assert len(res1.hits) == 2
    assert res1.highest_severity == "high"
    assert len(provider.queries_received) == 3

    # Second check hits Redis/InMemory cache cleanly
    res2 = svc.check_domains(["listed-spam.example"])
    assert len(res2.hits) == 1
    assert res2.hits[0].from_cache is True
    assert len(provider.queries_received) == 3

    # RuleEngine evaluates R12 high-risk (+40) and medium-risk (+25) and unknown (0)
    dto = NormalizedEmailDTO(
        provider=ProviderType.M365,
        tenant_id="t-bl",
        mailbox_id="u@despacho.example",
        immutable_id="imm-r12",
        received_at_utc=now,
        parsed_at_utc=now,
        raw_size_bytes=200,
        raw_sha256="a" * 64,
        parse_status="ok",
        parts_inspected=1,
        max_depth_seen=1,
        headers=HeaderSummary(
            subject="Aviso",
            from_addresses=(
                EmailAddressRef(
                    address="a@known-phish.test",
                    local_part="a",
                    domain_ascii="known-phish.test",
                    domain_unicode="known-phish.test",
                    registrable_domain="known-phish.test",
                ),
            ),
        ),
        trusted_upstream_auth=TrustedAuthSummary(
            source="m365_trusted_metadata", spf="pass", dkim="pass", dmarc="pass"
        ),
        text_sha256="b" * 64,
    )
    risk_high = RuleEngine().evaluate(
        RuleEvaluationContext(dto=dto, blacklist_result=res1, evaluated_at_utc=now)
    )
    r12_high = [f for f in risk_high.findings if f.rule_id == "R12_DOMAIN_BLACKLIST"][0]
    assert r12_high.state == "match"
    assert r12_high.weight == 40
    assert risk_high.score >= 40

    risk_med = RuleEngine().evaluate(
        RuleEvaluationContext(dto=dto, blacklist_result=res2, evaluated_at_utc=now)
    )
    r12_med = [f for f in risk_med.findings if f.rule_id == "R12_DOMAIN_BLACKLIST"][0]
    assert r12_med.weight == 25

    res_to = svc.check_domains(["slow-domain.example"])
    assert res_to.overall_status == "unknown"
    risk_to = RuleEngine().evaluate(
        RuleEvaluationContext(dto=dto, blacklist_result=res_to, evaluated_at_utc=now)
    )
    r12_to = [f for f in risk_to.findings if f.rule_id == "R12_DOMAIN_BLACKLIST"][0]
    assert r12_to.state == "unknown"
    assert r12_to.weight == 0


def test_worker_persists_r12_blacklist_finding_on_malicious_url_domain(tmp_path: Path) -> None:
    engine, session_factory = _setup_migrated_sqlite(tmp_path)
    tenant_id = "t-bl-worker"
    now = datetime.now(UTC)

    feeds_dir = tmp_path / "worker_feeds"
    feeds_dir.mkdir()
    (feeds_dir / "urlhaus.domains.txt").write_text("evil-dropper.example\n", encoding="utf-8")

    bl_svc = DomainBlacklistService(
        BlacklistPolicy(
            dnsbl_enabled=False,
            threat_feeds_dir=feeds_dir,
            protected_domains=frozenset({"despacho.example"}),
        )
    )

    raw_mime = (
        b"From: Remitente <info@neutral.test>\r\n"
        b"To: mbx@despacho.example\r\n"
        b"Subject: Revisar documento\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Descargar en https://evil-dropper.example/doc"
    )
    mbx = AuthorizedMailbox(
        provider=ProviderType.M365,
        tenant_id=tenant_id,
        mailbox_id="mbx@despacho.example",
        address_pseudonym="Socio-01",
        folders=("Inbox",),
    )
    ref = RawMessageRef(
        provider=ProviderType.M365,
        tenant_id=tenant_id,
        mailbox_id="mbx@despacho.example",
        folder_id="Inbox",
        immutable_id="imm-bl-worker-1",
        received_at_utc=now - timedelta(minutes=1),
    )

    try:
        worker = MessageJobWorker(
            session_factory=session_factory,
            tenant_id=tenant_id,
            queue=InMemoryJobQueue(tenant_id),
            rule_engine=RuleEngine(),
            blacklist_service=bl_svc,
            protected_domains=("despacho.example",),
        )
        assert (
            worker.ingest_sync_batch(
                _DummyBlacklistConnector(raw_mime, ref),
                mbx,
                cutoff_utc=now - timedelta(hours=1),
            )
            == 1
        )
        assert worker.process_next_job(_DummyBlacklistConnector(raw_mime, ref)) == "succeeded"

        with session_factory() as session:
            repo = StorageRepository(session, tenant_id)
            listed, total = repo.list_incidents()
            assert total == 1
            detail = repo.get_incident_detail(uuid.UUID(listed[0]["incident_id"]))
            assert detail is not None
            r12 = [f for f in detail["findings"] if f["rule_id"] == "R12_DOMAIN_BLACKLIST"]
            assert len(r12) == 1
            assert r12[0]["state"] == "match"
            assert r12[0]["weight"] == 40
            assert detail["score"] >= 40
    finally:
        engine.dispose()
