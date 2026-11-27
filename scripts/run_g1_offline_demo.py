"""Offline Gate G1 demonstration and latency benchmark on synthetic RFC 2606 corpus."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import statistics
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import func, select

from packages.analyzers.rdap_dns import (
    DomainIntelService,
    DomainLookupPolicy,
    InMemoryDomainIntelCache,
    MockDnsProvider,
    MockRdapProvider,
    RdapResult,
    SlidingWindowRateLimiter,
)
from packages.analyzers.scanners import MockClamAvScanner, MockRspamdScanner
from packages.connectors.base.models import ProviderType, RawMessageRef
from packages.normalization.dto import TrustedAuthSummary
from packages.normalization.mime_parser import BoundedMimeParser
from packages.privacy import purge_expired_ephemeral_files
from packages.rules import (
    AllowlistEntry,
    RuleEngine,
    RuleEvaluationContext,
)
from packages.storage import (
    IncidentRecord,
    StorageRepository,
    create_db_engine,
    create_session_factory,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "mime"


@dataclass(frozen=True, slots=True)
class _SyntheticDemoCase:
    fixture_id: str
    category: str
    raw_mime: bytes
    sender_is_new: bool | None
    scan_payloads: tuple[bytes, ...] = ()
    trusted_auth: TrustedAuthSummary | None = None
    allowlist_entries: tuple[AllowlistEntry, ...] = ()


@dataclass(frozen=True, slots=True)
class FixtureDemoOutcome:
    """Evaluated outcome for one synthetic message in the Gate G1 offline pipeline."""

    fixture_id: str
    category: str
    parse_status: str
    raw_persisted: bool
    deletion_verified: bool
    score: int
    risk_level: str
    classification_label: str
    allowlist_applied: bool
    matched_rules: tuple[str, ...]
    incident_opened: bool


@dataclass(frozen=True, slots=True)
class LatencyMetrics:
    """Latency percentiles (milliseconds) measured over full offline per-message runs."""

    sample_count: int
    min_ms: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    throughput_msgs_per_sec: float


@dataclass(frozen=True, slots=True)
class G1DemoReport:
    """Complete reproducible summary emitted by the Gate G1 offline demonstration."""

    generated_at_utc: str
    corpus_size: int
    iterations: int
    all_deletion_proofs_verified: bool
    residual_ephemeral_files: int
    incidents_opened_count: int
    replay_duplicate_incidents: int
    latency: LatencyMetrics
    outcomes: tuple[FixtureDemoOutcome, ...]


def _build_eicar_bytes() -> bytes:
    # Assembled strictly at runtime from harmless fragments; zero literal signature in source.
    p1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    p2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
    p3 = "$H+H*"
    return (p1 + p2 + p3).encode("ascii")


def _build_mime_with_attachment(
    *,
    sender: str,
    recipient: str,
    subject: str,
    body_text: str,
    filename: str,
    content_type: str,
    payload: bytes,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = "Fri, 27 Nov 2026 12:30:00 -0500"
    msg["Message-ID"] = f"<{hashlib.sha256(filename.encode()).hexdigest()[:16]}@demo.example>"
    msg.set_content(body_text)
    maintype, subtype = content_type.split("/", 1)
    msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename=filename)
    # Use base64 cleanly via EmailMessage standard output
    _ = base64.b64encode(payload)
    return msg.as_bytes()


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 3)
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    frac = rank - lo
    val = sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * frac
    return round(val, 3)


def _load_demo_corpus(now: datetime) -> tuple[list[_SyntheticDemoCase], bytes]:
    manifest = json.loads((FIXTURES_DIR / "manifest.json").read_text(encoding="utf-8"))
    cases: list[_SyntheticDemoCase] = []

    allow_legit_new = (
        AllowlistEntry(
            scope_type="registrable_domain",
            scope_value="new-boutique-counsel.example",
            justification="G1 offline demo partner directory verification.",
            expires_at_utc=now + timedelta(days=30),
        ),
    )

    for entry in manifest["fixtures"]:
        fname = str(entry["file"])
        category = str(entry["category"])
        raw = (FIXTURES_DIR / fname).read_bytes()
        is_legit = category.startswith("legitimate_") or fname == "09_benign_attachment_hash.eml"
        cases.append(
            _SyntheticDemoCase(
                fixture_id=fname,
                category=category,
                raw_mime=raw,
                sender_is_new=not is_legit,
                allowlist_entries=(
                    allow_legit_new if fname == "02_legit_en_new_known_domain.eml" else ()
                ),
            )
        )

    eicar_bytes = _build_eicar_bytes()
    eicar_mime = _build_mime_with_attachment(
        sender="Alert Demo <sender-malware@malicious-test.example>",
        recipient="Intake <recepcion@despacho-prueba.example>",
        subject="Synthetic malware detection verification",
        body_text="Synthetic EICAR test attachment for offline scanner check.",
        filename="eicar_synthetic_test.bin",
        content_type="application/octet-stream",
        payload=eicar_bytes,
    )
    cases.append(
        _SyntheticDemoCase(
            fixture_id="11_synthetic_eicar_attachment.eml",
            category="confirmed_malware_eicar_memory",
            raw_mime=eicar_mime,
            sender_is_new=True,
            scan_payloads=(eicar_bytes,),
        )
    )

    encrypted_placeholder = b"SYNTHETIC-ENCRYPTED-ZIP-PAYLOAD-PLACEHOLDER"
    encrypted_mime = _build_mime_with_attachment(
        sender="Partner <sender-enc@encrypted-test.example>",
        recipient="Intake <recepcion@despacho-prueba.example>",
        subject="Protected archive verification",
        body_text="Encrypted archive fail-closed verification fixture.",
        filename="protected_docs.zip",
        content_type="application/zip",
        payload=encrypted_placeholder,
    )
    cases.append(
        _SyntheticDemoCase(
            fixture_id="12_synthetic_encrypted_zip.eml",
            category="unanalyzable_encrypted_archive",
            raw_mime=encrypted_mime,
            sender_is_new=False,
            scan_payloads=(encrypted_placeholder,),
        )
    )
    return cases, encrypted_placeholder


def run_demo(*, iterations: int = 10, now_utc: datetime | None = None) -> G1DemoReport:
    """Execute the complete Phase 1 offline pipeline across all synthetic fixtures."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1.")

    now = now_utc or datetime(2026, 11, 27, 18, 30, tzinfo=UTC)
    cases, encrypted_placeholder = _load_demo_corpus(now)
    enc_sha256 = hashlib.sha256(encrypted_placeholder).hexdigest()

    parser = BoundedMimeParser()
    rule_engine = RuleEngine()
    rdap_provider = MockRdapProvider(
        responses={
            "firma-cliente.example": RdapResult(
                registrable_domain="firma-cliente.example",
                status="ok",
                source="mock_rdap",
                observed_at_utc=now,
                domain_age_days=1200,
            ),
            "new-boutique-counsel.example": RdapResult(
                registrable_domain="new-boutique-counsel.example",
                status="ok",
                source="mock_rdap",
                observed_at_utc=now,
                domain_age_days=4,
            ),
            "parceiro-juridico.example": RdapResult(
                registrable_domain="parceiro-juridico.example",
                status="ok",
                source="mock_rdap",
                observed_at_utc=now,
                domain_age_days=800,
            ),
            "estudio-reciente-uno.example": RdapResult(
                registrable_domain="estudio-reciente-uno.example",
                status="ok",
                source="mock_rdap",
                observed_at_utc=now,
                domain_age_days=3,
            ),
            "aliado-seguro.example": RdapResult(
                registrable_domain="aliado-seguro.example",
                status="ok",
                source="mock_rdap",
                observed_at_utc=now,
                domain_age_days=900,
            ),
        },
        default_status="unknown",
    )
    dns_provider = MockDnsProvider(default_status="ok")
    domain_intel_svc = DomainIntelService(
        rdap_provider=rdap_provider,
        dns_provider=dns_provider,
        cache=InMemoryDomainIntelCache(),
        rate_limiter=SlidingWindowRateLimiter(max_requests=1000, window_seconds=60.0),
        policy=DomainLookupPolicy(allow_reserved_test_domains=True),
        clock=lambda: now,
    )
    rspamd = MockRspamdScanner(clock=lambda: now)
    clamav = MockClamAvScanner(
        verdicts_by_sha256={
            enc_sha256: ("unanalyzable_encrypted", "Heuristics.Encrypted.Zip"),
        },
        clock=lambda: now,
    )

    latencies_ms: list[float] = []
    outcomes: list[FixtureDemoOutcome] = []
    all_proofs_verified = True
    replay_duplicates = 0
    incidents_total = 0

    with tempfile.TemporaryDirectory(prefix="orion_g1_demo_") as tmp_str:
        tmp_path = Path(tmp_str)
        eph_dir = tmp_path / "ephemeral_raw"
        db_url = f"sqlite:///{(tmp_path / 'g1_demo.db').as_posix()}"

        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
        cfg.set_main_option("sqlalchemy.url", db_url)
        command.upgrade(cfg, "head")

        engine = create_db_engine(db_url)
        session_factory = create_session_factory(engine)
        try:
            with session_factory() as session:
                repo = StorageRepository(session, "tenant-g1-demo")
                repo.upsert_mailbox(
                    provider=ProviderType.SYNTHETIC.value,
                    tenant_id="tenant-g1-demo",
                    mailbox_id="mbx-g1-demo",
                    address_pseudonym="intake-g1",
                )
                session.commit()

            for it in range(iterations):
                for case in cases:
                    t0 = time.perf_counter()

                    dto, proof = parser.parse_ephemeral(
                        case.raw_mime,
                        provider=ProviderType.SYNTHETIC,
                        tenant_id="tenant-g1-demo",
                        mailbox_id="mbx-g1-demo",
                        immutable_id=case.fixture_id,
                        received_at_utc=now,
                        trusted_upstream_auth=case.trusted_auth,
                        ephemeral_dir=eph_dir,
                    )
                    if not proof.verified_absent or dto.raw_persisted:
                        all_proofs_verified = False
                        raise RuntimeError(
                            "Ephemeral deletion proof or raw_persisted invariant failed for "
                            f"{case.fixture_id}."
                        )

                    primary_domain = (
                        dto.headers.from_addresses[0].domain_ascii
                        if dto.headers.from_addresses
                        else ""
                    )
                    intel = (
                        domain_intel_svc.lookup_domain(primary_domain) if primary_domain else None
                    )
                    rspamd_res = rspamd.scan_mime(case.raw_mime)
                    payloads = case.scan_payloads if case.scan_payloads else (case.raw_mime,)
                    clam_results = tuple(clamav.scan_bytes(p) for p in payloads)

                    risk = rule_engine.evaluate(
                        RuleEvaluationContext(
                            dto=dto,
                            domain_intel=intel,
                            clamav_results=clam_results,
                            rspamd_result=rspamd_res,
                            sender_is_new=case.sender_is_new,
                            protected_domains=("despacho-prueba.example",),
                            allowlist_entries=case.allowlist_entries,
                            evaluated_at_utc=now,
                        )
                    )

                    if risk.classification_label == "confirmed_malware":
                        incident_severity: str | None = "critical"
                    elif risk.classification_label == "unanalyzable":
                        incident_severity = (
                            "medium" if risk.risk_level == "low" else risk.risk_level
                        )
                    elif risk.risk_level in {"medium", "high", "critical"}:
                        incident_severity = risk.risk_level
                    else:
                        incident_severity = None

                    with session_factory() as session:
                        repo = StorageRepository(session, "tenant-g1-demo")
                        ref = RawMessageRef(
                            provider=ProviderType.SYNTHETIC,
                            tenant_id="tenant-g1-demo",
                            mailbox_id="mbx-g1-demo",
                            folder_id="Inbox",
                            immutable_id=case.fixture_id,
                            received_at_utc=now,
                        )
                        msg_rec, job_rec, _ = repo.register_message_and_job_idempotent(ref)
                        summary_txt = f"G1 demo {risk.classification_label} score={risk.score}"
                        analysis_rec, incident_rec = repo.record_analysis_and_incident_idempotent(
                            message_ref_id=msg_rec.id,
                            dto=dto,
                            policy_version=risk.policy_version,
                            correlation_id=f"g1-it{it}-{case.fixture_id}",
                            incident_severity=incident_severity,
                            incident_score=risk.score,
                            classification_label=risk.classification_label,
                            incident_summary=summary_txt,
                        )
                        if it == 0:
                            repo.record_findings(
                                analysis_id=analysis_rec.id, findings=risk.findings
                            )
                        if job_rec.status != "succeeded":
                            msg_st = "analyzed" if dto.parse_status == "ok" else dto.parse_status
                            repo.mark_job_succeeded(
                                job_rec,
                                message_status=msg_st,
                                raw_sha256=dto.raw_sha256,
                            )
                        session.commit()

                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)

                    if it == 0:
                        matched = tuple(
                            f"{f.rule_id} (allowlisted)" if f.suppressed_by_allowlist else f.rule_id
                            for f in risk.findings
                            if f.state == "match"
                        )
                        outcomes.append(
                            FixtureDemoOutcome(
                                fixture_id=case.fixture_id,
                                category=case.category,
                                parse_status=dto.parse_status,
                                raw_persisted=dto.raw_persisted,
                                deletion_verified=proof.verified_absent,
                                score=risk.score,
                                risk_level=risk.risk_level,
                                classification_label=risk.classification_label,
                                allowlist_applied=risk.allowlist_applied,
                                matched_rules=matched,
                                incident_opened=incident_rec is not None,
                            )
                        )

            # Verify idempotent replay adds zero duplicate incidents
            with session_factory() as session:
                repo = StorageRepository(session, "tenant-g1-demo")
                incidents_before = int(
                    session.scalar(select(func.count()).select_from(IncidentRecord)) or 0
                )
                replay_case = cases[3]  # 04_suspect_lawyer_pattern.eml
                replay_dto, _ = parser.parse_ephemeral(
                    replay_case.raw_mime,
                    provider=ProviderType.SYNTHETIC,
                    tenant_id="tenant-g1-demo",
                    mailbox_id="mbx-g1-demo",
                    immutable_id=replay_case.fixture_id,
                    received_at_utc=now,
                    ephemeral_dir=eph_dir,
                )
                ref_replay = RawMessageRef(
                    provider=ProviderType.SYNTHETIC,
                    tenant_id="tenant-g1-demo",
                    mailbox_id="mbx-g1-demo",
                    folder_id="Inbox",
                    immutable_id=replay_case.fixture_id,
                    received_at_utc=now,
                )
                msg_rep, _, created_rep = repo.register_message_and_job_idempotent(ref_replay)
                if created_rep:
                    raise RuntimeError("Replay unexpectedly created a new job.")
                repo.record_analysis_and_incident_idempotent(
                    message_ref_id=msg_rep.id,
                    dto=replay_dto,
                    policy_version=rule_engine.policy.policy_version,
                    correlation_id="g1-replay-check",
                    incident_severity="high",
                    incident_score=75,
                    classification_label="suspicion",
                )
                session.commit()
                incidents_after = int(
                    session.scalar(select(func.count()).select_from(IncidentRecord)) or 0
                )
                incidents_total = incidents_after
                replay_duplicates = incidents_after - incidents_before

            purge_expired_ephemeral_files(
                eph_dir, max_age_hours=0.0, now_utc=now + timedelta(seconds=1)
            )
            residual_files = len(list(eph_dir.iterdir())) if eph_dir.exists() else 0
        finally:
            engine.dispose()

    sorted_lat = sorted(latencies_ms)
    total_elapsed_s = sum(sorted_lat) / 1000.0
    latency = LatencyMetrics(
        sample_count=len(sorted_lat),
        min_ms=round(sorted_lat[0], 3),
        mean_ms=round(statistics.fmean(sorted_lat), 3),
        p50_ms=_percentile(sorted_lat, 50.0),
        p95_ms=_percentile(sorted_lat, 95.0),
        p99_ms=_percentile(sorted_lat, 99.0),
        max_ms=round(sorted_lat[-1], 3),
        throughput_msgs_per_sec=round(len(sorted_lat) / total_elapsed_s, 1)
        if total_elapsed_s > 0
        else 0.0,
    )

    return G1DemoReport(
        generated_at_utc=now.isoformat(),
        corpus_size=len(cases),
        iterations=iterations,
        all_deletion_proofs_verified=all_proofs_verified,
        residual_ephemeral_files=residual_files,
        incidents_opened_count=incidents_total,
        replay_duplicate_incidents=replay_duplicates,
        latency=latency,
        outcomes=tuple(outcomes),
    )


def _format_markdown(report: G1DemoReport) -> str:
    hdr = (
        f"Orion Email Shield - Gate G1 Offline Demo "
        f"({report.corpus_size} fixtures x {report.iterations} iterations = "
        f"{report.latency.sample_count} runs)"
    )
    lines = [
        hdr,
        "",
        "| Fixture | Parse | Score | Risk | Label | Allowlist | Incident | Matched Rules |",
        "| :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in report.outcomes:
        rules_str = ", ".join(item.matched_rules) if item.matched_rules else "-"
        lines.append(
            f"| {item.fixture_id} | {item.parse_status} | {item.score} | "
            f"{item.risk_level} | {item.classification_label} | {item.allowlist_applied} | "
            f"{item.incident_opened} | {rules_str} |"
        )
    lines.extend(
        [
            "",
            (
                f"Latency (ms): min={report.latency.min_ms}, mean={report.latency.mean_ms}, "
                f"p50={report.latency.p50_ms}, p95={report.latency.p95_ms}, "
                f"p99={report.latency.p99_ms}, max={report.latency.max_ms} "
                f"({report.latency.throughput_msgs_per_sec} msgs/s)"
            ),
            (
                f"Invariants: deletion_proofs_verified={report.all_deletion_proofs_verified}, "
                f"residual_ephemeral_files={report.residual_ephemeral_files}, "
                f"incidents_opened={report.incidents_opened_count}, "
                f"replay_duplicate_incidents={report.replay_duplicate_incidents}"
            ),
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(description="Run Orion Email Shield Gate G1 offline demo.")
    arg_parser.add_argument("--iterations", type=int, default=10)
    arg_parser.add_argument("--json-out", type=Path, default=None)
    args = arg_parser.parse_args(argv)

    report = run_demo(iterations=args.iterations)
    print(_format_markdown(report))
    if args.json_out is not None:
        args.json_out.write_text(
            json.dumps(asdict(report), indent=2, sort_keys=True),
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
