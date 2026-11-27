# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **T10:** Private repository scaffold, governance (`AGENTS.md`, `SECURITY.md`, `LICENSE`, `.gitignore`, `.gitattributes`), `.env.example` placeholders, `ADR-0001`, initial STRIDE threat model, S01–S14 security control matrix, Phase 1 backlog, local runbook, hardened Docker Compose foundation (`postgres` + `redis` pinned by digest), GitHub Actions CI pipeline, and minimal FastAPI `/v1/health` stub.
- **T11:** Read-only `ProviderConnector` interface and models, privacy log redaction and verified ephemeral raw deletion utilities, normalized provider-neutral `NormalizedEmailDTO`, offline IDNA/PSL domain normalizer, offline HTML sanitizer, in-memory ZIP/zip-bomb guard, bounded `BoundedMimeParser`, synthetic RFC 2606 MIME fixtures without PII, and unit/security test suites.
- **T12:** 14-table SQLAlchemy 2.0 schema (`packages/storage`), Alembic migrations (`0001_initial_phase1_schema`), tenant-isolated parameterized `StorageRepository`, `RedisJobQueue`/`InMemoryJobQueue`, exponential `BackoffPolicy` with jitter and `Retry-After`, `MessageJobWorker` (idempotent ingestion, durable checkpoint-after-enqueue, stale lease recovery, DLQ, transactional outbox, `audit_event`, `health_event`, and mailbox reconciliation), `ADR-0002`, and live PostgreSQL 16 + Redis 7.4 integration verification.
- **T13:** Passive RDAP/DNS intelligence package (`packages/analyzers/rdap_dns`) with registrable-domain (`eTLD+1`) minimization, confidential/internal/IP/URL-token exclusions, anti-SSRF endpoint & IP validation (`ADR-0003`), positive/negative TTL cache (in-memory + Redis), sliding-window rate limiter, `HttpRdapProvider` (`follow_redirects=False`), `DnspythonDnsProvider`, deterministic mocks, and offline unit/security tests.
- **T14:** Isolated Rspamd (`/checkv2` scanner mode) and ClamAV (`clamd` TCP `INSTREAM`) clients (`packages/analyzers/scanners`), hardened `scanners` profile services in Docker Compose pinned by SHA-256 digests (`ADR-0004`), signature-staleness check, fail-closed encrypted/limit/timeout handling, and offline EICAR/Compose security tests.
- **T15:** Explainable versioned risk rule engine (`packages/rules`) implementing `R01–R10` with correlation-group deduplication, `0–100` scoring, `unknown` = 0 points fail-closed classification (`suspicion` vs `confirmed_malware` vs `unanalyzable`), expiring allowlists that cannot override confirmed malware, ES/EN/PT social-engineering & lookalike detectors without language bias (`ADR-0005`), and `StorageRepository.record_findings`.
