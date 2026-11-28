"""Unit and worker-integration tests for read-only Microsoft Graph connector (T21)."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx
import pytest
from alembic import command
from alembic.config import Config
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from apps.worker.processor import MessageJobWorker
from apps.worker.queue import InMemoryJobQueue
from packages.connectors.base.errors import (
    ConnectorAuthError,
    ConnectorCursorExpiredError,
    ConnectorLimitExceededError,
    ConnectorRateLimitError,
    ConnectorTransientError,
)
from packages.connectors.base.models import (
    AttachmentRef,
    AuthorizedMailbox,
    ProviderType,
    SyncCursor,
)
from packages.connectors.graph import (
    EntraCertificateTokenProvider,
    GraphConnectorConfig,
    GraphMailConnector,
)
from packages.storage.base import create_db_engine, create_session_factory

REPO_ROOT = Path(__file__).resolve().parents[2]


def _generate_ephemeral_cert_and_key() -> tuple[bytes, bytes, rsa.RSAPublicKey]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "orion-test.example")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=7))
        .sign(private_key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem, private_key.public_key()


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _sample_config(
    cert_pem: bytes,
    key_pem: bytes,
    *,
    mailbox_id: str = "mbx-poc-01@despacho.example",
) -> GraphConnectorConfig:
    return GraphConnectorConfig(
        tenant_id="tenant-poc-01",
        entra_tenant_id="11111111-2222-3333-4444-555555555555",
        client_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        certificate_pem=cert_pem,
        private_key_pem=key_pem,
        authorized_mailboxes=(
            AuthorizedMailbox(
                provider=ProviderType.M365,
                tenant_id="tenant-poc-01",
                mailbox_id=mailbox_id,
                address_pseudonym="poc-01",
                folders=("Inbox",),
            ),
        ),
        max_mime_bytes=4096,
    )


def test_entra_certificate_jwt_assertion_signing_caching_and_revoke() -> None:
    cert_pem, key_pem, public_key = _generate_ephemeral_cert_and_key()
    cfg = _sample_config(cert_pem, key_pem)
    token_calls = 0
    now = datetime(2026, 11, 27, 19, 0, tzinfo=UTC)

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls
        token_calls += 1
        assert str(request.url) == (
            "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555"
            "/oauth2/v2.0/token"
        )
        form = dict(param.split("=", 1) for param in request.content.decode("utf-8").split("&"))
        assert form["grant_type"] == "client_credentials"
        return httpx.Response(
            200, json={"access_token": f"tok-{token_calls}", "expires_in": 3600}
        )

    provider = EntraCertificateTokenProvider(
        cfg, transport=httpx.MockTransport(_handler), clock=lambda: now
    )
    assertion = provider.build_client_assertion(now_utc=now)
    hdr_b64, pay_b64, sig_b64 = assertion.split(".")
    header = json.loads(_b64url_decode(hdr_b64))
    payload = json.loads(_b64url_decode(pay_b64))

    assert header["alg"] == "RS256"
    assert "x5t" in header and "x5t#S256" in header
    assert payload["iss"] == cfg.client_id
    assert payload["sub"] == cfg.client_id
    assert payload["aud"] == provider.token_endpoint
    public_key.verify(
        _b64url_decode(sig_b64),
        f"{hdr_b64}.{pay_b64}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )

    assert provider.get_access_token() == "tok-1"
    assert provider.get_access_token() == "tok-1"
    assert token_calls == 1

    assert provider.revoke() is True
    assert provider.get_access_token() == "tok-2"
    assert token_calls == 2


def test_graph_delta_sync_pagination_cutoff_and_bounded_fetch() -> None:
    cert_pem, key_pem, _ = _generate_ephemeral_cert_and_key()
    cfg = _sample_config(cert_pem, key_pem)
    now = datetime(2026, 11, 27, 19, 10, tzinfo=UTC)
    cutoff = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)

    sample_mime = (
        b"From: cliente@firma-cliente.example\r\n"
        b"To: poc-01@despacho.example\r\n"
        b"Subject: Consulta PoC M365\r\n"
        b"MIME-Version: 1.0\r\n\r\n"
        b"Contenido sintetico M365."
    )
    delta_final = "https://graph.microsoft.com/v1.0/users/mbx-poc-01%40despacho.example/mailFolders/Inbox/messages/delta?$deltatoken=final-1"
    page2_url = "https://graph.microsoft.com/v1.0/users/mbx-poc-01%40despacho.example/mailFolders/Inbox/messages/delta?$skiptoken=page-2"

    def _handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "graph-tok-1", "expires_in": 3600})
        if "/mailFolders/Inbox?" in url_str and "totalItemCount" in url_str:
            return httpx.Response(200, json={"id": "Inbox", "totalItemCount": 42})
        assert 'IdType="ImmutableId"' in request.headers.get("Prefer", "")
        if "/messages/delta?" in url_str and "skiptoken" not in url_str:
            decoded_url = unquote(url_str)
            assert "size" not in decoded_url
            assert "id,receivedDateTime,isDraft,internetMessageId" in decoded_url
            assert "receivedDateTime ge 2026-11-27T12:00:00Z" in decoded_url
        if "skiptoken=page-2" in url_str:
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "imm-new-2",
                            "receivedDateTime": "2026-11-27T18:30:00Z",
                            "isDraft": False,
                            "size": 1024,
                        },
                        {"id": "imm-removed", "@removed": {"reason": "deleted"}},
                    ],
                    "@odata.deltaLink": delta_final,
                },
            )
        if url_str.endswith("/messages/imm-new-2/$value"):
            return httpx.Response(200, content=sample_mime)
        if url_str.endswith("/messages/imm-oversized/$value"):
            return httpx.Response(
                200,
                content=b"X" * 5000,
                headers={"Content-Length": "5000"},
            )
        if url_str.endswith("/attachments/att-1/$value"):
            return httpx.Response(200, content=b"PDF_BYTES")
        return httpx.Response(
            200,
            json={
                "value": [
                    {
                        "id": "imm-old-before-cutoff",
                        "receivedDateTime": "2026-11-27T08:00:00Z",
                        "isDraft": False,
                    },
                    {
                        "id": "imm-draft",
                        "receivedDateTime": "2026-11-27T18:00:00Z",
                        "isDraft": True,
                    },
                    {
                        "id": "imm-new-1",
                        "receivedDateTime": "2026-11-27T14:00:00Z",
                        "isDraft": False,
                        "size": 512,
                    },
                ],
                "@odata.nextLink": page2_url,
            },
        )

    connector = GraphMailConnector(
        cfg, transport=httpx.MockTransport(_handler), clock=lambda: now
    )
    mailboxes = connector.list_authorized_mailboxes("tenant-poc-01")
    assert len(mailboxes) == 1
    assert connector.healthcheck("tenant-poc-01").healthy is True

    batch = connector.initial_sync(mailboxes[0], cutoff_utc=cutoff, max_items=50)
    assert [item.immutable_id for item in batch.items] == ["imm-new-1", "imm-new-2"]
    assert batch.excluded_count == 3
    assert batch.has_more is False
    assert batch.next_cursor is not None
    assert batch.next_cursor.opaque_token == delta_final

    raw = connector.fetch_message_mime(batch.items[1], max_bytes=10_000)
    assert raw == sample_mime

    att = connector.fetch_attachment(
        AttachmentRef(
            provider=ProviderType.M365,
            tenant_id="tenant-poc-01",
            mailbox_id=mailboxes[0].mailbox_id,
            message_immutable_id="imm-new-2",
            attachment_id="att-1",
        ),
        max_bytes=1024,
    )
    assert att == b"PDF_BYTES"

    oversized_ref = batch.items[1].model_copy(update={"immutable_id": "imm-oversized"})
    with pytest.raises(ConnectorLimitExceededError):
        connector.fetch_message_mime(oversized_ref, max_bytes=1000)


def test_graph_connector_error_mapping_and_worker_integration(tmp_path: Path) -> None:
    cert_pem, key_pem, _ = _generate_ephemeral_cert_and_key()
    cfg = _sample_config(cert_pem, key_pem)
    now = datetime(2026, 11, 27, 19, 15, tzinfo=UTC)
    mailbox = cfg.authorized_mailboxes[0]

    def _make_conn(
        status_code: int,
        body: dict[str, Any] | None = None,
        hdrs: dict[str, str] | None = None,
    ) -> GraphMailConnector:
        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "login.microsoftonline.com":
                return httpx.Response(200, json={"access_token": "tok-err", "expires_in": 3600})
            return httpx.Response(status_code, json=body or {}, headers=hdrs or {})

        return GraphMailConnector(cfg, transport=httpx.MockTransport(_handler), clock=lambda: now)

    cursor = SyncCursor(
        provider=ProviderType.M365,
        tenant_id="tenant-poc-01",
        mailbox_id=mailbox.mailbox_id,
        folder_id="Inbox",
        opaque_token="https://graph.microsoft.com/v1.0/users/mbx/mailFolders/Inbox/messages/delta?$deltatoken=old",
        updated_at_utc=now,
    )

    with pytest.raises(ConnectorRateLimitError) as rl_exc:
        _make_conn(429, {"error": {"code": "TooManyRequests"}}, {"Retry-After": "12"}).sync(
            mailbox, cursor
        )
    assert rl_exc.value.retry_after_seconds == 12.0

    with pytest.raises(ConnectorCursorExpiredError):
        _make_conn(410, {"error": {"code": "SyncStateNotFound"}}).sync(mailbox, cursor)

    with pytest.raises(ConnectorAuthError):
        _make_conn(403, {"error": {"code": "ErrorAccessDenied"}}).sync(mailbox, cursor)

    with pytest.raises(ConnectorTransientError):
        _make_conn(503, {"error": {"code": "ServiceUnavailable"}}).sync(mailbox, cursor)

    # End-to-end GraphMailConnector -> MessageJobWorker -> DB pipeline
    db_url = f"sqlite:///{(tmp_path / 'graph_worker.db').as_posix()}"
    alembic_cfg = Config(str(REPO_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(REPO_ROOT / "migrations"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(alembic_cfg, "head")
    engine = create_db_engine(db_url)
    session_factory = create_session_factory(engine)

    mime_payload = (
        b"From: sender@firma-cliente.example\r\n"
        b"To: poc-01@despacho.example\r\n"
        b"Subject: Cotizacion PoC\r\n\r\nHola."
    )

    def _ok_worker_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login.microsoftonline.com":
            return httpx.Response(200, json={"access_token": "tok-wrk", "expires_in": 3600})
        if "/messages/imm-wrk-1/$value" in str(request.url):
            return httpx.Response(200, content=mime_payload)
        return httpx.Response(
            200,
            json={
                "value": [
                    {
                        "id": "imm-wrk-1",
                        "receivedDateTime": "2026-11-27T19:00:00Z",
                        "isDraft": False,
                    }
                ],
                "@odata.deltaLink": "https://graph.microsoft.com/v1.0/users/mbx/mailFolders/Inbox/messages/delta?$deltatoken=nxt",
            },
        )

    conn_ok = GraphMailConnector(
        cfg, transport=httpx.MockTransport(_ok_worker_handler), clock=lambda: now
    )
    worker = MessageJobWorker(
        session_factory=session_factory,
        tenant_id="tenant-poc-01",
        queue=InMemoryJobQueue(tenant_id="tenant-poc-01"),
    )
    assert worker.ingest_sync_batch(
        conn_ok, mailbox, cutoff_utc=now - timedelta(hours=1)
    ) == 1
    assert worker.process_next_job(conn_ok, ephemeral_dir=tmp_path / "eph") == "succeeded"
    rep = worker.reconcile_mailbox(conn_ok, mailbox, cutoff_utc=now - timedelta(hours=1))
    assert rep.observed_count == 1
    assert rep.analyzed_count == 1
    engine.dispose()
