"""Security tests for M365 GraphMailConnector: read-only, tenant isolation, SSRF, and RBAC probe."""

from __future__ import annotations

import socket
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

from packages.analyzers.rdap_dns.policy import SsrfBlockedError
from packages.connectors.base.errors import ConnectorAuthError
from packages.connectors.base.models import (
    AuthorizedMailbox,
    ProviderType,
    RawMessageRef,
    SyncCursor,
)
from packages.connectors.graph import GraphConnectorConfig, GraphMailConnector


def _forbid_network(*args: object, **kwargs: object) -> None:
    del args, kwargs
    raise AssertionError("Graph connector security test attempted unexpected live socket I/O!")


def _ephemeral_cert_pem() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sec-test.example")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=7))
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def test_graph_connector_exposes_zero_write_methods_and_redacts_secrets() -> None:
    cert_pem, key_pem = _ephemeral_cert_pem()
    cfg = GraphConnectorConfig(
        tenant_id="tenant-poc",
        entra_tenant_id="entra-1",
        client_id="client-1",
        certificate_pem=cert_pem,
        private_key_pem=key_pem,
        authorized_mailboxes=(
            AuthorizedMailbox(
                provider=ProviderType.M365,
                tenant_id="tenant-poc",
                mailbox_id="mbx-1@despacho.example",
                address_pseudonym="poc-1",
            ),
        ),
    )
    assert "BEGIN PRIVATE KEY" not in repr(cfg)
    assert "REDACTED" in repr(cfg)

    forbidden = ("send", "delete", "write", "modify", "quarantine", "move", "reply")
    public_methods = [m for m in dir(GraphMailConnector) if not m.startswith("_")]
    for name in public_methods:
        assert not any(bad in name.lower() for bad in forbidden), name


def test_graph_connector_enforces_tenant_mailbox_scope_and_ssrf_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(socket, "socket", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    cert_pem, key_pem = _ephemeral_cert_pem()

    with pytest.raises(ValidationError, match="SSRF"):
        GraphConnectorConfig(
            tenant_id="tenant-poc",
            entra_tenant_id="entra-1",
            client_id="client-1",
            certificate_pem=cert_pem,
            private_key_pem=key_pem,
            login_host="evil.example",
            authorized_mailboxes=(
                AuthorizedMailbox(
                    provider=ProviderType.M365,
                    tenant_id="tenant-poc",
                    mailbox_id="mbx-1@despacho.example",
                    address_pseudonym="poc-1",
                ),
            ),
        )

    with pytest.raises(ValidationError, match="SSRF"):
        GraphConnectorConfig(
            tenant_id="tenant-poc",
            entra_tenant_id="entra-1",
            client_id="client-1",
            certificate_pem=cert_pem,
            private_key_pem=key_pem,
            graph_host="169.254.169.254",
            authorized_mailboxes=(
                AuthorizedMailbox(
                    provider=ProviderType.M365,
                    tenant_id="tenant-poc",
                    mailbox_id="mbx-1@despacho.example",
                    address_pseudonym="poc-1",
                ),
            ),
        )

    cfg = GraphConnectorConfig(
        tenant_id="tenant-poc",
        entra_tenant_id="entra-1",
        client_id="client-1",
        certificate_pem=cert_pem,
        private_key_pem=key_pem,
        authorized_mailboxes=(
            AuthorizedMailbox(
                provider=ProviderType.M365,
                tenant_id="tenant-poc",
                mailbox_id="mbx-1@despacho.example",
                address_pseudonym="poc-1",
            ),
        ),
    )

    poisoned_cursor_handler = httpx.MockTransport(
        lambda req: (
            httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
            if req.url.host == "login.microsoftonline.com"
            else httpx.Response(
                200,
                json={"value": [], "@odata.nextLink": "https://169.254.169.254/steal-token"},
            )
        )
    )
    connector = GraphMailConnector(cfg, transport=poisoned_cursor_handler)

    # Cross-tenant or unapproved mailbox fails locally before any HTTP call
    with pytest.raises(ConnectorAuthError):
        connector.list_authorized_mailboxes("other-tenant")
    with pytest.raises(ConnectorAuthError):
        connector.initial_sync(
            AuthorizedMailbox(
                provider=ProviderType.M365,
                tenant_id="tenant-poc",
                mailbox_id="unauthorized@despacho.example",
                address_pseudonym="other",
            ),
            datetime(2026, 11, 27, 0, 0, tzinfo=UTC),
        )
    with pytest.raises(ConnectorAuthError):
        connector.fetch_message_mime(
            RawMessageRef(
                provider=ProviderType.M365,
                tenant_id="other-tenant",
                mailbox_id="mbx-1@despacho.example",
                folder_id="Inbox",
                immutable_id="m1",
                received_at_utc=datetime(2026, 11, 27, 0, 0, tzinfo=UTC),
            ),
            max_bytes=1024,
        )

    # Poisoned @odata.nextLink triggers SsrfBlockedError
    with pytest.raises(SsrfBlockedError):
        connector.initial_sync(
            cfg.authorized_mailboxes[0],
            datetime(2026, 11, 27, 0, 0, tzinfo=UTC),
        )

    # Poisoned cursor URL triggers SsrfBlockedError before HTTP call
    with pytest.raises(SsrfBlockedError):
        connector.sync(
            cfg.authorized_mailboxes[0],
            SyncCursor(
                provider=ProviderType.M365,
                tenant_id="tenant-poc",
                mailbox_id="mbx-1@despacho.example",
                folder_id="Inbox",
                opaque_token="http://127.0.0.1:8080/internal",
                updated_at_utc=datetime(2026, 11, 27, 12, 0, tzinfo=UTC),
            ),
        )


def test_probe_mailbox_access_denied_detects_overprivileged_global_mail_read() -> None:
    cert_pem, key_pem = _ephemeral_cert_pem()
    cfg = GraphConnectorConfig(
        tenant_id="tenant-poc",
        entra_tenant_id="entra-1",
        client_id="client-1",
        certificate_pem=cert_pem,
        private_key_pem=key_pem,
        authorized_mailboxes=(
            AuthorizedMailbox(
                provider=ProviderType.M365,
                tenant_id="tenant-poc",
                mailbox_id="mbx-1@despacho.example",
                address_pseudonym="poc-1",
            ),
        ),
    )

    denied_conn = GraphMailConnector(
        cfg,
        transport=httpx.MockTransport(
            lambda req: (
                httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
                if req.url.host == "login.microsoftonline.com"
                else httpx.Response(403, json={"error": {"code": "ErrorAccessDenied"}})
            )
        ),
    )
    assert denied_conn.probe_mailbox_access_denied("mbx-6@despacho.example") is True

    overprivileged_conn = GraphMailConnector(
        cfg,
        transport=httpx.MockTransport(
            lambda req: (
                httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
                if req.url.host == "login.microsoftonline.com"
                else httpx.Response(200, json={"id": "Inbox"})
            )
        ),
    )
    with pytest.raises(ConnectorAuthError, match="CRITICAL_RBAC_OVERPRIVILEGED"):
        overprivileged_conn.probe_mailbox_access_denied("mbx-6@despacho.example")
