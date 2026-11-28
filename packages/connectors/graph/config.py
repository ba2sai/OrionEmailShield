"""Typed, SSRF-guarded configuration for Microsoft Graph read-only connector (T21)."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from packages.connectors.base.models import AuthorizedMailbox, ProviderType

DEFAULT_ALLOWED_LOGIN_HOSTS: frozenset[str] = frozenset({"login.microsoftonline.com"})
DEFAULT_ALLOWED_GRAPH_HOSTS: frozenset[str] = frozenset({"graph.microsoft.com"})


class GraphConnectorConfig(BaseModel):
    """Configuration for app-only X.509 certificate access to Microsoft Graph."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str = Field(min_length=1, max_length=128)
    entra_tenant_id: str = Field(min_length=1, max_length=128)
    client_id: str = Field(min_length=1, max_length=128)
    certificate_path: Path | None = None
    private_key_path: Path | None = None
    certificate_pem: bytes | None = Field(default=None, repr=False)
    private_key_pem: bytes | None = Field(default=None, repr=False)
    authorized_mailboxes: tuple[AuthorizedMailbox, ...] = Field(min_length=1)
    login_host: str = "login.microsoftonline.com"
    graph_host: str = "graph.microsoft.com"
    timeout_seconds: float = Field(default=15.0, gt=0.0, le=60.0)
    max_pages_per_sync: int = Field(default=20, ge=1, le=200)
    max_mime_bytes: int = Field(default=25_000_000, ge=1024)

    @field_validator("login_host")
    @classmethod
    def _validate_login_host(cls, value: str) -> str:
        clean = value.strip().lower().rstrip(".")
        if clean not in DEFAULT_ALLOWED_LOGIN_HOSTS:
            raise ValueError(
                f"Untrusted Entra login host '{value}' rejected by SSRF guard (S05)."
            )
        return clean

    @field_validator("graph_host")
    @classmethod
    def _validate_graph_host(cls, value: str) -> str:
        clean = value.strip().lower().rstrip(".")
        if clean not in DEFAULT_ALLOWED_GRAPH_HOSTS:
            raise ValueError(
                f"Untrusted Graph API host '{value}' rejected by SSRF guard (S05)."
            )
        return clean

    @model_validator(mode="after")
    def _validate_credentials_and_mailboxes(self) -> GraphConnectorConfig:
        has_paths = self.certificate_path is not None and self.private_key_path is not None
        has_inline = self.certificate_pem is not None and self.private_key_pem is not None
        if not has_paths and not has_inline:
            raise ValueError(
                "Either (certificate_path, private_key_path) or "
                "(certificate_pem, private_key_pem) must be configured."
            )
        for mbx in self.authorized_mailboxes:
            if mbx.provider != ProviderType.M365:
                raise ValueError(
                    f"Mailbox '{mbx.mailbox_id}' must use provider='m365', got '{mbx.provider}'."
                )
            if mbx.tenant_id != self.tenant_id:
                raise ValueError(
                    f"Mailbox '{mbx.mailbox_id}' tenant_id '{mbx.tenant_id}' "
                    f"does not match connector tenant_id '{self.tenant_id}'."
                )
        return self

    def __repr__(self) -> str:
        return (
            f"GraphConnectorConfig(tenant_id={self.tenant_id!r}, "
            f"entra_tenant_id={self.entra_tenant_id!r}, client_id={self.client_id!r}, "
            f"mailboxes={len(self.authorized_mailboxes)}, graph_host={self.graph_host!r}, "
            "credentials='***REDACTED***')"
        )

    def __str__(self) -> str:
        return self.__repr__()
