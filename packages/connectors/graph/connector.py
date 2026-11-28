"""Strictly read-only Microsoft Graph mail connector (Phase 2 — T21, S01/S02/S05/S12)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from packages.analyzers.rdap_dns.policy import SsrfBlockedError
from packages.connectors.base.errors import (
    ConnectorAuthError,
    ConnectorCursorExpiredError,
    ConnectorLimitExceededError,
    ConnectorRateLimitError,
    ConnectorTransientError,
)
from packages.connectors.base.interface import ProviderConnector
from packages.connectors.base.models import (
    AttachmentRef,
    AuthorizedMailbox,
    ConnectorHealth,
    ProviderType,
    RawMessageRef,
    SyncBatch,
    SyncCursor,
)
from packages.connectors.graph.auth import EntraCertificateTokenProvider, parse_retry_after_seconds
from packages.connectors.graph.config import GraphConnectorConfig
from packages.privacy.redaction import redact_sensitive_text

_CURSOR_EXPIRED_GRAPH_CODES = frozenset(
    {"SyncStateNotFound", "SyncStateInvalid", "ResyncRequired"}
)


def _parse_graph_datetime(raw_value: Any, *, fallback: datetime) -> datetime:
    if not isinstance(raw_value, str) or not raw_value.strip():
        return fallback
    cleaned = raw_value.strip()
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return fallback
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _extract_graph_error(response: httpx.Response) -> tuple[str, str]:
    try:
        payload = response.json()
    except ValueError:
        return "", redact_sensitive_text(response.text[:256])
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        err_obj = payload["error"]
        code = str(err_obj.get("code", ""))[:64]
        msg = redact_sensitive_text(str(err_obj.get("message", "")))[:256]
        return code, msg
    return "", redact_sensitive_text(response.text[:256])


class GraphMailConnector(ProviderConnector):
    """Read-only Microsoft Graph connector using certificate app-only auth and delta sync."""

    def __init__(
        self,
        config: GraphConnectorConfig,
        *,
        token_provider: EntraCertificateTokenProvider | None = None,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.config = config
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(UTC))
        self._token_provider = token_provider or EntraCertificateTokenProvider(
            config,
            transport=transport,
            clock=self._clock,
        )
        self._authorized_by_id = {
            mbx.mailbox_id.lower(): mbx for mbx in config.authorized_mailboxes
        }

    def _validate_tenant(self, tenant_id: str) -> None:
        if tenant_id != self.config.tenant_id:
            raise ConnectorAuthError(
                f"Tenant mismatch: expected '{self.config.tenant_id}', got '{tenant_id}'."
            )

    def _authorize_mailbox(self, mailbox: AuthorizedMailbox) -> AuthorizedMailbox:
        self._validate_tenant(mailbox.tenant_id)
        if mailbox.provider != ProviderType.M365:
            raise ConnectorAuthError("GraphMailConnector accepts provider='m365' only.")
        configured = self._authorized_by_id.get(mailbox.mailbox_id.lower())
        if configured is None or not configured.is_active:
            raise ConnectorAuthError(
                f"Mailbox '{mailbox.mailbox_id}' is outside authorized instance scope (S01/S02)."
            )
        return configured

    def _authorize_ref_scope(
        self,
        *,
        provider: ProviderType,
        tenant_id: str,
        mailbox_id: str,
    ) -> None:
        self._validate_tenant(tenant_id)
        if provider != ProviderType.M365:
            raise ConnectorAuthError("GraphMailConnector accepts provider='m365' references only.")
        configured = self._authorized_by_id.get(mailbox_id.lower())
        if configured is None or not configured.is_active:
            raise ConnectorAuthError(
                f"Mailbox '{mailbox_id}' is not authorized in this instance scope (S01/S02)."
            )

    def _validate_graph_url(self, url: str) -> str:
        """Restrict all Graph HTTP requests and @odata cursors to trusted Graph host over HTTPS."""
        parts = urlsplit(url.strip())
        if parts.scheme.lower() != "https":
            raise SsrfBlockedError("Graph API request must use HTTPS.")
        if parts.username or parts.password:
            raise SsrfBlockedError("Graph API URL must not embed credentials.")
        if parts.port not in (None, 443):
            raise SsrfBlockedError("Graph API URL must use standard HTTPS port 443.")
        host = (parts.hostname or "").strip().lower().rstrip(".")
        if host != self.config.graph_host:
            raise SsrfBlockedError(
                f"Graph URL host '{host}' blocked; expected '{self.config.graph_host}' (S05)."
            )
        return url.strip()

    def _build_delta_start_url(
        self,
        mailbox_id: str,
        folder_id: str,
        *,
        cutoff_utc: datetime | None = None,
    ) -> str:
        uid = quote(mailbox_id.strip(), safe="")
        fid = quote(folder_id.strip(), safe="")
        base = (
            f"https://{self.config.graph_host}/v1.0/users/{uid}/mailFolders/{fid}/messages/delta"
            "?$select=id,receivedDateTime,isDraft,internetMessageId"
        )
        if cutoff_utc is not None:
            cutoff_iso = cutoff_utc.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            filter_expr = quote(f"receivedDateTime ge {cutoff_iso}", safe="")
            return f"{base}&$filter={filter_expr}"
        return base

    def _request_json(
        self,
        url: str,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        validated_url = self._validate_graph_url(url)
        token = self._token_provider.get_access_token()
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        if extra_headers:
            headers.update(extra_headers)

        def _send(hdrs: dict[str, str]) -> httpx.Response:
            with httpx.Client(
                follow_redirects=False,
                timeout=self.config.timeout_seconds,
                transport=self._transport,
            ) as client:
                return client.get(validated_url, headers=hdrs)

        try:
            response = _send(headers)
            if response.status_code == 401:
                fresh_token = self._token_provider.get_access_token(force_refresh=True)
                headers["Authorization"] = f"Bearer {fresh_token}"
                response = _send(headers)
        except httpx.TimeoutException as exc:
            raise ConnectorTransientError("Microsoft Graph request timed out.") from exc
        except httpx.HTTPError as exc:
            raise ConnectorTransientError(
                redact_sensitive_text(f"Microsoft Graph HTTP error: {exc}")
            ) from exc

        self._raise_for_graph_error(response)

        try:
            payload = response.json()
        except ValueError as exc:
            raise ConnectorTransientError("Microsoft Graph returned non-JSON payload.") from exc
        if not isinstance(payload, dict):
            raise ConnectorTransientError("Microsoft Graph returned unexpected JSON root type.")
        return payload

    def _raise_for_graph_error(self, response: httpx.Response) -> None:
        status = response.status_code
        if 200 <= status < 300:
            return
        if 300 <= status < 400:
            raise SsrfBlockedError("Microsoft Graph attempted a forbidden HTTP redirect (S05).")
        code, detail = _extract_graph_error(response)
        if status == 410 or code in _CURSOR_EXPIRED_GRAPH_CODES:
            raise ConnectorCursorExpiredError(
                f"Graph delta cursor expired/invalid ({status} {code}): {detail}"
            )
        if status == 429:
            retry_after = parse_retry_after_seconds(response.headers.get("Retry-After"))
            raise ConnectorRateLimitError(
                f"Microsoft Graph throttled (HTTP 429): {detail}",
                retry_after_seconds=retry_after,
            )
        if status in {401, 403}:
            raise ConnectorAuthError(
                f"Microsoft Graph authorization denied (HTTP {status} {code}): {detail}"
            )
        raise ConnectorTransientError(
            f"Microsoft Graph transient/server error (HTTP {status} {code}): {detail}"
        )

    def _execute_delta_loop(
        self,
        *,
        mailbox: AuthorizedMailbox,
        folder_id: str,
        start_url: str,
        cutoff_utc: datetime | None,
        max_items: int,
    ) -> SyncBatch:
        if max_items < 1:
            raise ValueError("max_items must be >= 1.")

        page_size = min(max_items, 100)
        prefer_header = f'IdType="ImmutableId", odata.maxpagesize={page_size}'
        next_url: str | None = start_url
        delta_link: str | None = None
        items: list[RawMessageRef] = []
        excluded = 0
        now = self._clock()
        pages_fetched = 0

        while next_url is not None and pages_fetched < self.config.max_pages_per_sync:
            payload = self._request_json(next_url, extra_headers={"Prefer": prefer_header})
            pages_fetched += 1

            raw_entries = payload.get("value", [])
            if isinstance(raw_entries, list):
                for entry in raw_entries:
                    if not isinstance(entry, dict):
                        excluded += 1
                        continue
                    if "@removed" in entry or entry.get("isDraft") is True:
                        excluded += 1
                        continue
                    msg_id = entry.get("id")
                    if not isinstance(msg_id, str) or not msg_id.strip():
                        excluded += 1
                        continue
                    rcv_at = _parse_graph_datetime(entry.get("receivedDateTime"), fallback=now)
                    if cutoff_utc is not None and rcv_at < cutoff_utc:
                        excluded += 1
                        continue
                    size_raw = entry.get("size")
                    size_est = (
                        int(size_raw)
                        if isinstance(size_raw, int) and size_raw >= 0
                        else None
                    )
                    items.append(
                        RawMessageRef(
                            provider=ProviderType.M365,
                            tenant_id=self.config.tenant_id,
                            mailbox_id=mailbox.mailbox_id,
                            folder_id=folder_id,
                            immutable_id=msg_id,
                            received_at_utc=rcv_at,
                            size_bytes_estimate=size_est,
                        )
                    )

            raw_next = payload.get("@odata.nextLink")
            raw_delta = payload.get("@odata.deltaLink")
            next_url = str(raw_next) if isinstance(raw_next, str) and raw_next.strip() else None
            delta_link = (
                str(raw_delta) if isinstance(raw_delta, str) and raw_delta.strip() else None
            )
            if next_url is not None:
                self._validate_graph_url(next_url)
            if delta_link is not None:
                self._validate_graph_url(delta_link)

            if len(items) >= max_items:
                break

        cursor_token = next_url or delta_link
        has_more = next_url is not None
        next_cursor = (
            SyncCursor(
                provider=ProviderType.M365,
                tenant_id=self.config.tenant_id,
                mailbox_id=mailbox.mailbox_id,
                folder_id=folder_id,
                opaque_token=cursor_token,
                updated_at_utc=self._clock(),
            )
            if cursor_token is not None
            else None
        )
        return SyncBatch(
            items=tuple(items),
            next_cursor=next_cursor,
            has_more=has_more,
            excluded_count=excluded,
        )

    def _stream_bounded_bytes(self, url: str, *, max_bytes: int, context_label: str) -> bytes:
        if max_bytes < 1:
            raise ValueError("max_bytes must be >= 1.")
        validated_url = self._validate_graph_url(url)
        token = self._token_provider.get_access_token()
        headers = {"Authorization": f"Bearer {token}", "Prefer": 'IdType="ImmutableId"'}

        def _fetch(hdrs: dict[str, str]) -> bytes:
            with (
                httpx.Client(
                    follow_redirects=False,
                    timeout=self.config.timeout_seconds,
                    transport=self._transport,
                ) as client,
                client.stream("GET", validated_url, headers=hdrs) as response,
            ):
                if response.status_code != 200:
                    response.read()
                    self._raise_for_graph_error(response)

                cl_header = response.headers.get("Content-Length")
                if cl_header is not None:
                    try:
                        declared_len = int(cl_header.strip())
                    except ValueError:
                        declared_len = -1
                    if declared_len > max_bytes:
                        raise ConnectorLimitExceededError(
                            f"{context_label} Content-Length ({declared_len} bytes) "
                            f"exceeds limit={max_bytes}."
                        )

                buf = bytearray()
                for chunk in response.iter_bytes(chunk_size=65_536):
                    if len(buf) + len(chunk) > max_bytes:
                        raise ConnectorLimitExceededError(
                            f"{context_label} streamed payload exceeded limit={max_bytes} bytes."
                        )
                    buf.extend(chunk)
                return bytes(buf)

        try:
            return _fetch(headers)
        except (
            ConnectorAuthError,
            SsrfBlockedError,
            ConnectorLimitExceededError,
            ConnectorRateLimitError,
            ConnectorCursorExpiredError,
        ):
            raise
        except httpx.TimeoutException as exc:
            raise ConnectorTransientError(f"Timed out fetching {context_label}.") from exc
        except httpx.HTTPError as exc:
            raise ConnectorTransientError(
                redact_sensitive_text(f"HTTP error fetching {context_label}: {exc}")
            ) from exc

    def list_authorized_mailboxes(self, tenant_id: str) -> list[AuthorizedMailbox]:
        self._validate_tenant(tenant_id)
        return [mbx for mbx in self.config.authorized_mailboxes if mbx.is_active]

    def initial_sync(
        self,
        mailbox: AuthorizedMailbox,
        cutoff_utc: datetime,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        configured = self._authorize_mailbox(mailbox)
        folder_id = mailbox.folders[0] if mailbox.folders else configured.folders[0]
        norm_cutoff = (
            cutoff_utc.replace(tzinfo=UTC)
            if cutoff_utc.tzinfo is None
            else cutoff_utc.astimezone(UTC)
        )
        start_url = self._build_delta_start_url(
            configured.mailbox_id,
            folder_id,
            cutoff_utc=norm_cutoff,
        )
        return self._execute_delta_loop(
            mailbox=configured,
            folder_id=folder_id,
            start_url=start_url,
            cutoff_utc=norm_cutoff,
            max_items=max_items,
        )

    def sync(
        self,
        mailbox: AuthorizedMailbox,
        cursor: SyncCursor,
        *,
        max_items: int = 100,
    ) -> SyncBatch:
        configured = self._authorize_mailbox(mailbox)
        self._validate_tenant(cursor.tenant_id)
        if cursor.provider != ProviderType.M365 or cursor.mailbox_id != configured.mailbox_id:
            raise ConnectorAuthError("SyncCursor does not match target M365 mailbox.")
        validated_cursor_url = self._validate_graph_url(cursor.opaque_token)
        return self._execute_delta_loop(
            mailbox=configured,
            folder_id=cursor.folder_id,
            start_url=validated_cursor_url,
            cutoff_utc=None,
            max_items=max_items,
        )

    def fetch_message_mime(self, message_ref: RawMessageRef, *, max_bytes: int) -> bytes:
        self._authorize_ref_scope(
            provider=message_ref.provider,
            tenant_id=message_ref.tenant_id,
            mailbox_id=message_ref.mailbox_id,
        )
        effective_limit = min(max_bytes, self.config.max_mime_bytes)
        uid = quote(message_ref.mailbox_id.strip(), safe="")
        mid = quote(message_ref.immutable_id.strip(), safe="")
        mime_url = f"https://{self.config.graph_host}/v1.0/users/{uid}/messages/{mid}/$value"
        return self._stream_bounded_bytes(
            mime_url, max_bytes=effective_limit, context_label="message MIME"
        )

    def fetch_attachment(self, attachment_ref: AttachmentRef, *, max_bytes: int) -> bytes:
        self._authorize_ref_scope(
            provider=attachment_ref.provider,
            tenant_id=attachment_ref.tenant_id,
            mailbox_id=attachment_ref.mailbox_id,
        )
        effective_limit = min(max_bytes, self.config.max_mime_bytes)
        uid = quote(attachment_ref.mailbox_id.strip(), safe="")
        mid = quote(attachment_ref.message_immutable_id.strip(), safe="")
        aid = quote(attachment_ref.attachment_id.strip(), safe="")
        att_url = (
            f"https://{self.config.graph_host}/v1.0/users/{uid}/messages/{mid}/"
            f"attachments/{aid}/$value"
        )
        return self._stream_bounded_bytes(
            att_url, max_bytes=effective_limit, context_label="attachment"
        )

    def healthcheck(self, tenant_id: str) -> ConnectorHealth:
        self._validate_tenant(tenant_id)
        checked_at = self._clock()
        first_mbx = next((m for m in self.config.authorized_mailboxes if m.is_active), None)
        if first_mbx is None:
            return ConnectorHealth(
                provider=ProviderType.M365,
                healthy=False,
                checked_at_utc=checked_at,
                status_code="no_active_mailbox",
                detail="No active authorized M365 mailboxes configured.",
            )
        uid = quote(first_mbx.mailbox_id.strip(), safe="")
        folder = quote((first_mbx.folders[0] if first_mbx.folders else "Inbox"), safe="")
        probe_url = (
            f"https://{self.config.graph_host}/v1.0/users/{uid}/mailFolders/{folder}"
            "?$select=id,totalItemCount"
        )
        try:
            self._request_json(probe_url)
            return ConnectorHealth(
                provider=ProviderType.M365,
                healthy=True,
                checked_at_utc=checked_at,
                status_code="ok",
                detail=(
                    "Graph read-only probe succeeded for "
                    f"{len(self.config.authorized_mailboxes)} scoped mailbox(es)."
                ),
            )
        except Exception as exc:
            return ConnectorHealth(
                provider=ProviderType.M365,
                healthy=False,
                checked_at_utc=checked_at,
                status_code="error",
                detail=redact_sensitive_text(str(exc))[:512],
            )

    def revoke(self, tenant_id: str) -> bool:
        self._validate_tenant(tenant_id)
        return self._token_provider.revoke()

    def probe_mailbox_access_denied(self, unauthorized_mailbox_id: str) -> bool:
        """T20 safety probe: verify an out-of-scope mailbox returns HTTP 403 (never 200)."""
        clean_id = unauthorized_mailbox_id.strip()
        if not clean_id:
            raise ValueError("unauthorized_mailbox_id must be non-empty.")
        if clean_id.lower() in self._authorized_by_id:
            raise ValueError(
                f"'{clean_id}' is listed in authorized_mailboxes; pass a non-pilot mailbox."
            )
        uid = quote(clean_id, safe="")
        probe_url = f"https://{self.config.graph_host}/v1.0/users/{uid}/mailFolders/Inbox?$select=id"
        token = self._token_provider.get_access_token()
        with httpx.Client(
            follow_redirects=False,
            timeout=self.config.timeout_seconds,
            transport=self._transport,
        ) as client:
            response = client.get(probe_url, headers={"Authorization": f"Bearer {token}"})

        if response.status_code == 403:
            return True
        if response.status_code == 200:
            raise ConnectorAuthError(
                "CRITICAL_RBAC_OVERPRIVILEGED: unauthorized mailbox was accessible (HTTP 200); "
                "revoke global Entra Mail.Read permission immediately!"
            )
        self._raise_for_graph_error(response)
        return False
