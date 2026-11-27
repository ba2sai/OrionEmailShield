"""Bounded, fail-closed, offline RFC 5322 MIME parser producing NormalizedEmailDTO (S06/S10)."""

from __future__ import annotations

import codecs
import email
import hashlib
import re
import time
from datetime import UTC, datetime
from email.message import Message
from email.policy import default as default_email_policy
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from packages.connectors.base.models import ProviderType
from packages.normalization.archive_guard import inspect_zip_bytes, is_zip_candidate
from packages.normalization.domain import normalize_domain
from packages.normalization.dto import (
    AttachmentMetadata,
    EmailAddressRef,
    ExtractedUrl,
    HeaderSummary,
    NormalizedEmailDTO,
    ParseStatus,
    TrustedAuthSummary,
)
from packages.normalization.html_sanitizer import sanitize_html_offline
from packages.normalization.limits import MimeParserLimits
from packages.privacy.ephemeral import DeletionProof, ephemeral_raw_file

_PLAIN_URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
_SENSITIVE_QUERY_KEYS = frozenset(
    {"token", "access_token", "refresh_token", "code", "secret", "key", "auth", "sig", "password"}
)


class BoundedMimeParser:
    """Hostile-input-safe offline MIME parser enforcing strict size, depth, and time limits."""

    PARSER_VERSION = "0.1.0"

    def __init__(self, limits: MimeParserLimits | None = None) -> None:
        self.limits = limits or MimeParserLimits()

    def parse_ephemeral(
        self,
        raw_bytes: bytes,
        *,
        provider: ProviderType,
        tenant_id: str,
        mailbox_id: str,
        immutable_id: str,
        received_at_utc: datetime,
        trusted_upstream_auth: TrustedAuthSummary | None = None,
        ephemeral_dir: Path | None = None,
    ) -> tuple[NormalizedEmailDTO, DeletionProof]:
        """Write raw MIME strictly ephemerally, parse within limits, wipe and verify deletion."""
        if len(raw_bytes) > self.limits.max_raw_bytes:
            dto = self.parse_bytes(
                raw_bytes,
                provider=provider,
                tenant_id=tenant_id,
                mailbox_id=mailbox_id,
                immutable_id=immutable_id,
                received_at_utc=received_at_utc,
                trusted_upstream_auth=trusted_upstream_auth,
            )
            proof = DeletionProof(
                sha256=dto.raw_sha256,
                byte_length=len(raw_bytes),
                deleted=True,
                verified_absent=True,
                deleted_at_utc=datetime.now(UTC),
            )
            return dto, proof

        with ephemeral_raw_file(
            raw_bytes,
            max_bytes=self.limits.max_raw_bytes,
            base_dir=ephemeral_dir,
        ) as (raw_path, proof):
            bounded_data = raw_path.read_bytes()
            dto = self.parse_bytes(
                bounded_data,
                provider=provider,
                tenant_id=tenant_id,
                mailbox_id=mailbox_id,
                immutable_id=immutable_id,
                received_at_utc=received_at_utc,
                trusted_upstream_auth=trusted_upstream_auth,
            )
        return dto, proof

    def parse_bytes(
        self,
        raw_bytes: bytes,
        *,
        provider: ProviderType,
        tenant_id: str,
        mailbox_id: str,
        immutable_id: str,
        received_at_utc: datetime,
        trusted_upstream_auth: TrustedAuthSummary | None = None,
    ) -> NormalizedEmailDTO:
        """Parse raw MIME bytes into a minimized NormalizedEmailDTO without storing raw content."""
        started = time.monotonic()
        parsed_at = datetime.now(UTC)
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        auth_summary = trusted_upstream_auth or TrustedAuthSummary()

        if len(raw_bytes) > self.limits.max_raw_bytes:
            return NormalizedEmailDTO(
                parser_version=self.PARSER_VERSION,
                provider=provider,
                tenant_id=tenant_id,
                mailbox_id=mailbox_id,
                immutable_id=immutable_id,
                received_at_utc=received_at_utc,
                parsed_at_utc=parsed_at,
                raw_size_bytes=len(raw_bytes),
                raw_sha256=raw_sha256,
                parse_status="failed",
                parts_inspected=0,
                max_depth_seen=0,
                headers=HeaderSummary(),
                trusted_upstream_auth=auth_summary,
                anomalies=("raw_size_limit_exceeded",),
            )

        anomalies: list[str] = []
        try:
            message = email.message_from_bytes(raw_bytes, policy=default_email_policy)
        except Exception:
            return NormalizedEmailDTO(
                parser_version=self.PARSER_VERSION,
                provider=provider,
                tenant_id=tenant_id,
                mailbox_id=mailbox_id,
                immutable_id=immutable_id,
                received_at_utc=received_at_utc,
                parsed_at_utc=parsed_at,
                raw_size_bytes=len(raw_bytes),
                raw_sha256=raw_sha256,
                parse_status="failed",
                parts_inspected=0,
                max_depth_seen=0,
                headers=HeaderSummary(),
                trusted_upstream_auth=auth_summary,
                anomalies=("mime_parse_exception",),
            )

        if message.defects:
            anomalies.append("mime_defect_detected")

        headers, header_anomalies = self._extract_headers(message, anomalies)
        anomalies.extend(header_anomalies)

        text_chunks: list[str] = []
        raw_urls: list[str] = []
        attachments: list[AttachmentMetadata] = []
        state: dict[str, int | bool] = {
            "parts_inspected": 0,
            "max_depth_seen": 0,
            "html_present": False,
            "blocked_remote": 0,
            "stripped_html": 0,
            "limit_exceeded": False,
            "total_text_len": 0,
        }

        self._walk_part(
            message,
            depth=0,
            started=started,
            text_chunks=text_chunks,
            raw_urls=raw_urls,
            attachments=attachments,
            anomalies=anomalies,
            state=state,
        )

        combined_text = "\n".join(chunk for chunk in text_chunks if chunk).strip()
        if len(combined_text) > self.limits.max_text_chars:
            combined_text = combined_text[: self.limits.max_text_chars]
            anomalies.append("text_excerpt_truncated")

        text_sha256 = (
            hashlib.sha256(combined_text.encode("utf-8")).hexdigest() if combined_text else None
        )

        extracted_urls, domain_set, registrable_set, url_anomalies = (
            self._normalize_urls_and_domains(
                headers=headers,
                raw_urls=raw_urls,
            )
        )
        anomalies.extend(url_anomalies)

        parse_status: ParseStatus = (
            "partial_limit_exceeded" if state["limit_exceeded"] else "ok"
        )
        deduped_anomalies = tuple(dict.fromkeys(anomalies))

        return NormalizedEmailDTO(
            parser_version=self.PARSER_VERSION,
            provider=provider,
            tenant_id=tenant_id,
            mailbox_id=mailbox_id,
            immutable_id=immutable_id,
            received_at_utc=received_at_utc,
            parsed_at_utc=parsed_at,
            raw_size_bytes=len(raw_bytes),
            raw_sha256=raw_sha256,
            parse_status=parse_status,
            parts_inspected=int(state["parts_inspected"]),
            max_depth_seen=int(state["max_depth_seen"]),
            headers=headers,
            trusted_upstream_auth=auth_summary,
            text_excerpt=combined_text,
            text_sha256=text_sha256,
            html_present=bool(state["html_present"]),
            blocked_remote_resources_count=int(state["blocked_remote"]),
            stripped_html_elements_count=int(state["stripped_html"]),
            extracted_urls=extracted_urls,
            unique_domains_ascii=tuple(sorted(domain_set)),
            registrable_domains=tuple(sorted(registrable_set)),
            attachments=tuple(attachments),
            anomalies=deduped_anomalies,
        )

    def _extract_headers(
        self,
        message: Message,
        existing_anomalies: list[str],
    ) -> tuple[HeaderSummary, list[str]]:
        del existing_anomalies
        anomalies: list[str] = []

        raw_from_headers = [str(v) for v in message.get_all("From", [])]
        raw_reply_to_headers = [str(v) for v in message.get_all("Reply-To", [])]
        raw_return_path_headers = [str(v) for v in message.get_all("Return-Path", [])]
        raw_to_headers = [str(v) for v in message.get_all("To", [])]
        raw_cc_headers = [str(v) for v in message.get_all("Cc", [])]
        raw_auth_headers = [str(v)[:512] for v in message.get_all("Authentication-Results", [])]

        from_refs = self._parse_address_list(raw_from_headers, anomalies)
        reply_to_refs = self._parse_address_list(raw_reply_to_headers, anomalies)
        return_path_refs = self._parse_address_list(raw_return_path_headers, anomalies)
        to_pairs = getaddresses(raw_to_headers)
        cc_pairs = getaddresses(raw_cc_headers)

        if len(raw_from_headers) > 1 or len(from_refs) > 1:
            anomalies.append("duplicate_from_header")
        if len(raw_reply_to_headers) > 1 or len(reply_to_refs) > 1:
            anomalies.append("duplicate_reply_to_header")

        if from_refs and reply_to_refs:
            from_domains = {ref.registrable_domain or ref.domain_ascii for ref in from_refs}
            reply_domains = {ref.registrable_domain or ref.domain_ascii for ref in reply_to_refs}
            if from_domains.isdisjoint(reply_domains):
                anomalies.append("reply_to_domain_mismatch")

        if raw_auth_headers:
            anomalies.append("untrusted_auth_results_present")

        if any(
            message.get_all(hdr, [])
            for hdr in ("X-Forwarded-For", "X-Forwarded-To", "Resent-From", "Resent-Sender")
        ):
            anomalies.append("forwarding_headers_present")

        date_utc: datetime | None = None
        raw_date = message.get("Date")
        if raw_date:
            try:
                parsed_dt = parsedate_to_datetime(str(raw_date))
                date_utc = (
                    parsed_dt.astimezone(UTC)
                    if parsed_dt.tzinfo is not None
                    else parsed_dt.replace(tzinfo=UTC)
                )
            except (TypeError, ValueError, OverflowError):
                anomalies.append("invalid_date_header")

        raw_subject = message.get("Subject")
        subject = str(raw_subject)[:512] if raw_subject is not None else None
        raw_msg_id = message.get("Message-ID")
        message_id = str(raw_msg_id)[:512] if raw_msg_id is not None else None

        summary = HeaderSummary(
            message_id=message_id,
            subject=subject,
            date_utc=date_utc,
            from_addresses=from_refs,
            reply_to_addresses=reply_to_refs,
            return_path_address=return_path_refs[0] if return_path_refs else None,
            to_count=len([addr for _, addr in to_pairs if addr]),
            cc_count=len([addr for _, addr in cc_pairs if addr]),
            received_hops_count=len(message.get_all("Received", [])),
            untrusted_auth_headers_observed=tuple(raw_auth_headers),
        )
        return summary, anomalies

    def _parse_address_list(
        self,
        header_values: list[str],
        anomalies: list[str],
    ) -> tuple[EmailAddressRef, ...]:
        refs: list[EmailAddressRef] = []
        for display_name, addr in getaddresses(header_values):
            cleaned_addr = addr.strip()
            if "@" not in cleaned_addr:
                if cleaned_addr:
                    anomalies.append("malformed_email_address_header")
                continue
            local_part, raw_domain = cleaned_addr.rsplit("@", 1)
            if not local_part or not raw_domain:
                anomalies.append("malformed_email_address_header")
                continue
            norm = normalize_domain(raw_domain)
            if norm.normalization_error or not norm.ascii_domain:
                anomalies.append("invalid_sender_domain")
                continue
            if norm.has_mixed_scripts:
                anomalies.append("mixed_script_domain_detected")
            refs.append(
                EmailAddressRef(
                    display_name=display_name.strip()[:256] or None,
                    address=f"{local_part}@{norm.ascii_domain}"[:320],
                    local_part=local_part[:128],
                    domain_ascii=norm.ascii_domain,
                    domain_unicode=norm.unicode_domain,
                    registrable_domain=norm.registrable_domain,
                    is_idn=norm.is_idn,
                    has_mixed_scripts=norm.has_mixed_scripts,
                )
            )
        return tuple(refs)

    def _walk_part(
        self,
        part: Message,
        *,
        depth: int,
        started: float,
        text_chunks: list[str],
        raw_urls: list[str],
        attachments: list[AttachmentMetadata],
        anomalies: list[str],
        state: dict[str, int | bool],
    ) -> None:
        if (time.monotonic() - started) > self.limits.max_parse_seconds:
            state["limit_exceeded"] = True
            anomalies.append("parse_time_budget_exceeded")
            return

        if depth > self.limits.max_nesting_depth:
            state["limit_exceeded"] = True
            anomalies.append("max_nesting_depth_exceeded")
            return

        if int(state["parts_inspected"]) >= self.limits.max_parts:
            state["limit_exceeded"] = True
            anomalies.append("max_parts_exceeded")
            return

        state["parts_inspected"] = int(state["parts_inspected"]) + 1
        state["max_depth_seen"] = max(int(state["max_depth_seen"]), depth)

        if part.defects:
            anomalies.append("mime_defect_detected")

        if part.is_multipart():
            subparts = part.get_payload()
            if isinstance(subparts, list):
                for child in subparts:
                    if isinstance(child, Message):
                        self._walk_part(
                            child,
                            depth=depth + 1,
                            started=started,
                            text_chunks=text_chunks,
                            raw_urls=raw_urls,
                            attachments=attachments,
                            anomalies=anomalies,
                            state=state,
                        )
                        if state["limit_exceeded"] and (
                            "max_parts_exceeded" in anomalies
                            or "parse_time_budget_exceeded" in anomalies
                        ):
                            return
            return

        content_type = part.get_content_type().lower()
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        raw_payload = self._decode_leaf_bytes(part, anomalies)

        is_attachment = (
            disposition == "attachment"
            or filename is not None
            or content_type not in {"text/plain", "text/html"}
        )

        if is_attachment:
            self._handle_attachment(
                raw_payload=raw_payload,
                filename=filename,
                content_type=content_type,
                is_inline=(disposition == "inline"),
                attachments=attachments,
                anomalies=anomalies,
                state=state,
            )
            return

        decoded_text = self._decode_text_payload(part, raw_payload, anomalies)
        if content_type == "text/html":
            state["html_present"] = True
            sanitized = sanitize_html_offline(
                decoded_text,
                max_html_bytes=self.limits.max_html_bytes,
                max_text_chars=self.limits.max_text_chars,
                max_urls=self.limits.max_urls,
            )
            if sanitized.truncated:
                state["limit_exceeded"] = True
                anomalies.append("html_or_text_limit_exceeded")
            if sanitized.blocked_remote_resources > 0:
                state["blocked_remote"] = (
                    int(state["blocked_remote"]) + sanitized.blocked_remote_resources
                )
                anomalies.append("remote_html_resources_blocked")
            if sanitized.stripped_dangerous_elements > 0:
                state["stripped_html"] = (
                    int(state["stripped_html"]) + sanitized.stripped_dangerous_elements
                )
                anomalies.append("dangerous_html_elements_stripped")
            self._append_bounded_text(sanitized.plain_text, text_chunks, state, anomalies)
            for candidate_url in sanitized.extracted_urls:
                if len(raw_urls) < self.limits.max_urls:
                    raw_urls.append(candidate_url)
            for plain_url in _PLAIN_URL_RE.findall(sanitized.plain_text):
                if len(raw_urls) < self.limits.max_urls:
                    raw_urls.append(plain_url)
        else:
            self._append_bounded_text(decoded_text, text_chunks, state, anomalies)
            for plain_url in _PLAIN_URL_RE.findall(decoded_text):
                if len(raw_urls) < self.limits.max_urls:
                    raw_urls.append(plain_url)

    def _decode_leaf_bytes(self, part: Message, anomalies: list[str]) -> bytes:
        try:
            payload = part.get_payload(decode=True)
        except Exception:
            anomalies.append("payload_decode_error")
            return b""
        if isinstance(payload, bytes):
            return payload
        if isinstance(payload, str):
            return payload.encode("utf-8", errors="replace")
        return b""

    def _decode_text_payload(
        self,
        part: Message,
        raw_payload: bytes,
        anomalies: list[str],
    ) -> str:
        charset = (part.get_content_charset() or "utf-8").strip()
        try:
            codecs.lookup(charset)
        except LookupError:
            anomalies.append("unknown_or_invalid_charset")
            return raw_payload.decode("utf-8", errors="replace")

        try:
            return raw_payload.decode(charset, errors="strict")
        except UnicodeDecodeError:
            anomalies.append("charset_decode_replacement")
            return raw_payload.decode(charset, errors="replace")

    def _append_bounded_text(
        self,
        chunk: str,
        text_chunks: list[str],
        state: dict[str, int | bool],
        anomalies: list[str],
    ) -> None:
        current_len = int(state["total_text_len"])
        if current_len >= self.limits.max_text_chars:
            state["limit_exceeded"] = True
            anomalies.append("text_excerpt_truncated")
            return
        remaining = self.limits.max_text_chars - current_len
        if len(chunk) > remaining:
            text_chunks.append(chunk[:remaining])
            state["total_text_len"] = self.limits.max_text_chars
            state["limit_exceeded"] = True
            anomalies.append("text_excerpt_truncated")
        else:
            text_chunks.append(chunk)
            state["total_text_len"] = current_len + len(chunk)

    def _handle_attachment(
        self,
        *,
        raw_payload: bytes,
        filename: str | None,
        content_type: str,
        is_inline: bool,
        attachments: list[AttachmentMetadata],
        anomalies: list[str],
        state: dict[str, int | bool],
    ) -> None:
        payload_hash = hashlib.sha256(raw_payload).hexdigest()
        size_bytes = len(raw_payload)
        if size_bytes > self.limits.max_attachment_bytes:
            state["limit_exceeded"] = True
            anomalies.append("attachment_size_limit_exceeded")
            attachments.append(
                AttachmentMetadata(
                    filename=filename[:512] if filename else None,
                    content_type=content_type[:256],
                    size_bytes=size_bytes,
                    sha256=payload_hash,
                    is_inline=is_inline,
                    truncated_or_skipped=True,
                    archive_inspection_status="limit_exceeded",
                    archive_entry_count=0,
                    archive_anomalies=("attachment_size_limit_exceeded",),
                )
            )
            return

        if is_zip_candidate(raw_payload, filename=filename, content_type=content_type):
            zip_result = inspect_zip_bytes(raw_payload, self.limits)
            for item in zip_result.anomalies:
                anomalies.append(item)
            if zip_result.status != "inspected_clean_structure":
                anomalies.append(f"archive_{zip_result.status}")
                if zip_result.status in {"suspicious_zip_bomb", "limit_exceeded"}:
                    state["limit_exceeded"] = True
            attachments.append(
                AttachmentMetadata(
                    filename=filename[:512] if filename else None,
                    content_type=content_type[:256],
                    size_bytes=size_bytes,
                    sha256=payload_hash,
                    is_inline=is_inline,
                    truncated_or_skipped=False,
                    archive_inspection_status=zip_result.status,
                    archive_entry_count=zip_result.entry_count,
                    archive_anomalies=tuple(zip_result.anomalies),
                )
            )
            return

        attachments.append(
            AttachmentMetadata(
                filename=filename[:512] if filename else None,
                content_type=content_type[:256],
                size_bytes=size_bytes,
                sha256=payload_hash,
                is_inline=is_inline,
                truncated_or_skipped=False,
                archive_inspection_status="not_applicable",
            )
        )

    def _normalize_urls_and_domains(
        self,
        *,
        headers: HeaderSummary,
        raw_urls: list[str],
    ) -> tuple[tuple[ExtractedUrl, ...], set[str], set[str], list[str]]:
        anomalies: list[str] = []
        domains: set[str] = set()
        registrables: set[str] = set()

        for addr_ref in (*headers.from_addresses, *headers.reply_to_addresses):
            domains.add(addr_ref.domain_ascii)
            if addr_ref.registrable_domain:
                registrables.add(addr_ref.registrable_domain)
        if headers.return_path_address:
            domains.add(headers.return_path_address.domain_ascii)
            if headers.return_path_address.registrable_domain:
                registrables.add(headers.return_path_address.registrable_domain)

        extracted: list[ExtractedUrl] = []
        seen_urls: set[tuple[str, str, str]] = set()
        for candidate in raw_urls[: self.limits.max_urls]:
            cleaned = candidate.rstrip(".,;:)]}>'\"")
            parts = urlsplit(cleaned)
            scheme = parts.scheme.lower()
            host = parts.hostname
            if scheme not in {"http", "https"} or not host:
                continue

            norm = normalize_domain(host)
            if norm.normalization_error or not norm.ascii_domain:
                anomalies.append("invalid_url_domain")
                continue
            if norm.has_mixed_scripts:
                anomalies.append("mixed_script_domain_detected")

            domains.add(norm.ascii_domain)
            if norm.registrable_domain:
                registrables.add(norm.registrable_domain)

            path_summary = (parts.path or "/")[:256]
            key = (scheme, norm.ascii_domain, path_summary)
            if key in seen_urls:
                continue
            seen_urls.add(key)

            query_keys = {k.lower() for k in parse_qs(parts.query, keep_blank_values=True)}
            had_sensitive = not query_keys.isdisjoint(_SENSITIVE_QUERY_KEYS)
            extracted.append(
                ExtractedUrl(
                    scheme=scheme,
                    host_ascii=norm.ascii_domain,
                    registrable_domain=norm.registrable_domain,
                    path_summary=path_summary,
                    is_idn=norm.is_idn,
                    has_mixed_scripts=norm.has_mixed_scripts,
                    had_query_params=bool(parts.query),
                    had_sensitive_query_keys=had_sensitive,
                )
            )

        return tuple(extracted), domains, registrables, anomalies
