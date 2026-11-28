"""Strict Pydantic v2 models and SSRF/opt-in validation for the optional AI layer (ADR-0009)."""

from __future__ import annotations

import ipaddress
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, model_validator

AiDeploymentMode = Literal["external_poc_approved", "local_gpu"]
AiVerdict = Literal[
    "benign_likely",
    "suspicious_bec",
    "suspicious_phishing",
    "suspicious_impersonation",
    "uncertain",
]
AiStatus = Literal[
    "ok",
    "skipped_disabled",
    "skipped_not_eligible",
    "skipped_daily_cap",
    "timeout",
    "error",
    "invalid_output",
]

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")
_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
        return True
    return isinstance(ip_obj, ipaddress.IPv4Address) and (
        ip_obj in _METADATA_NET or ip_obj in _CGNAT_NET
    )


def _host_matches_allowlist(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    norm_host = host.strip().lower().rstrip(".")
    for entry in allowed_hosts:
        clean = entry.strip().lower()
        if not clean or clean == "*":
            continue
        if clean.startswith("."):
            if norm_host.endswith(clean) and len(norm_host) > len(clean):
                return True
        elif norm_host == clean:
            return True
    return False


def validate_ai_endpoint_url(
    url: str,
    deployment_mode: AiDeploymentMode,
    allowed_external_hosts: tuple[str, ...],
) -> str:
    """Validate OpenAI-compatible AI endpoint URL against SSRF and mode boundaries (S05/S08)."""
    raw = url.strip()
    if not raw:
        raise ValueError("ORION_AI_BASE_URL must not be empty when AI is enabled.")

    parsed = urlparse(raw)
    if parsed.username or parsed.password:
        raise ValueError("ORION_AI_BASE_URL must not embed credentials in URI.")
    if parsed.query or parsed.fragment:
        raise ValueError("ORION_AI_BASE_URL must not include query parameters or fragments.")

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("ORION_AI_BASE_URL must include a valid hostname.")

    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None and _is_forbidden_ip(ip_obj):
        raise ValueError(f"AI endpoint IP {host!r} is forbidden by SSRF policy.")

    if deployment_mode == "external_poc_approved":
        if scheme != "https":
            raise ValueError("external_poc_approved mode strictly requires https://.")
        if ip_obj is not None:
            raise ValueError("external_poc_approved mode forbids raw IP literals.")
        if not _host_matches_allowlist(host, allowed_external_hosts):
            raise ValueError(
                f"Host {host!r} is not in ORION_AI_ALLOWED_EXTERNAL_HOSTS."
            )
    else:
        if scheme not in {"http", "https"}:
            raise ValueError("local_gpu mode requires http:// or https://.")
        if ip_obj is not None:
            is_allowed_private = ip_obj.is_loopback or (
                isinstance(ip_obj, ipaddress.IPv4Address)
                and any(ip_obj in net for net in _RFC1918_NETS)
            )
            if not is_allowed_private:
                raise ValueError(
                    f"local_gpu mode forbids non-private IP literal {host!r}."
                )
        else:
            is_internal_name = (
                host == "localhost"
                or "." not in host
                or host.endswith(".local")
                or host.endswith(".internal")
            )
            if not is_internal_name:
                raise ValueError(
                    f"local_gpu mode forbids external public host {host!r}."
                )

    return raw.rstrip("/")


class AiAnalyzerConfig(BaseModel):
    """Fail-closed configuration for optional AI advisory triage (ADR-0009)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = False
    deployment_mode: AiDeploymentMode = "external_poc_approved"
    consent_ref: str = Field(default="", max_length=256)
    base_url: str = Field(default="https://api.deepseek.com/v1", max_length=512)
    model: str = Field(default="deepseek-chat", min_length=1, max_length=128)
    api_key: str | None = Field(default=None, repr=False)
    timeout_seconds: float = Field(default=15.0, ge=1.0, le=120.0)
    max_excerpt_chars: int = Field(default=1500, ge=200, le=4000)
    max_output_tokens: int = Field(default=400, ge=100, le=1500)
    max_calls_per_day: int = Field(default=100, ge=1, le=5000)
    cascade_min_score: int = Field(default=15, ge=0, le=100)
    max_additive_weight: int = Field(default=25, ge=0, le=25)
    allowed_external_hosts: tuple[str, ...] = ("api.deepseek.com", "api.openai.com")
    confidential_domains: frozenset[str] = frozenset()
    protected_domains: frozenset[str] = frozenset()

    @model_validator(mode="after")
    def _enforce_opt_in_guardrails(self) -> AiAnalyzerConfig:
        if not self.enabled:
            return self

        clean_consent = self.consent_ref.strip()
        if len(clean_consent) < 8 or clean_consent.startswith("CHANGE_ME_"):
            raise ValueError(
                "ORION_AI_CONSENT_REF (>= 8 chars, non-placeholder) is required "
                "when ORION_AI_ENABLED=true."
            )

        validate_ai_endpoint_url(
            self.base_url,
            self.deployment_mode,
            self.allowed_external_hosts,
        )

        if self.deployment_mode == "external_poc_approved":
            key = (self.api_key or "").strip()
            if not key or key.startswith("CHANGE_ME_"):
                raise ValueError(
                    "ORION_AI_API_KEY is required in external_poc_approved mode."
                )

        return self


class ScrubbedAiPayload(BaseModel):
    """Minimized, scrubbed prompt payload safe for external or local LLM egress."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    content_mode: Literal["signals_plus_excerpt", "signals_only"]
    subject_scrubbed: str = Field(default="", max_length=320)
    excerpt_scrubbed: str = Field(default="", max_length=4000)
    signals_json: dict[str, object] = Field(default_factory=dict)
    redaction_counts: dict[str, int] = Field(default_factory=dict)


class AiStructuredOutput(BaseModel):
    """Strict schema expected from the OpenAI-compatible chat completion JSON."""

    model_config = ConfigDict(extra="forbid")

    verdict: AiVerdict
    risk_delta: int = Field(ge=0, le=25)
    confidence: float = Field(ge=0.0, le=1.0)
    tactics: list[str] = Field(default_factory=list, max_length=6)
    explanation_es: str = Field(min_length=5, max_length=480)
    recommended_action_es: str = Field(min_length=5, max_length=280)


class AiAssessmentResult(BaseModel):
    """Full audit/telemetry result returned by AiTriageService."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: AiStatus
    trigger_mode: Literal["cascade", "on_demand"]
    trigger_reason: str = Field(max_length=160)
    content_mode: Literal["signals_plus_excerpt", "signals_only", "none"] = "none"
    deployment_mode: AiDeploymentMode
    model: str
    output: AiStructuredOutput | None = None
    additive_weight: int = Field(default=0, ge=0, le=25)
    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    latency_ms: int = Field(default=0, ge=0)
    redaction_counts: dict[str, int] = Field(default_factory=dict)
    error_redacted: str | None = Field(default=None, max_length=256)
