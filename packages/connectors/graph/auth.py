"""App-only Microsoft Entra ID certificate assertion (RFC 7523 RS256) token provider."""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from packages.connectors.base.errors import (
    ConnectorAuthError,
    ConnectorRateLimitError,
    ConnectorTransientError,
)
from packages.connectors.graph.config import DEFAULT_ALLOWED_LOGIN_HOSTS, GraphConnectorConfig
from packages.privacy.redaction import redact_sensitive_text


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def parse_retry_after_seconds(raw_value: str | None) -> float | None:
    """Parse numeric HTTP Retry-After header when provided by upstream."""
    if not raw_value:
        return None
    stripped = raw_value.strip()
    try:
        parsed = float(stripped)
    except ValueError:
        return None
    return parsed if parsed >= 0.0 else None


class EntraCertificateTokenProvider:
    """Issues and caches short-lived Entra OAuth2 tokens signed by X.509 private key."""

    def __init__(
        self,
        config: GraphConnectorConfig,
        *,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = config
        self._transport = transport
        self._clock = clock or (lambda: datetime.now(UTC))
        self._cached_token: str | None = None
        self._expires_at_utc: datetime | None = None

        cert_bytes, key_bytes = self._load_pem_materials(config)
        cert = x509.load_pem_x509_certificate(cert_bytes)
        key = serialization.load_pem_private_key(key_bytes, password=None)
        if not isinstance(key, rsa.RSAPrivateKey):
            raise ConnectorAuthError("Entra client assertion key must be an RSA private key.")

        cert_der = cert.public_bytes(serialization.Encoding.DER)
        # RFC 7515 x5t requires SHA-1 certificate thumbprint alongside SHA-256 x5t#S256.
        self._x5t = _b64url_encode(hashlib.sha1(cert_der, usedforsecurity=False).digest())
        self._x5t_s256 = _b64url_encode(hashlib.sha256(cert_der).digest())
        self._private_key = key

    @staticmethod
    def _load_pem_materials(config: GraphConnectorConfig) -> tuple[bytes, bytes]:
        if config.certificate_pem is not None and config.private_key_pem is not None:
            return config.certificate_pem, config.private_key_pem
        if config.certificate_path is not None and config.private_key_path is not None:
            try:
                return config.certificate_path.read_bytes(), config.private_key_path.read_bytes()
            except OSError as exc:
                raise ConnectorAuthError(
                    redact_sensitive_text(f"Unable to read M365 certificate/key files: {exc}")
                ) from exc
        raise ConnectorAuthError("Missing X.509 certificate or private key materials.")

    @property
    def token_endpoint(self) -> str:
        login_host = self._config.login_host.strip().lower().rstrip(".")
        if login_host not in DEFAULT_ALLOWED_LOGIN_HOSTS:
            raise ConnectorAuthError(f"Blocked untrusted Entra login host '{login_host}'.")
        encoded_tenant = quote(self._config.entra_tenant_id.strip(), safe="")
        return f"https://{login_host}/{encoded_tenant}/oauth2/v2.0/token"

    def build_client_assertion(self, *, now_utc: datetime | None = None) -> str:
        """Build a short-lived RS256 RFC 7523 client assertion JWT for Microsoft Entra v2.0."""
        now = now_utc or self._clock()
        now_ts = int(now.timestamp())
        header = {
            "alg": "RS256",
            "typ": "JWT",
            "x5t": self._x5t,
            "x5t#S256": self._x5t_s256,
        }
        payload = {
            "aud": self.token_endpoint,
            "exp": now_ts + 300,
            "iss": self._config.client_id,
            "jti": str(uuid.uuid4()),
            "nbf": now_ts - 30,
            "sub": self._config.client_id,
        }
        header_b64 = _b64url_encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        payload_b64 = _b64url_encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = self._private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"

    def get_access_token(self, *, force_refresh: bool = False) -> str:
        """Return a valid Graph bearer token from memory cache or fetch a fresh one."""
        now = self._clock()
        if (
            not force_refresh
            and self._cached_token is not None
            and self._expires_at_utc is not None
            and now < (self._expires_at_utc - timedelta(seconds=60))
        ):
            return self._cached_token

        assertion = self.build_client_assertion(now_utc=now)
        form_body = {
            "client_id": self._config.client_id,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": assertion,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }
        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=self._config.timeout_seconds,
                transport=self._transport,
            ) as client:
                response = client.post(self.token_endpoint, data=form_body)
        except httpx.TimeoutException as exc:
            raise ConnectorTransientError("Entra token request timed out.") from exc
        except httpx.HTTPError as exc:
            raise ConnectorTransientError(
                redact_sensitive_text(f"Entra token HTTP error: {exc}")
            ) from exc

        if 300 <= response.status_code < 400:
            raise ConnectorAuthError("Entra token endpoint attempted forbidden redirect (S05).")
        if response.status_code == 429:
            retry_after = parse_retry_after_seconds(response.headers.get("Retry-After"))
            raise ConnectorRateLimitError(
                "Entra token endpoint throttled (HTTP 429).",
                retry_after_seconds=retry_after,
            )
        if response.status_code in {400, 401, 403}:
            detail = redact_sensitive_text(response.text[:256])
            raise ConnectorAuthError(
                f"Entra authentication rejected (HTTP {response.status_code}): {detail}"
            )
        if response.status_code >= 500 or response.status_code != 200:
            raise ConnectorTransientError(
                f"Entra token endpoint failed with HTTP {response.status_code}."
            )

        try:
            data = response.json()
        except ValueError as exc:
            raise ConnectorAuthError("Entra token response is not valid JSON.") from exc

        access_token = data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(access_token, str) or not access_token:
            raise ConnectorAuthError("Entra token response missing access_token.")

        expires_raw = data.get("expires_in", 3600)
        expires_in = int(expires_raw) if isinstance(expires_raw, int | float | str) else 3600
        self._cached_token = access_token
        self._expires_at_utc = now + timedelta(seconds=max(120, expires_in))
        return access_token

    def revoke(self) -> bool:
        """Clear any cached access token from memory during incident response or offboarding."""
        self._cached_token = None
        self._expires_at_utc = None
        return True

    def __repr__(self) -> str:
        return (
            f"EntraCertificateTokenProvider(client_id={self._config.client_id!r}, "
            f"x5t_s256={self._x5t_s256[:12]!r}..., token='***REDACTED***')"
        )

    def __str__(self) -> str:
        return self.__repr__()
