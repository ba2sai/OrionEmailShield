"""Base read-only ProviderConnector contract and models."""

from packages.connectors.base.errors import (
    ConnectorAuthError,
    ConnectorCursorExpiredError,
    ConnectorError,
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

__all__ = [
    "AttachmentRef",
    "AuthorizedMailbox",
    "ConnectorAuthError",
    "ConnectorCursorExpiredError",
    "ConnectorError",
    "ConnectorHealth",
    "ConnectorLimitExceededError",
    "ConnectorRateLimitError",
    "ConnectorTransientError",
    "ProviderConnector",
    "ProviderType",
    "RawMessageRef",
    "SyncBatch",
    "SyncCursor",
]
