"""Microsoft 365 Graph read-only connector package (Phase 2 — T20/T21)."""

from packages.connectors.graph.auth import EntraCertificateTokenProvider, parse_retry_after_seconds
from packages.connectors.graph.config import (
    DEFAULT_ALLOWED_GRAPH_HOSTS,
    DEFAULT_ALLOWED_LOGIN_HOSTS,
    GraphConnectorConfig,
)
from packages.connectors.graph.connector import GraphMailConnector

__all__ = [
    "DEFAULT_ALLOWED_GRAPH_HOSTS",
    "DEFAULT_ALLOWED_LOGIN_HOSTS",
    "EntraCertificateTokenProvider",
    "GraphConnectorConfig",
    "GraphMailConnector",
    "parse_retry_after_seconds",
]
