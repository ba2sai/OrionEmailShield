"""Hybrid domain blacklist analyzer (passive DNSBL + zero-leak local threat feeds)."""

from packages.analyzers.blacklists.dnsbl import (
    DnsblProvider,
    DnsblZoneQueryResult,
    DnspythonDnsblProvider,
    MockDnsblProvider,
    classify_dnsbl_reply,
    sanitize_dnsbl_zone_label,
)
from packages.analyzers.blacklists.feeds import (
    DEFAULT_ALLOWED_FEED_HOSTS,
    DEFAULT_THREAT_FEEDS,
    LocalDomainBlocklistStore,
    parse_feed_domains,
    sync_threat_feeds,
)
from packages.analyzers.blacklists.models import (
    BlacklistHit,
    BlacklistLookupStatus,
    BlacklistPolicy,
    BlacklistSeverity,
    DomainBlacklistResult,
)
from packages.analyzers.blacklists.service import (
    DomainBlacklistService,
    load_blacklist_policy_from_env,
)

__all__ = [
    "DEFAULT_ALLOWED_FEED_HOSTS",
    "DEFAULT_THREAT_FEEDS",
    "BlacklistHit",
    "BlacklistLookupStatus",
    "BlacklistPolicy",
    "BlacklistSeverity",
    "DnsblProvider",
    "DnsblZoneQueryResult",
    "DnspythonDnsblProvider",
    "DomainBlacklistResult",
    "DomainBlacklistService",
    "LocalDomainBlocklistStore",
    "MockDnsblProvider",
    "classify_dnsbl_reply",
    "load_blacklist_policy_from_env",
    "parse_feed_domains",
    "sanitize_dnsbl_zone_label",
    "sync_threat_feeds",
]
