"""T20 scope probe: proves authorized 200 read-only access and unauthorized 403 deny."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from packages.connectors.base.errors import ConnectorAuthError
from packages.connectors.base.models import AuthorizedMailbox, ProviderType
from packages.connectors.graph import GraphConnectorConfig, GraphMailConnector


def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val or val.startswith("CHANGE_ME_"):
        raise RuntimeError(
            f"Environment variable {name} must be configured locally before verification."
        )
    return val


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify M365 Entra RBAC positive (200) and negative (403) mailbox scope."
    )
    parser.add_argument("--authorized", required=True, help="One pilot mailbox inside RBAC scope.")
    parser.add_argument(
        "--unauthorized",
        required=True,
        help="One non-pilot mailbox that MUST be denied with HTTP 403.",
    )
    parser.add_argument("--folder", default="Inbox", help="Folder to test (default: Inbox).")
    args = parser.parse_args(argv)

    tenant_id = _require_env("ORION_TENANT_ID")
    entra_tenant_id = _require_env("ORION_M365_ENTRA_TENANT_ID")
    client_id = _require_env("ORION_M365_CLIENT_ID")
    cert_path = Path(_require_env("ORION_M365_CERT_PATH"))
    key_path = Path(_require_env("ORION_M365_KEY_PATH"))

    auth_mbx = AuthorizedMailbox(
        provider=ProviderType.M365,
        tenant_id=tenant_id,
        mailbox_id=args.authorized.strip(),
        address_pseudonym="poc-verify-01",
        folders=(args.folder.strip() or "Inbox",),
    )
    cfg = GraphConnectorConfig(
        tenant_id=tenant_id,
        entra_tenant_id=entra_tenant_id,
        client_id=client_id,
        certificate_path=cert_path,
        private_key_path=key_path,
        authorized_mailboxes=(auth_mbx,),
        max_pages_per_sync=1,
    )
    connector = GraphMailConnector(cfg)

    health = connector.healthcheck(tenant_id)
    if not health.healthy:
        print(
            f"[FAIL] Graph healthcheck failed ({health.status_code}): {health.detail}",
            file=sys.stderr,
        )
        return 1
    print("[PASS] Graph token + authorized mailbox healthcheck succeeded (HTTP 200).")

    cutoff = datetime.now(UTC) - timedelta(hours=1)
    batch = connector.initial_sync(auth_mbx, cutoff_utc=cutoff, max_items=1)
    print(
        f"[PASS] Read-only delta initial_sync succeeded (items={len(batch.items)}, "
        f"excluded={batch.excluded_count}, has_cursor={batch.next_cursor is not None})."
    )

    try:
        denied = connector.probe_mailbox_access_denied(args.unauthorized.strip())
    except ConnectorAuthError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 2

    if not denied:
        print("[FAIL] Unauthorized mailbox probe did not confirm HTTP 403 deny.", file=sys.stderr)
        return 2

    print("[PASS] Negative RBAC check confirmed: out-of-scope mailbox denied with HTTP 403.")
    connector.revoke(tenant_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
