"""Synchronize allowlisted public threat feeds into ORION_THREAT_FEEDS_DIR (ADR-0010)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from packages.analyzers.blacklists import sync_threat_feeds


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync URLhaus & Phishing Army local domain blocklists for Orion Email Shield."
    )
    parser.add_argument(
        "--feeds-dir",
        type=Path,
        default=None,
        help="Directory for synced *.domains.txt files (defaults to ORION_THREAT_FEEDS_DIR).",
    )
    args = parser.parse_args(argv)

    env_dir = os.environ.get("ORION_THREAT_FEEDS_DIR", "").strip()
    target_dir = args.feeds_dir or (
        Path(env_dir) if env_dir else Path("/var/lib/orion-shield/threat-feeds")
    )
    summary = sync_threat_feeds(target_dir)
    print(json.dumps(summary, indent=2, sort_keys=True))

    ok_count = sum(1 for item in summary.values() if item.get("status") == "ok")
    return 0 if ok_count > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
