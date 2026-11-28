"""Generate and optionally send the sanitized daily PoC summary report."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from apps.worker.daily_summary import render_daily_summary_markdown
from packages.notifications import CompositeAlertDispatcher, load_notification_config_from_env
from packages.storage import StorageRepository, create_db_engine, create_session_factory


def _require_env(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val or val.startswith("CHANGE_ME_"):
        raise RuntimeError(f"Environment variable {name} must be configured locally.")
    return val


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate sanitized daily PoC report (no raw bodies or credentials)."
    )
    parser.add_argument("--hours", type=int, default=24, help="Lookback window in hours.")
    parser.add_argument(
        "--out-file",
        type=Path,
        default=None,
        help="Optional Markdown output file.",
    )
    parser.add_argument(
        "--send",
        action="store_true",
        help="Send daily summary via configured SMTP summary recipients & Slack.",
    )
    parser.add_argument("--no-email", action="store_true", help="Skip SMTP summary delivery.")
    parser.add_argument("--no-slack", action="store_true", help="Skip Slack summary delivery.")
    args = parser.parse_args(argv)

    if args.hours < 1:
        raise ValueError("--hours must be >= 1.")

    tenant_id = _require_env("ORION_TENANT_ID")
    db_url = _require_env("ORION_DATABASE_URL")
    mailboxes = [
        item.strip()
        for item in os.environ.get("ORION_M365_AUTHORIZED_MAILBOXES", "").split(",")
        if item.strip()
    ]
    folders = tuple(
        item.strip()
        for item in os.environ.get("ORION_M365_FOLDERS", "Inbox").split(",")
        if item.strip()
    ) or ("Inbox",)

    now = datetime.now(UTC)
    since = now - timedelta(hours=args.hours)

    engine = create_db_engine(db_url)
    session_factory = create_session_factory(engine)
    try:
        with session_factory() as session:
            repo = StorageRepository(session, tenant_id)
            metrics = repo.get_daily_summary_metrics(since_utc=since, until_utc=now)
            session.commit()
    finally:
        engine.dispose()

    report_md = render_daily_summary_markdown(
        metrics,
        tenant_id=tenant_id,
        monitored_folders=folders,
        mailbox_count=len(mailboxes),
    )

    if args.out_file is not None:
        args.out_file.parent.mkdir(parents=True, exist_ok=True)
        args.out_file.write_text(report_md + "\n", encoding="utf-8")

    print(report_md)

    if args.send:
        cfg = load_notification_config_from_env(tenant_id=tenant_id)
        dispatcher = CompositeAlertDispatcher(cfg)
        subject = f"[Orion Shield] Resumen Diario PoC {now.strftime('%Y-%m-%d')} ({tenant_id})"
        statuses = dispatcher.send_daily_summary(
            subject=subject,
            markdown_body=report_md,
            send_email=not args.no_email,
            send_slack=not args.no_slack,
        )
        print(f"\n[DELIVERY] {statuses}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
