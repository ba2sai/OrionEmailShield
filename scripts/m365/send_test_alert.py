"""T22 connectivity test: send sanitized test alerts over configured Slack & SMTP channels."""

from __future__ import annotations

import argparse
import json
import sys

from packages.notifications import CompositeAlertDispatcher, load_notification_config_from_env


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Send a synthetic, redacted test alert to Slack and/or SMTP."
    )
    parser.add_argument(
        "--include-summary",
        action="store_true",
        help="Also verify SMTP delivery to ORION_ALERT_SUMMARY_SMTP_TO recipients.",
    )
    args = parser.parse_args(argv)

    cfg = load_notification_config_from_env()
    if not cfg.slack_enabled and not cfg.smtp_enabled:
        print(
            "[FAIL] Neither Slack webhook nor SMTP host is configured in environment.",
            file=sys.stderr,
        )
        return 1

    dispatcher = CompositeAlertDispatcher(cfg)
    statuses = dispatcher.send_test_alert(include_summary_recipients=args.include_summary)
    print(json.dumps(statuses, indent=2, sort_keys=True))

    if any(value == "sent" for value in statuses.values()):
        return 0

    print("[FAIL] No active notification channel sent a test alert.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
