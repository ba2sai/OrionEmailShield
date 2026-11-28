"""Generate local scrypt user JSON and session secret for the Orion Dashboard (T40)."""

from __future__ import annotations

import argparse
import getpass
import json
import secrets
import sys

from apps.api.auth import UserRole, hash_password_scrypt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Generate ORION_SESSION_SECRET and ORION_AUTH_USERS_JSON for /etc/orion-shield/.env."
        )
    )
    parser.add_argument("--username", required=True, help="Operator username (e.g. admin).")
    parser.add_argument(
        "--role",
        choices=("viewer", "analyst", "admin"),
        default="admin",
        help="RBAC role (default: admin).",
    )
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from stdin instead of interactive prompt.",
    )
    args = parser.parse_args(argv)

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        pw1 = getpass.getpass("Password for dashboard operator (min 12 chars recommended): ")
        pw2 = getpass.getpass("Confirm password: ")
        if pw1 != pw2:
            print("[FAIL] Passwords do not match.", file=sys.stderr)
            return 1
        password = pw1

    pw_hash = hash_password_scrypt(password)
    session_secret = secrets.token_hex(32)
    role_val: UserRole = args.role
    users_payload = json.dumps(
        [{"username": args.username.strip(), "role": role_val, "password_hash": pw_hash}],
        separators=(",", ":"),
    )

    print(f"ORION_SESSION_SECRET={session_secret}")
    print(f"ORION_AUTH_USERS_JSON='{users_payload}'")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
