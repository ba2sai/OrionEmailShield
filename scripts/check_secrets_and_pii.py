"""Static guardrail script to detect accidental secrets or non-synthetic fixture domains."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
}

TEXT_EXTENSIONS = {
    ".py",
    ".md",
    ".yml",
    ".yaml",
    ".toml",
    ".txt",
    ".json",
    ".eml",
    ".example",
    ".sh",
}

FORBIDDEN_SECRET_EXTENSIONS = {".pem", ".key", ".p12", ".pfx"}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "jwt_like_secret",
        re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b"),
    ),
]

ALLOWED_SYNTHETIC_SUFFIXES = (
    ".example",
    ".test",
    ".invalid",
    "example.com",
    "example.org",
    "example.net",
)

EMAIL_DOMAIN_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}|xn--[A-Za-z0-9.-]+)")
URL_HOST_RE = re.compile(r"https?://([^/\s:?#\"'<>]+)", re.IGNORECASE)


def _is_excluded(path: Path) -> bool:
    return any(part in EXCLUDED_DIRS for part in path.parts)


def _is_synthetic_domain(host: str) -> bool:
    clean = host.strip().lower().rstrip(".")
    if clean.endswith(ALLOWED_SYNTHETIC_SUFFIXES):
        return True
    # Allow explicit punycode test domain under .example / .test
    return clean.startswith("xn--") and (clean.endswith(".example") or clean.endswith(".test"))


def scan_repository(root: Path = REPO_ROOT) -> list[str]:
    """Return a list of policy violations found in the repository."""
    violations: list[str] = []

    for path in root.rglob("*"):
        if not path.is_file() or _is_excluded(path):
            continue
        if path.name == ".env":
            violations.append(f"Forbidden local .env file present in repository: {path}")
            continue
        if path.suffix.lower() in FORBIDDEN_SECRET_EXTENSIONS:
            rel_path = path.relative_to(root)
            violations.append(f"Forbidden key/certificate file present in repository: {rel_path}")
            continue
        if (
            path.suffix.lower() not in TEXT_EXTENSIONS
            and path.name not in {".env.example", "LICENSE"}
        ):
            continue

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            violations.append(f"Unable to read {path}: {exc}")
            continue

        for label, pattern in SECRET_PATTERNS:
            if label == "jwt_like_secret" and path.parts[-2:] == ("tests", "security"):
                continue
            if label == "jwt_like_secret" and "tests" in path.parts and "redaction" in path.name:
                continue
            if pattern.search(content):
                rel_path = path.relative_to(root)
                violations.append(f"Potential secret ({label}) detected in {rel_path}")

    fixtures_dir = root / "tests" / "fixtures" / "mime"
    if fixtures_dir.exists():
        for eml_file in sorted(fixtures_dir.glob("*.eml")):
            content = eml_file.read_text(encoding="utf-8", errors="replace")
            for match in EMAIL_DOMAIN_RE.finditer(content):
                domain = match.group(1)
                if not _is_synthetic_domain(domain):
                    violations.append(
                        f"Non-synthetic email domain '{domain}' in fixture {eml_file.name}"
                    )
            for match in URL_HOST_RE.finditer(content):
                host = match.group(1)
                if not _is_synthetic_domain(host):
                    violations.append(
                        f"Non-synthetic URL host '{host}' in fixture {eml_file.name}"
                    )

    return violations


def main() -> int:
    violations = scan_repository()
    if violations:
        for item in violations:
            print(f"[FAIL] {item}", file=sys.stderr)
        return 1
    print("[OK] No secrets or non-synthetic fixture domains detected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
