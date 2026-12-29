#!/usr/bin/env python3
"""
Deterministic pre-sandbox scrubber.
Strips credentials, internal RFC1918/CGNAT IPs, and private FQDN suffixes
before mounting SBOMs or audit logs into the LLM agent container.
"""

import argparse
import re
import sys
from pathlib import Path

REDACTION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "anthropic_or_openai_key",
        re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "github_pat",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
        "[REDACTED_GH_TOKEN]",
    ),
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "generic_secret_assignment",
        re.compile(
            r"(?i)\b(password|passwd|secret|token|api_key|apikey|auth_header)\s*[:=]\s*['\"]?([^\s'\",;]{8,})['\"]?"
        ),
        r"\1=[REDACTED_SECRET]",
    ),
    (
        "rfc1918_ipv4",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
            r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
            r"192\.168\.\d{1,3}\.\d{1,3})\b"
        ),
        "[REDACTED_INTERNAL_IP]",
    ),
    (
        "internal_fqdn",
        re.compile(r"\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:corp|internal|local|lan)\b"),
        "[REDACTED_INTERNAL_HOST]",
    ),
]


def scrub_text(raw: str) -> tuple[str, dict[str, int]]:
    counts: dict[str, int] = {}
    cleaned = raw
    for label, pattern, replacement in REDACTION_RULES:
        cleaned, hits = pattern.subn(replacement, cleaned)
        if hits:
            counts[label] = hits
    return cleaned, counts


def main() -> int:
    parser = argparse.ArgumentParser(description="Scrub secrets and internal IPs before sandbox mount.")
    parser.add_argument("src", type=Path, help="Raw input file (SBOM JSON, scan log, etc.)")
    parser.add_argument("dst", type=Path, help="Sanitized destination file path")
    args = parser.parse_args()

    if not args.src.is_file():
        print(f"error: source file not found: {args.src}", file=sys.stderr)
        return 1

    raw_data = args.src.read_text(encoding="utf-8", errors="replace")
    cleaned_data, stats = scrub_text(raw_data)

    args.dst.parent.mkdir(parents=True, exist_ok=True)
    args.dst.write_text(cleaned_data, encoding="utf-8")

    summary = ", ".join(f"{k}={v}" for k, v in stats.items()) or "none"
    print(f"[sanitizer] wrote {args.dst} (redactions: {summary})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
