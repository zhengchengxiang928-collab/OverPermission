from __future__ import annotations

from collections.abc import Sequence

from authz_tool.models import AccountRole, AccountSession, TestMode


SENSITIVE_HEADER_NAMES = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}


def parse_header_lines(raw: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line_number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        if ":" not in line:
            raise ValueError(f"Invalid header line {line_number}: missing ':'")

        name, value = line.split(":", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"Invalid header line {line_number}: empty header name")

        headers[name] = value.strip()
    return headers


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        name: "<redacted>" if name.strip().lower() in SENSITIVE_HEADER_NAMES else value
        for name, value in headers.items()
    }


def missing_required_roles(mode: TestMode, accounts: Sequence[AccountSession]) -> list[AccountRole]:
    required_roles = {
        TestMode.HORIZONTAL: [AccountRole.PEER_A, AccountRole.PEER_B],
        TestMode.VERTICAL: [AccountRole.LOW_PRIV, AccountRole.HIGH_PRIV],
        TestMode.BOTH: [AccountRole.PEER_A, AccountRole.PEER_B, AccountRole.HIGH_PRIV],
    }[mode]
    present_roles = {account.role for account in accounts if account.enabled}
    return [role for role in required_roles if role not in present_roles]


def role_label(role: AccountRole, mode: TestMode) -> str:
    if mode == TestMode.BOTH:
        if role == AccountRole.PEER_A:
            return "low_peer_a"
        if role == AccountRole.PEER_B:
            return "low_peer_b"
    return role.value
