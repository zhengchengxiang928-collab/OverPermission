import pytest

from authz_tool.models import AccountRole, AccountSession, TestMode
from authz_tool.session_utils import (
    missing_required_roles,
    parse_header_lines,
    redact_headers,
)


def account(role: AccountRole) -> AccountSession:
    return AccountSession(label=role.value, role=role, headers={"Cookie": "sid=secret"})


def test_horizontal_requires_peer_accounts():
    missing = missing_required_roles(TestMode.HORIZONTAL, [account(AccountRole.PEER_A)])
    assert missing == [AccountRole.PEER_B]


def test_vertical_requires_low_and_high_accounts():
    missing = missing_required_roles(TestMode.VERTICAL, [account(AccountRole.LOW_PRIV)])
    assert missing == [AccountRole.HIGH_PRIV]


def test_combined_uses_three_sessions():
    missing = missing_required_roles(
        TestMode.BOTH,
        [account(AccountRole.PEER_A), account(AccountRole.PEER_B), account(AccountRole.HIGH_PRIV)],
    )
    assert missing == []


def test_parse_header_lines_accepts_cookie_and_authorization():
    headers = parse_header_lines("Cookie: sid=abc; theme=light\nAuthorization: Bearer token")
    assert headers["Cookie"] == "sid=abc; theme=light"
    assert headers["Authorization"] == "Bearer token"


def test_parse_header_lines_rejects_malformed_line():
    with pytest.raises(ValueError, match="Invalid header line"):
        parse_header_lines("Cookie sid=abc")


def test_redact_headers_hides_secrets():
    headers = {
        "Cookie": "sid=abc",
        "Authorization": "Bearer token",
        "X-Trace": "visible",
        "Set-Cookie": "sid=def",
    }
    assert redact_headers(headers) == {
        "Cookie": "<redacted>",
        "Authorization": "<redacted>",
        "X-Trace": "visible",
        "Set-Cookie": "<redacted>",
    }
