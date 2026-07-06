from collections.abc import Sequence
from dataclasses import asdict
from typing import get_origin, get_type_hints

import pytest

from authz_tool.models import (
    AccountRole,
    AccountSession,
    ProgressEvent,
    ReportMetadata,
    RequestCandidate,
    ResponseRecord,
    ResultStatus,
    ScanConfig,
    ScanResult,
    TestMode,
)
from authz_tool.session_utils import (
    missing_required_roles,
    parse_header_lines,
    redact_headers,
    role_label,
)


def account(role: AccountRole) -> AccountSession:
    return AccountSession(label=role.value, role=role, headers={"Cookie": "sid=secret"})


def test_horizontal_requires_peer_accounts():
    missing = missing_required_roles(TestMode.HORIZONTAL, [account(AccountRole.PEER_A)])
    assert missing == [AccountRole.PEER_B]


def test_horizontal_accepts_tuple_accounts():
    missing = missing_required_roles(TestMode.HORIZONTAL, (account(AccountRole.PEER_A),))

    assert get_origin(get_type_hints(missing_required_roles)["accounts"]) is Sequence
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


def test_role_label_names_combined_low_peers():
    assert role_label(AccountRole.PEER_A, TestMode.BOTH) == "low_peer_a"
    assert role_label(AccountRole.PEER_B, TestMode.BOTH) == "low_peer_b"
    assert role_label(AccountRole.HIGH_PRIV, TestMode.BOTH) == "high_priv"
    assert role_label(AccountRole.PEER_A, TestMode.HORIZONTAL) == "peer_a"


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
        " Proxy-Authorization ": "Basic abc",
    }
    assert redact_headers(headers) == {
        "Cookie": "<redacted>",
        "Authorization": "<redacted>",
        "X-Trace": "visible",
        "Set-Cookie": "<redacted>",
        " Proxy-Authorization ": "<redacted>",
    }


def test_account_session_headers_are_immutable_after_construction():
    headers = {"Cookie": "sid=secret"}
    account_session = AccountSession(
        label="peer",
        role=AccountRole.PEER_A,
        headers=headers,
    )

    headers["Cookie"] = "sid=changed"

    assert account_session.headers["Cookie"] == "sid=secret"
    with pytest.raises(TypeError):
        account_session.headers["Cookie"] = "sid=changed"


def test_account_session_headers_asdict_returns_plain_dict():
    account_session = AccountSession(
        label="peer",
        role=AccountRole.PEER_A,
        headers={"Cookie": "sid=secret"},
    )

    serialized = asdict(account_session)

    assert serialized["headers"] == {"Cookie": "sid=secret"}
    assert type(serialized["headers"]) is dict


def test_request_candidate_headers_are_immutable_and_serializable():
    headers = {"Authorization": "Bearer secret"}
    candidate = RequestCandidate(
        method="GET",
        url="https://example.test/account",
        headers=headers,
    )

    headers["Authorization"] = "Bearer changed"

    assert candidate.headers["Authorization"] == "Bearer secret"
    with pytest.raises(TypeError):
        candidate.headers["Authorization"] = "Bearer changed"

    serialized = asdict(candidate)
    assert serialized["headers"] == {"Authorization": "Bearer secret"}
    assert type(serialized["headers"]) is dict


def test_response_record_headers_are_immutable_and_serializable():
    headers = {"Set-Cookie": "sid=secret"}
    response = ResponseRecord(status_code=200, headers=headers, text="ok")

    headers["Set-Cookie"] = "sid=changed"

    assert response.headers["Set-Cookie"] == "sid=secret"
    with pytest.raises(TypeError):
        response.headers["Set-Cookie"] = "sid=changed"

    serialized = asdict(response)
    assert serialized["headers"] == {"Set-Cookie": "sid=secret"}
    assert type(serialized["headers"]) is dict


def test_scan_config_accounts_are_immutable_after_construction():
    peer = account(AccountRole.PEER_A)
    accounts = [peer]
    config = ScanConfig(
        target_url="https://example.test",
        mode=TestMode.HORIZONTAL,
        accounts=accounts,
    )

    accounts.append(account(AccountRole.PEER_B))

    assert config.accounts == (peer,)
    assert isinstance(config.accounts, tuple)


def test_progress_event_and_report_metadata_use_required_field_types():
    candidate = RequestCandidate(method="GET", url="https://example.test/account")
    result = ScanResult(candidate=candidate, status=ResultStatus.TESTED)
    event = ProgressEvent(
        completed=1,
        total=1,
        result=result,
        elapsed_seconds=0.1,
        eta_seconds=0.0,
    )
    metadata = ReportMetadata(
        title="Authorization Test",
        target="https://example.test",
        tester="Codex",
        generated_at="2026-07-06 15:30",
        mode=TestMode.HORIZONTAL,
    )

    assert get_type_hints(ProgressEvent)["result"] is ScanResult
    assert get_type_hints(ReportMetadata)["generated_at"] is str
    assert event.result is result
    assert metadata.generated_at == "2026-07-06 15:30"
