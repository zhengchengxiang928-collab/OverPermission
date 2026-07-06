from __future__ import annotations

import importlib
import sys

from authz_tool.scanner import Scanner
from authz_tool.models import ComparisonEvidence, AccountRole, RequestCandidate, ResultStatus, ScanResult


def test_app_import_exposes_main_without_auto_running_scan(monkeypatch) -> None:
    def fail_if_scan_runs(*args, **kwargs):
        raise AssertionError("app import must not start a scan")

    monkeypatch.setattr(Scanner, "scan", fail_if_scan_runs)
    sys.modules.pop("app", None)

    app = importlib.import_module("app")

    assert hasattr(app, "main")
    assert app.main.__name__ == "main"


def test_candidates_for_scan_respects_ui_replay_checkbox() -> None:
    sys.modules.pop("app", None)
    app = importlib.import_module("app")
    candidate = RequestCandidate(method="POST", url="https://example.test/update", replay_allowed=True)

    blocked_candidates = app._candidates_for_scan([candidate], allow_state_changing=False)
    allowed_candidates = app._candidates_for_scan([candidate], allow_state_changing=True)

    assert blocked_candidates[0].replay_allowed is False
    assert allowed_candidates[0].replay_allowed is True


def test_safe_ui_text_redacts_sensitive_values() -> None:
    sys.modules.pop("app", None)
    app = importlib.import_module("app")

    unsafe = (
        "Authorization: Bearer auth-secret\n"
        "Proxy-Authorization: Basic proxy-secret\n"
        "Cookie: sid=cookie-secret; theme=light\n"
        "Set-Cookie: csrf=set-cookie-secret\n"
        "request failed with Bearer inline-secret and token=query-secret&password=pw-secret"
    )

    safe = app._safe_ui_text(unsafe)

    assert "auth-secret" not in safe
    assert "proxy-secret" not in safe
    assert "cookie-secret" not in safe
    assert "set-cookie-secret" not in safe
    assert "inline-secret" not in safe
    assert "query-secret" not in safe
    assert "pw-secret" not in safe
    assert safe.count("<redacted>") >= 7


def test_safe_ui_url_redacts_sensitive_query_and_keeps_benign_query() -> None:
    sys.modules.pop("app", None)
    app = importlib.import_module("app")

    safe = app._safe_ui_url(
        "https://example.test/api/items?page=1&token=abc&api_key=key&session=sid&signature=sig&csrf=csrf"
    )

    assert "page=1" in safe
    assert "abc" not in safe
    assert "api_key=key" not in safe
    assert "session=sid" not in safe
    assert "signature=sig" not in safe
    assert "csrf=csrf" not in safe
    assert "token=%3Credacted%3E" in safe
    assert "api_key=%3Credacted%3E" in safe
    assert "session=%3Credacted%3E" in safe
    assert "signature=%3Credacted%3E" in safe
    assert "csrf=%3Credacted%3E" in safe


def test_result_rows_and_details_use_safe_ui_values() -> None:
    sys.modules.pop("app", None)
    app = importlib.import_module("app")
    result = ScanResult(
        candidate=RequestCandidate(method="GET", url="https://example.test/me?page=1&token=url-secret"),
        status=ResultStatus.ERROR,
        evidence=[
            ComparisonEvidence(
                baseline_role=AccountRole.PEER_A,
                replay_role=AccountRole.PEER_B,
                baseline_status=200,
                replay_status=200,
                similarity=1.0,
                baseline_length=10,
                replay_length=10,
                summary="matched with Cookie: sid=evidence-secret",
            )
        ],
        recommendation="rotate api_key=recommendation-secret",
        error="request failed: Authorization: Bearer error-secret",
    )

    rows = app._result_rows([result])
    details = app._safe_result_detail(result)

    assert "page=1" in rows[0]["URL"]
    assert "url-secret" not in rows[0]["URL"]
    assert "url-secret" not in details["url"]
    assert "evidence-secret" not in str(details["evidence"])
    assert "recommendation-secret" not in details["recommendation"]
    assert "error-secret" not in details["error"]


def test_candidate_sources_merge_discovery_for_current_target_from_session_state() -> None:
    sys.modules.pop("app", None)
    app = importlib.import_module("app")
    manual = RequestCandidate(method="GET", url="https://example.test/manual")
    discovered = RequestCandidate(method="GET", url="https://example.test/discovered?token=secret")
    session_state = {
        "discovery_result": {
            "target_url": "https://example.test",
            "candidates": [discovered],
        }
    }

    merged = app._merge_candidate_sources([manual], session_state, " https://example.test ")

    assert merged == [manual, discovered]


def test_candidate_sources_ignore_stale_discovery_after_target_changes() -> None:
    sys.modules.pop("app", None)
    app = importlib.import_module("app")
    manual = RequestCandidate(method="GET", url="https://other.test/manual")
    discovered = RequestCandidate(method="GET", url="https://example.test/discovered")
    session_state = {
        "discovery_result": {
            "target_url": "https://example.test",
            "candidates": [discovered],
        }
    }

    merged = app._merge_candidate_sources([manual], session_state, "https://other.test")

    assert merged == [manual]
