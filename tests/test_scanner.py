from authz_tool.models import (
    AccountRole,
    AccountSession,
    RequestCandidate,
    ResponseRecord,
    ResultStatus,
    RiskLevel,
    ScanConfig,
    TestMode,
)
from authz_tool.scanner import Scanner


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, candidate, account, timeout_seconds):
        self.calls.append((candidate.method, candidate.url, account.role))
        return self.responses.pop(0)


def account(role):
    return AccountSession(label=role.value, role=role, headers={"Cookie": f"sid={role.value}"})


def test_scanner_skips_post_without_explicit_replay():
    candidate = RequestCandidate(method="POST", url="https://example.test/api/update")
    scanner = Scanner(FakeTransport([]))
    config = ScanConfig(
        target_url="https://example.test",
        mode=TestMode.HORIZONTAL,
        accounts=[account(AccountRole.PEER_A), account(AccountRole.PEER_B)],
    )
    events = list(scanner.scan([candidate], config))
    assert events[0].result.status == ResultStatus.SKIPPED
    assert "state-changing" in events[0].result.error


def test_horizontal_high_risk_when_peer_can_read_object():
    candidate = RequestCandidate(method="GET", url="https://example.test/api/users/123")
    responses = [
        ResponseRecord(200, {}, '{"id":123,"name":"alice"}'),
        ResponseRecord(200, {}, '{"id":123,"name":"alice"}'),
    ]
    scanner = Scanner(FakeTransport(responses))
    config = ScanConfig(
        target_url="https://example.test",
        mode=TestMode.HORIZONTAL,
        accounts=[account(AccountRole.PEER_A), account(AccountRole.PEER_B)],
    )
    result = list(scanner.scan([candidate], config))[0].result
    assert result.status == ResultStatus.TESTED
    assert result.risk == RiskLevel.HIGH
    assert result.evidence[0].baseline_role == AccountRole.PEER_A
    assert result.evidence[0].replay_role == AccountRole.PEER_B


def test_vertical_info_when_low_priv_is_denied():
    candidate = RequestCandidate(method="GET", url="https://example.test/admin/users")
    responses = [
        ResponseRecord(200, {}, '{"users":[1,2]}'),
        ResponseRecord(403, {}, '{"error":"forbidden"}'),
    ]
    scanner = Scanner(FakeTransport(responses))
    config = ScanConfig(
        target_url="https://example.test",
        mode=TestMode.VERTICAL,
        accounts=[account(AccountRole.LOW_PRIV), account(AccountRole.HIGH_PRIV)],
    )
    result = list(scanner.scan([candidate], config))[0].result
    assert result.status == ResultStatus.TESTED
    assert result.risk == RiskLevel.INFO


def test_combined_emits_one_result_with_two_evidence_items():
    candidate = RequestCandidate(method="GET", url="https://example.test/api/users/123")
    responses = [
        ResponseRecord(200, {}, '{"id":123,"name":"alice"}'),
        ResponseRecord(200, {}, '{"id":123,"name":"alice"}'),
        ResponseRecord(200, {}, '{"id":123,"name":"alice"}'),
        ResponseRecord(200, {}, '{"id":123,"name":"alice"}'),
    ]
    scanner = Scanner(FakeTransport(responses))
    config = ScanConfig(
        target_url="https://example.test",
        mode=TestMode.BOTH,
        accounts=[account(AccountRole.PEER_A), account(AccountRole.PEER_B), account(AccountRole.HIGH_PRIV)],
    )
    result = list(scanner.scan([candidate], config))[0].result
    assert result.status == ResultStatus.TESTED
    assert len(result.evidence) == 2


def test_combined_missing_high_priv_errors_without_requests():
    candidate = RequestCandidate(method="GET", url="https://example.test/api/users/123")
    transport = FakeTransport(
        [
            ResponseRecord(200, {}, '{"id":123,"name":"alice"}'),
            ResponseRecord(200, {}, '{"id":123,"name":"alice"}'),
        ]
    )
    scanner = Scanner(transport)
    config = ScanConfig(
        target_url="https://example.test",
        mode=TestMode.BOTH,
        accounts=[account(AccountRole.PEER_A), account(AccountRole.PEER_B)],
    )
    result = list(scanner.scan([candidate], config))[0].result
    assert result.status == ResultStatus.ERROR
    assert result.risk == RiskLevel.INFO
    assert "high_priv" in result.error
    assert transport.calls == []
