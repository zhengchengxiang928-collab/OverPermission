from __future__ import annotations

import time
from typing import Iterable, Protocol

import requests

from authz_tool.comparison import classify_similarity, similarity_score
from authz_tool.models import (
    AccountRole,
    AccountSession,
    ComparisonEvidence,
    ProgressEvent,
    RequestCandidate,
    ResponseRecord,
    ResultStatus,
    RiskLevel,
    ScanConfig,
    ScanResult,
    TestMode,
)


STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
RECOMMENDATION = (
    "Review server-side authorization checks for this endpoint and verify "
    "object ownership or role checks."
)
_RISK_ORDER = {
    RiskLevel.INFO: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
}


class Transport(Protocol):
    def request(
        self,
        candidate: RequestCandidate,
        account: AccountSession,
        timeout_seconds: float,
    ) -> ResponseRecord:
        ...


class RequestsTransport:
    def request(
        self,
        candidate: RequestCandidate,
        account: AccountSession,
        timeout_seconds: float,
    ) -> ResponseRecord:
        started = time.perf_counter()
        response = requests.request(
            candidate.method,
            candidate.url,
            headers={**candidate.headers, **account.headers},
            data=candidate.body,
            timeout=timeout_seconds,
            allow_redirects=True,
        )
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return ResponseRecord(
            response.status_code,
            response.headers,
            response.text,
            elapsed_ms=elapsed_ms,
        )


class Scanner:
    def __init__(self, transport: Transport | None = None) -> None:
        self.transport = transport or RequestsTransport()

    def scan(
        self,
        candidates: Iterable[RequestCandidate],
        config: ScanConfig,
    ) -> Iterable[ProgressEvent]:
        candidate_list = list(candidates)
        total = len(candidate_list)
        started = time.perf_counter()

        for completed, candidate in enumerate(candidate_list, start=1):
            result = self._scan_one(candidate, config)
            elapsed_seconds = time.perf_counter() - started
            eta_seconds = self._eta_seconds(elapsed_seconds, completed, total)
            yield ProgressEvent(
                completed=completed,
                total=total,
                result=result,
                elapsed_seconds=elapsed_seconds,
                eta_seconds=eta_seconds,
            )

    def _scan_one(self, candidate: RequestCandidate, config: ScanConfig) -> ScanResult:
        started = time.perf_counter()
        try:
            if self._should_skip_state_changing(candidate, config):
                return self._with_elapsed(
                    ScanResult(
                        candidate=candidate,
                        status=ResultStatus.SKIPPED,
                        risk=RiskLevel.INFO,
                        error=(
                            "Skipped state-changing request; enable explicit replay "
                            "or mark the candidate as replay_allowed."
                        ),
                    ),
                    started,
                )

            self._validate_required_accounts(config)
            evidence = self._evidence_for_mode(candidate, config)
            return self._with_elapsed(self._result_from_evidence(candidate, evidence), started)
        except Exception as exc:
            return self._with_elapsed(
                ScanResult(
                    candidate=candidate,
                    status=ResultStatus.ERROR,
                    risk=RiskLevel.INFO,
                    error=str(exc),
                ),
                started,
            )

    def _evidence_for_mode(
        self,
        candidate: RequestCandidate,
        config: ScanConfig,
    ) -> list[ComparisonEvidence]:
        if config.mode == TestMode.HORIZONTAL:
            return [
                self._compare(
                    candidate,
                    config,
                    AccountRole.PEER_A,
                    AccountRole.PEER_B,
                )
            ]

        if config.mode == TestMode.VERTICAL:
            return [
                self._compare(
                    candidate,
                    config,
                    AccountRole.HIGH_PRIV,
                    AccountRole.LOW_PRIV,
                )
            ]

        if config.mode == TestMode.BOTH:
            return [
                self._compare(
                    candidate,
                    config,
                    AccountRole.PEER_A,
                    AccountRole.PEER_B,
                ),
                self._compare(
                    candidate,
                    config,
                    AccountRole.HIGH_PRIV,
                    AccountRole.PEER_A,
                ),
            ]

        raise ValueError(f"Unsupported scan mode: {config.mode}")

    def _compare(
        self,
        candidate: RequestCandidate,
        config: ScanConfig,
        baseline_role: AccountRole,
        replay_role: AccountRole,
    ) -> ComparisonEvidence:
        baseline_account = self._account(config, baseline_role)
        replay_account = self._account(config, replay_role)
        baseline = self.transport.request(
            candidate,
            baseline_account,
            config.timeout_seconds,
        )
        replay = self.transport.request(
            candidate,
            replay_account,
            config.timeout_seconds,
        )
        similarity = similarity_score(baseline.text, replay.text)
        summary = (
            f"{baseline_role.value} got HTTP {baseline.status_code} "
            f"({baseline.content_length} bytes); {replay_role.value} got HTTP "
            f"{replay.status_code} ({replay.content_length} bytes); "
            f"similarity={similarity:.2f}."
        )
        return ComparisonEvidence(
            baseline_role=baseline_role,
            replay_role=replay_role,
            baseline_status=baseline.status_code,
            replay_status=replay.status_code,
            similarity=similarity,
            baseline_length=baseline.content_length,
            replay_length=replay.content_length,
            summary=summary,
        )

    def _result_from_evidence(
        self,
        candidate: RequestCandidate,
        evidence: list[ComparisonEvidence],
    ) -> ScanResult:
        risk = RiskLevel.INFO
        confidence = 0.0
        for item in evidence:
            item_risk, item_confidence = classify_similarity(
                item.baseline_status,
                item.replay_status,
                item.similarity,
                candidate.url,
            )
            if _RISK_ORDER[item_risk] > _RISK_ORDER[risk]:
                risk = item_risk
            confidence = max(confidence, item_confidence)

        return ScanResult(
            candidate=candidate,
            status=ResultStatus.TESTED,
            risk=risk,
            confidence=confidence,
            evidence=evidence,
            recommendation=RECOMMENDATION,
        )

    def _account(self, config: ScanConfig, role: AccountRole) -> AccountSession:
        for account in config.accounts:
            if account.role == role and account.enabled:
                return account
        raise ValueError(f"Missing enabled account for role: {role.value}")

    def _validate_required_accounts(self, config: ScanConfig) -> None:
        enabled_roles = {account.role for account in config.accounts if account.enabled}
        for role in self._required_roles(config.mode):
            if role not in enabled_roles:
                raise ValueError(f"Missing enabled account for role: {role.value}")

    def _required_roles(self, mode: TestMode) -> tuple[AccountRole, ...]:
        if mode == TestMode.HORIZONTAL:
            return (AccountRole.PEER_A, AccountRole.PEER_B)
        if mode == TestMode.VERTICAL:
            return (AccountRole.HIGH_PRIV, AccountRole.LOW_PRIV)
        if mode == TestMode.BOTH:
            return (AccountRole.PEER_A, AccountRole.PEER_B, AccountRole.HIGH_PRIV)
        raise ValueError(f"Unsupported scan mode: {mode}")

    def _should_skip_state_changing(
        self,
        candidate: RequestCandidate,
        config: ScanConfig,
    ) -> bool:
        return (
            candidate.method.upper() in STATE_CHANGING_METHODS
            and not config.allow_state_changing_replay
            and not candidate.replay_allowed
        )

    def _with_elapsed(self, result: ScanResult, started: float) -> ScanResult:
        result.elapsed_ms = int((time.perf_counter() - started) * 1000)
        return result

    def _eta_seconds(self, elapsed_seconds: float, completed: int, total: int) -> float:
        if completed <= 0 or completed >= total:
            return 0.0
        average = elapsed_seconds / completed
        return average * (total - completed)
