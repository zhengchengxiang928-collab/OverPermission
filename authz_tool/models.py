from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


JsonDict = dict[str, Any]


class _FrozenHeaders(Mapping[str, str]):
    def __init__(self, headers: Mapping[str, str]) -> None:
        self._items = tuple(dict(headers).items())
        self._headers = dict(self._items)

    def __getitem__(self, key: str) -> str:
        return self._headers[key]

    def __iter__(self):
        return iter(self._headers)

    def __len__(self) -> int:
        return len(self._headers)

    def __deepcopy__(self, memo: dict[int, Any]) -> dict[str, str]:
        return dict(self._items)


class TestMode(str, Enum):
    __test__ = False

    HORIZONTAL = "horizontal"
    VERTICAL = "vertical"
    BOTH = "both"


class AccountRole(str, Enum):
    PEER_A = "peer_a"
    PEER_B = "peer_b"
    LOW_PRIV = "low_priv"
    HIGH_PRIV = "high_priv"


class RiskLevel(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class ResultStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    TESTED = "tested"
    SKIPPED = "skipped"
    ERROR = "error"


@dataclass(frozen=True)
class AccountSession:
    label: str
    role: AccountRole
    headers: Mapping[str, str] = field(default_factory=dict)
    enabled: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", _FrozenHeaders(self.headers))


@dataclass(frozen=True)
class RequestCandidate:
    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: str | None = None
    name: str = ""
    source: str = "manual"
    replay_allowed: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", _FrozenHeaders(self.headers))


@dataclass(frozen=True)
class ResponseRecord:
    status_code: int
    headers: Mapping[str, str]
    text: str
    elapsed_ms: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", _FrozenHeaders(self.headers))

    @property
    def content_length(self) -> int:
        return len(self.text.encode("utf-8"))


@dataclass(frozen=True)
class ComparisonEvidence:
    baseline_role: AccountRole
    replay_role: AccountRole
    baseline_status: int
    replay_status: int
    similarity: float
    baseline_length: int
    replay_length: int
    summary: str


@dataclass
class ScanResult:
    candidate: RequestCandidate
    status: ResultStatus
    risk: RiskLevel = RiskLevel.INFO
    confidence: float = 0.0
    evidence: list[ComparisonEvidence] = field(default_factory=list)
    recommendation: str = ""
    error: str = ""
    elapsed_ms: int = 0


@dataclass(frozen=True)
class ScanConfig:
    target_url: str
    mode: TestMode
    accounts: tuple[AccountSession, ...]
    timeout_seconds: float = 10.0
    allow_state_changing_replay: bool = False
    max_crawl_pages: int = 20
    crawl_delay_seconds: float = 0.5

    def __post_init__(self) -> None:
        object.__setattr__(self, "accounts", tuple(self.accounts))


@dataclass(frozen=True)
class ProgressEvent:
    completed: int
    total: int
    result: ScanResult
    elapsed_seconds: float
    eta_seconds: float


@dataclass(frozen=True)
class ReportMetadata:
    title: str
    target: str
    tester: str
    generated_at: str
    mode: TestMode
    notes: str = ""
