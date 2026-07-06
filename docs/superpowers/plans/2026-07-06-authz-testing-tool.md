# Authorization Testing Tool Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a local Streamlit Python tool for authorized horizontal and vertical authorization testing, interface discovery, progress/ETA tracking, detail review, and Excel/Word/PDF report export.

**Architecture:** The app uses a thin Streamlit UI over tested service modules. Core logic lives in `authz_tool/`: models, session parsing, importers, discovery, comparison, scanner, and reporting. Tests use injected fake HTTP transports so scanner behavior is deterministic and does not contact real targets.

**Tech Stack:** Python 3.11+, Streamlit, requests, beautifulsoup4, pandas, openpyxl, python-docx, reportlab, pytest.

---

## File Structure

- Create: `pyproject.toml` — dependency metadata and pytest configuration.
- Create: `README.md` — run instructions, safety boundary, supported inputs, report exports.
- Create: `app.py` — Streamlit UI entrypoint.
- Create: `authz_tool/__init__.py` — package marker and public version.
- Create: `authz_tool/models.py` — enums and dataclasses for accounts, requests, scan config, evidence, results, and progress events.
- Create: `authz_tool/session_utils.py` — Cookie/Header parsing, redaction, and account role requirements.
- Create: `authz_tool/importers.py` — HAR, JSON, CSV, and manual request import.
- Create: `authz_tool/comparison.py` — response normalization, similarity scoring, and risk classification.
- Create: `authz_tool/scanner.py` — authorization replay scanner and progress event generator.
- Create: `authz_tool/discovery.py` — same-origin low-speed read-only endpoint discovery.
- Create: `authz_tool/reporting.py` — Excel, Word, and PDF report creation.
- Create: `tests/test_session_utils.py` — account validation, header parsing, and redaction tests.
- Create: `tests/test_importers.py` — HAR/JSON/CSV/manual parsing tests.
- Create: `tests/test_comparison.py` — similarity and classification tests.
- Create: `tests/test_scanner.py` — progress, skip, horizontal, vertical, and combined scanner tests.
- Create: `tests/test_discovery.py` — same-origin discovery tests.
- Create: `tests/test_reporting.py` — report export smoke tests.
- Create: `tests/test_app_smoke.py` — import-level UI smoke test.

## Task 1: Project Scaffold And Dependencies

**Files:**
- Create: `pyproject.toml`
- Create: `README.md`
- Create: `authz_tool/__init__.py`
- Test: shell commands only

- [ ] **Step 1: Create packaging and test configuration**

Create `pyproject.toml` with:

```toml
[project]
name = "authz-testing-tool"
version = "0.1.0"
description = "Local Streamlit tool for authorized horizontal and vertical authorization testing."
requires-python = ">=3.11"
dependencies = [
  "streamlit>=1.36",
  "requests>=2.32",
  "beautifulsoup4>=4.12",
  "pandas>=2.2",
  "openpyxl>=3.1",
  "python-docx>=1.1",
  "reportlab>=4.2",
]

[project.optional-dependencies]
dev = [
  "pytest>=8.2",
]

[tool.pytest.ini_options]
testpaths = ["tests"]
pythonpath = ["."]
addopts = "-q"
```

- [ ] **Step 2: Create package marker**

Create `authz_tool/__init__.py` with:

```python
"""Authorized authorization testing tool package."""

__version__ = "0.1.0"
```

- [ ] **Step 3: Create user README**

Create `README.md` with:

```markdown
# 自动化越权渗透测试工具

本工具是本地运行的 Streamlit Web UI，用于授权场景下的水平越权和垂直越权低风险验证。

## 安全边界

- 仅用于已授权的测试目标。
- 默认优先导入 HAR、JSON、CSV 或手工接口清单。
- 可选爬取只做同域、低速、只读发现。
- 默认跳过 `POST`、`PUT`、`PATCH`、`DELETE` 等可能改变状态的请求。
- 报告和界面会隐藏 Cookie、Authorization、Set-Cookie 等敏感值。

## 运行

```powershell
python -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
pip install -e ".[dev]"
streamlit run app.py
```

## 测试

```powershell
pytest
```
```

- [ ] **Step 4: Verify scaffold metadata**

Run: `python -m pip install -e ".[dev]"`

Expected: dependencies install successfully.

- [ ] **Step 5: Run empty test suite**

Run: `pytest`

Expected: no tests collected or all collected tests pass.

- [ ] **Step 6: Commit scaffold**

```powershell
git add pyproject.toml README.md authz_tool/__init__.py
git commit -m "chore: scaffold authz testing tool"
```

## Task 2: Models, Account Requirements, And Redaction

**Files:**
- Create: `authz_tool/models.py`
- Create: `authz_tool/session_utils.py`
- Create: `tests/test_session_utils.py`

- [ ] **Step 1: Write failing tests for account requirements and redaction**

Create `tests/test_session_utils.py` with:

```python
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
```

- [ ] **Step 2: Run tests to verify RED**

Run: `pytest tests/test_session_utils.py -q`

Expected: FAIL because `authz_tool.models` and `authz_tool.session_utils` do not exist.

- [ ] **Step 3: Implement models**

Create `authz_tool/models.py` with:

```python
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class TestMode(str, Enum):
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
    headers: dict[str, str] = field(default_factory=dict)
    enabled: bool = True


@dataclass(frozen=True)
class RequestCandidate:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    name: str = ""
    source: str = "manual"
    replay_allowed: bool = False


@dataclass(frozen=True)
class ResponseRecord:
    status_code: int
    headers: dict[str, str]
    text: str
    elapsed_ms: int = 0

    @property
    def content_length(self) -> int:
        return len(self.text.encode("utf-8", errors="ignore"))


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
    accounts: list[AccountSession]
    timeout_seconds: float = 10.0
    allow_state_changing_replay: bool = False
    max_crawl_pages: int = 20
    crawl_delay_seconds: float = 0.5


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


JsonDict = dict[str, Any]
```

- [ ] **Step 4: Implement session utilities**

Create `authz_tool/session_utils.py` with:

```python
from __future__ import annotations

from authz_tool.models import AccountRole, AccountSession, TestMode

SENSITIVE_HEADER_NAMES = {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}


def parse_header_lines(raw: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line_number, line in enumerate(raw.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if ":" not in stripped:
            raise ValueError(f"Invalid header line {line_number}: {line}")
        name, value = stripped.split(":", 1)
        clean_name = name.strip()
        clean_value = value.strip()
        if not clean_name:
            raise ValueError(f"Invalid header line {line_number}: {line}")
        headers[clean_name] = clean_value
    return headers


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        name: "<redacted>" if name.lower() in SENSITIVE_HEADER_NAMES else value
        for name, value in headers.items()
    }


def missing_required_roles(mode: TestMode, accounts: list[AccountSession]) -> list[AccountRole]:
    enabled_roles = {account.role for account in accounts if account.enabled}
    if mode == TestMode.HORIZONTAL:
        required = [AccountRole.PEER_A, AccountRole.PEER_B]
    elif mode == TestMode.VERTICAL:
        required = [AccountRole.LOW_PRIV, AccountRole.HIGH_PRIV]
    else:
        required = [AccountRole.PEER_A, AccountRole.PEER_B, AccountRole.HIGH_PRIV]
    return [role for role in required if role not in enabled_roles]


def role_label(role: AccountRole, mode: TestMode) -> str:
    if mode == TestMode.BOTH and role == AccountRole.PEER_A:
        return "low_peer_a"
    if mode == TestMode.BOTH and role == AccountRole.PEER_B:
        return "low_peer_b"
    return role.value
```

- [ ] **Step 5: Run tests to verify GREEN**

Run: `pytest tests/test_session_utils.py -q`

Expected: PASS.

- [ ] **Step 6: Commit models and session utilities**

```powershell
git add authz_tool/models.py authz_tool/session_utils.py tests/test_session_utils.py
git commit -m "feat: add account models and redaction"
```

## Task 3: Interface Importers

**Files:**
- Create: `authz_tool/importers.py`
- Create: `tests/test_importers.py`

- [ ] **Step 1: Write failing importer tests**

Create `tests/test_importers.py` with:

```python
import json

from authz_tool.importers import import_csv, import_har, import_json, import_manual


def test_import_manual_defaults_to_get():
    candidates = import_manual("https://example.test/api/user/1\nPOST https://example.test/api/search")
    assert [(c.method, c.url, c.source) for c in candidates] == [
        ("GET", "https://example.test/api/user/1", "manual"),
        ("POST", "https://example.test/api/search", "manual"),
    ]


def test_import_json_accepts_request_objects():
    raw = json.dumps([
        {"method": "GET", "url": "https://example.test/api/me", "headers": {"Accept": "application/json"}},
        {"url": "https://example.test/api/orders"},
    ])
    candidates = import_json(raw)
    assert candidates[0].method == "GET"
    assert candidates[0].headers["Accept"] == "application/json"
    assert candidates[1].method == "GET"


def test_import_csv_reads_optional_replay_allowed():
    raw = "method,url,name,source,replay_allowed\nGET,https://example.test/api/me,Me,burp,false\nPOST,https://example.test/api/search,Search,burp,true\n"
    candidates = import_csv(raw)
    assert candidates[0].name == "Me"
    assert candidates[0].replay_allowed is False
    assert candidates[1].replay_allowed is True


def test_import_har_filters_to_same_origin():
    raw = json.dumps({
        "log": {
            "entries": [
                {"request": {"method": "GET", "url": "https://example.test/api/me", "headers": []}},
                {"request": {"method": "GET", "url": "https://other.test/api/me", "headers": []}},
            ]
        }
    })
    candidates = import_har(raw, base_url="https://example.test")
    assert [c.url for c in candidates] == ["https://example.test/api/me"]
```

- [ ] **Step 2: Run tests to verify RED**

Run: `pytest tests/test_importers.py -q`

Expected: FAIL because `authz_tool.importers` does not exist.

- [ ] **Step 3: Implement importers**

Create `authz_tool/importers.py` with:

```python
from __future__ import annotations

import csv
import io
import json
from urllib.parse import urlparse

from authz_tool.models import RequestCandidate


def _same_origin(url: str, base_url: str | None) -> bool:
    if not base_url:
        return True
    parsed = urlparse(url)
    base = urlparse(base_url)
    return parsed.scheme in {"http", "https"} and parsed.netloc == base.netloc


def import_manual(raw: str) -> list[RequestCandidate]:
    candidates: list[RequestCandidate] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(maxsplit=1)
        if len(parts) == 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            method, url = parts[0].upper(), parts[1].strip()
        else:
            method, url = "GET", stripped
        candidates.append(RequestCandidate(method=method, url=url, source="manual"))
    return candidates


def import_json(raw: str) -> list[RequestCandidate]:
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("JSON import expects a list of request objects")
    candidates: list[RequestCandidate] = []
    for item in data:
        if not isinstance(item, dict) or "url" not in item:
            raise ValueError("Each JSON request object must contain a url")
        candidates.append(
            RequestCandidate(
                method=str(item.get("method", "GET")).upper(),
                url=str(item["url"]),
                headers={str(k): str(v) for k, v in dict(item.get("headers", {})).items()},
                body=item.get("body"),
                name=str(item.get("name", "")),
                source=str(item.get("source", "json")),
                replay_allowed=bool(item.get("replay_allowed", False)),
            )
        )
    return candidates


def import_csv(raw: str) -> list[RequestCandidate]:
    reader = csv.DictReader(io.StringIO(raw))
    candidates: list[RequestCandidate] = []
    for row in reader:
        url = (row.get("url") or "").strip()
        if not url:
            continue
        replay_value = (row.get("replay_allowed") or "false").strip().lower()
        candidates.append(
            RequestCandidate(
                method=(row.get("method") or "GET").strip().upper(),
                url=url,
                name=(row.get("name") or "").strip(),
                source=(row.get("source") or "csv").strip(),
                replay_allowed=replay_value in {"1", "true", "yes", "y"},
            )
        )
    return candidates


def import_har(raw: str, base_url: str | None = None) -> list[RequestCandidate]:
    data = json.loads(raw)
    entries = data.get("log", {}).get("entries", [])
    candidates: list[RequestCandidate] = []
    for entry in entries:
        request = entry.get("request", {})
        url = str(request.get("url", ""))
        if not url or not _same_origin(url, base_url):
            continue
        headers = {
            str(header.get("name")): str(header.get("value", ""))
            for header in request.get("headers", [])
            if header.get("name")
        }
        candidates.append(
            RequestCandidate(
                method=str(request.get("method", "GET")).upper(),
                url=url,
                headers=headers,
                body=request.get("postData", {}).get("text"),
                source="har",
                replay_allowed=False,
            )
        )
    return candidates
```

- [ ] **Step 4: Run importer tests**

Run: `pytest tests/test_importers.py -q`

Expected: PASS.

- [ ] **Step 5: Commit importers**

```powershell
git add authz_tool/importers.py tests/test_importers.py
git commit -m "feat: add interface importers"
```

## Task 4: Response Comparison And Risk Classification

**Files:**
- Create: `authz_tool/comparison.py`
- Create: `tests/test_comparison.py`

- [ ] **Step 1: Write failing comparison tests**

Create `tests/test_comparison.py` with:

```python
from authz_tool.comparison import classify_similarity, similarity_score
from authz_tool.models import RiskLevel


def test_similarity_score_is_high_for_equivalent_json():
    left = '{"id":1,"name":"alice","updated":"2026-07-06T01:02:03"}'
    right = '{"name":"alice","id":1,"updated":"2026-07-06T04:05:06"}'
    assert similarity_score(left, right) >= 0.8


def test_similarity_score_is_low_for_denied_response():
    assert similarity_score('{"id":1,"name":"alice"}', '{"error":"forbidden"}') < 0.5


def test_classify_high_when_replay_success_is_strongly_similar_for_object_endpoint():
    risk, confidence = classify_similarity(200, 200, 0.91, "/api/users/123")
    assert risk == RiskLevel.HIGH
    assert confidence >= 0.85


def test_classify_info_when_replay_is_denied():
    risk, confidence = classify_similarity(200, 403, 0.9, "/api/admin/users")
    assert risk == RiskLevel.INFO
    assert confidence == 0.0
```

- [ ] **Step 2: Run tests to verify RED**

Run: `pytest tests/test_comparison.py -q`

Expected: FAIL because `authz_tool.comparison` does not exist.

- [ ] **Step 3: Implement comparison helpers**

Create `authz_tool/comparison.py` with:

```python
from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse

from authz_tool.models import RiskLevel

VOLATILE_KEYS = {"updated", "updated_at", "created", "created_at", "timestamp", "time", "date"}
SUCCESS_CODES = {200, 201, 202, 203, 204, 206}


def _strip_volatile(value):
    if isinstance(value, dict):
        return {k: _strip_volatile(v) for k, v in sorted(value.items()) if k.lower() not in VOLATILE_KEYS}
    if isinstance(value, list):
        return [_strip_volatile(item) for item in value]
    return value


def normalize_body(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    try:
        return json.dumps(_strip_volatile(json.loads(stripped)), sort_keys=True, ensure_ascii=False)
    except json.JSONDecodeError:
        without_numbers = re.sub(r"\b\d{10,}\b", "<number>", stripped)
        return re.sub(r"\s+", " ", without_numbers)


def similarity_score(left: str, right: str) -> float:
    normalized_left = normalize_body(left)
    normalized_right = normalize_body(right)
    if not normalized_left and not normalized_right:
        return 1.0
    return SequenceMatcher(None, normalized_left, normalized_right).ratio()


def _looks_object_specific(url: str) -> bool:
    path = urlparse(url).path
    return bool(re.search(r"/\d+(?:/|$)", path) or re.search(r"[?&](id|userId|uid|orderId|accountId)=", url, re.I))


def classify_similarity(baseline_status: int, replay_status: int, similarity: float, url: str) -> tuple[RiskLevel, float]:
    if replay_status not in SUCCESS_CODES:
        return RiskLevel.INFO, 0.0
    object_specific = _looks_object_specific(url)
    if baseline_status in SUCCESS_CODES and similarity >= 0.85 and object_specific:
        return RiskLevel.HIGH, min(1.0, similarity)
    if baseline_status in SUCCESS_CODES and similarity >= 0.70:
        return RiskLevel.MEDIUM, similarity
    if baseline_status in SUCCESS_CODES and similarity >= 0.50:
        return RiskLevel.LOW, similarity
    return RiskLevel.INFO, similarity
```

- [ ] **Step 4: Run comparison tests**

Run: `pytest tests/test_comparison.py -q`

Expected: PASS.

- [ ] **Step 5: Commit comparison module**

```powershell
git add authz_tool/comparison.py tests/test_comparison.py
git commit -m "feat: add response comparison"
```

## Task 5: Scanner With Progress Events

**Files:**
- Create: `authz_tool/scanner.py`
- Create: `tests/test_scanner.py`

- [ ] **Step 1: Write failing scanner tests**

Create `tests/test_scanner.py` with:

```python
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
```

- [ ] **Step 2: Run tests to verify RED**

Run: `pytest tests/test_scanner.py -q`

Expected: FAIL because `authz_tool.scanner` does not exist.

- [ ] **Step 3: Implement scanner**

Create `authz_tool/scanner.py` with:

```python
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


class Transport(Protocol):
    def request(self, candidate: RequestCandidate, account: AccountSession, timeout_seconds: float) -> ResponseRecord:
        ...


class RequestsTransport:
    def request(self, candidate: RequestCandidate, account: AccountSession, timeout_seconds: float) -> ResponseRecord:
        started = time.perf_counter()
        headers = {**candidate.headers, **account.headers}
        response = requests.request(
            candidate.method,
            candidate.url,
            headers=headers,
            data=candidate.body,
            timeout=timeout_seconds,
            allow_redirects=True,
        )
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return ResponseRecord(
            status_code=response.status_code,
            headers=dict(response.headers),
            text=response.text,
            elapsed_ms=elapsed_ms,
        )


class Scanner:
    def __init__(self, transport: Transport | None = None) -> None:
        self.transport = transport or RequestsTransport()

    def scan(self, candidates: Iterable[RequestCandidate], config: ScanConfig) -> Iterable[ProgressEvent]:
        candidate_list = list(candidates)
        total = len(candidate_list)
        started = time.perf_counter()
        for index, candidate in enumerate(candidate_list, start=1):
            result = self._scan_one(candidate, config)
            elapsed = time.perf_counter() - started
            average = elapsed / index if index else 0.0
            eta = max(0.0, average * (total - index))
            yield ProgressEvent(index, total, result, elapsed, eta)

    def _scan_one(self, candidate: RequestCandidate, config: ScanConfig) -> ScanResult:
        method = candidate.method.upper()
        if method in STATE_CHANGING_METHODS and not (config.allow_state_changing_replay or candidate.replay_allowed):
            return ScanResult(
                candidate=candidate,
                status=ResultStatus.SKIPPED,
                risk=RiskLevel.INFO,
                error=f"Skipped state-changing method {method}; enable explicit replay to test it.",
            )
        try:
            evidence: list[ComparisonEvidence] = []
            if config.mode in {TestMode.HORIZONTAL, TestMode.BOTH}:
                evidence.append(self._compare(candidate, config, AccountRole.PEER_A, AccountRole.PEER_B))
            if config.mode == TestMode.VERTICAL:
                evidence.append(self._compare(candidate, config, AccountRole.HIGH_PRIV, AccountRole.LOW_PRIV))
            if config.mode == TestMode.BOTH:
                evidence.append(self._compare(candidate, config, AccountRole.HIGH_PRIV, AccountRole.PEER_A))
            return self._result_from_evidence(candidate, evidence)
        except Exception as exc:
            return ScanResult(candidate=candidate, status=ResultStatus.ERROR, error=str(exc), risk=RiskLevel.INFO)

    def _account(self, config: ScanConfig, role: AccountRole) -> AccountSession:
        for account in config.accounts:
            if account.role == role and account.enabled:
                return account
        raise ValueError(f"Missing account role: {role.value}")

    def _compare(
        self,
        candidate: RequestCandidate,
        config: ScanConfig,
        baseline_role: AccountRole,
        replay_role: AccountRole,
    ) -> ComparisonEvidence:
        baseline = self.transport.request(candidate, self._account(config, baseline_role), config.timeout_seconds)
        replay = self.transport.request(candidate, self._account(config, replay_role), config.timeout_seconds)
        score = similarity_score(baseline.text, replay.text)
        return ComparisonEvidence(
            baseline_role=baseline_role,
            replay_role=replay_role,
            baseline_status=baseline.status_code,
            replay_status=replay.status_code,
            similarity=score,
            baseline_length=baseline.content_length,
            replay_length=replay.content_length,
            summary=f"{baseline_role.value} {baseline.status_code} vs {replay_role.value} {replay.status_code}, similarity {score:.2f}",
        )

    def _result_from_evidence(self, candidate: RequestCandidate, evidence: list[ComparisonEvidence]) -> ScanResult:
        best_risk = RiskLevel.INFO
        best_confidence = 0.0
        order = {RiskLevel.INFO: 0, RiskLevel.LOW: 1, RiskLevel.MEDIUM: 2, RiskLevel.HIGH: 3}
        for item in evidence:
            risk, confidence = classify_similarity(item.baseline_status, item.replay_status, item.similarity, candidate.url)
            if order[risk] > order[best_risk] or confidence > best_confidence:
                best_risk = risk
                best_confidence = confidence
        recommendation = "Review server-side authorization checks for this endpoint and verify object ownership or role checks."
        return ScanResult(
            candidate=candidate,
            status=ResultStatus.TESTED,
            risk=best_risk,
            confidence=best_confidence,
            evidence=evidence,
            recommendation=recommendation,
        )
```

- [ ] **Step 4: Run scanner tests**

Run: `pytest tests/test_scanner.py -q`

Expected: PASS.

- [ ] **Step 5: Run current test suite**

Run: `pytest`

Expected: PASS.

- [ ] **Step 6: Commit scanner**

```powershell
git add authz_tool/scanner.py tests/test_scanner.py
git commit -m "feat: add authorization scanner"
```

## Task 6: Same-Origin Read-Only Discovery

**Files:**
- Create: `authz_tool/discovery.py`
- Create: `tests/test_discovery.py`

- [ ] **Step 1: Write failing discovery tests**

Create `tests/test_discovery.py` with:

```python
from authz_tool.discovery import discover_from_html, discover_from_url


def test_discover_from_html_extracts_same_origin_links_and_api_strings():
    html = '''
    <a href="/api/users/123">user</a>
    <a href="https://other.test/api/skip">skip</a>
    <script>fetch("/api/orders/456"); const path = "/admin/users";</script>
    '''
    candidates = discover_from_html("https://example.test/home", html)
    assert sorted(c.url for c in candidates) == [
        "https://example.test/admin/users",
        "https://example.test/api/orders/456",
        "https://example.test/api/users/123",
    ]
    assert all(c.method == "GET" for c in candidates)


def test_discover_from_url_uses_fetcher_and_stays_same_origin():
    pages = {
        "https://example.test/home": '<a href="/api/users/123">user</a><a href="https://other.test/api/skip">skip</a>',
        "https://example.test/api/users/123": '{"id":123}',
    }

    def fetcher(url, headers, timeout_seconds):
        return pages[url]

    candidates = discover_from_url(
        "https://example.test/home",
        headers={"Cookie": "sid=abc"},
        max_pages=3,
        delay_seconds=0.0,
        fetcher=fetcher,
    )
    assert [candidate.url for candidate in candidates] == ["https://example.test/api/users/123"]
```

- [ ] **Step 2: Run tests to verify RED**

Run: `pytest tests/test_discovery.py -q`

Expected: FAIL because `authz_tool.discovery` does not exist.

- [ ] **Step 3: Implement HTML discovery helper**

Create `authz_tool/discovery.py` with:

```python
from __future__ import annotations

import re
import time
from collections import deque
from collections.abc import Callable
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from authz_tool.models import RequestCandidate

FetchHtml = Callable[[str, dict[str, str], float], str]


def _same_origin(url: str, base_url: str) -> bool:
    parsed = urlparse(url)
    base = urlparse(base_url)
    return parsed.scheme in {"http", "https"} and parsed.netloc == base.netloc


def discover_from_html(base_url: str, html: str) -> list[RequestCandidate]:
    soup = BeautifulSoup(html, "html.parser")
    urls: set[str] = set()
    for tag in soup.find_all(["a", "link", "script"]):
        value = tag.get("href") or tag.get("src")
        if value:
            absolute = urljoin(base_url, value)
            if _same_origin(absolute, base_url):
                urls.add(absolute)
    for match in re.findall(r'["\']((?:/api|/admin|/v\d+/)[^"\']+)["\']', html):
        absolute = urljoin(base_url, match)
        if _same_origin(absolute, base_url):
            urls.add(absolute)
    return [RequestCandidate(method="GET", url=url, source="crawl") for url in sorted(urls)]


def _requests_fetcher(url: str, headers: dict[str, str], timeout_seconds: float) -> str:
    response = requests.get(url, headers=headers, timeout=timeout_seconds)
    response.raise_for_status()
    return response.text


def discover_from_url(
    start_url: str,
    headers: dict[str, str] | None = None,
    max_pages: int = 20,
    delay_seconds: float = 0.5,
    timeout_seconds: float = 10.0,
    fetcher: FetchHtml | None = None,
) -> list[RequestCandidate]:
    fetch = fetcher or _requests_fetcher
    request_headers = headers or {}
    queue: deque[str] = deque([start_url])
    visited: set[str] = set()
    discovered: dict[str, RequestCandidate] = {}
    while queue and len(visited) < max_pages:
        current = queue.popleft()
        if current in visited or not _same_origin(current, start_url):
            continue
        visited.add(current)
        html = fetch(current, request_headers, timeout_seconds)
        for candidate in discover_from_html(current, html):
            discovered[candidate.url] = candidate
            if candidate.url not in visited and len(visited) + len(queue) < max_pages:
                queue.append(candidate.url)
        if delay_seconds > 0:
            time.sleep(delay_seconds)
    return list(discovered.values())
```

- [ ] **Step 4: Run discovery tests**

Run: `pytest tests/test_discovery.py -q`

Expected: PASS.

- [ ] **Step 5: Commit discovery helper**

```powershell
git add authz_tool/discovery.py tests/test_discovery.py
git commit -m "feat: add same-origin discovery"
```

## Task 7: Report Export

**Files:**
- Create: `authz_tool/reporting.py`
- Create: `tests/test_reporting.py`

- [ ] **Step 1: Write failing report smoke tests**

Create `tests/test_reporting.py` with:

```python
from authz_tool.models import (
    ReportMetadata,
    RequestCandidate,
    ResultStatus,
    RiskLevel,
    ScanResult,
    TestMode,
)
from authz_tool.reporting import build_excel_report, build_pdf_report, build_word_report


def sample_result():
    return ScanResult(
        candidate=RequestCandidate(method="GET", url="https://example.test/api/users/123"),
        status=ResultStatus.TESTED,
        risk=RiskLevel.HIGH,
        confidence=0.95,
        recommendation="Verify object ownership checks.",
    )


def metadata():
    return ReportMetadata(
        title="Authorization Test Report",
        target="https://example.test",
        tester="tester",
        generated_at="2026-07-06 15:30",
        mode=TestMode.BOTH,
    )


def test_build_excel_report_returns_xlsx_bytes():
    data = build_excel_report([sample_result()], metadata())
    assert data[:2] == b"PK"


def test_build_word_report_returns_docx_bytes():
    data = build_word_report([sample_result()], metadata())
    assert data[:2] == b"PK"


def test_build_pdf_report_returns_pdf_bytes():
    data = build_pdf_report([sample_result()], metadata())
    assert data.startswith(b"%PDF")
```

- [ ] **Step 2: Run tests to verify RED**

Run: `pytest tests/test_reporting.py -q`

Expected: FAIL because `authz_tool.reporting` does not exist.

- [ ] **Step 3: Implement report builders**

Create `authz_tool/reporting.py` with:

```python
from __future__ import annotations

import io

import pandas as pd
from docx import Document
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table
from reportlab.lib.styles import getSampleStyleSheet

from authz_tool.models import ReportMetadata, ScanResult


def _rows(results: list[ScanResult]) -> list[dict[str, object]]:
    return [
        {
            "method": result.candidate.method,
            "url": result.candidate.url,
            "status": result.status.value,
            "risk": result.risk.value,
            "confidence": round(result.confidence, 2),
            "recommendation": result.recommendation,
            "error": result.error,
        }
        for result in results
    ]


def build_excel_report(results: list[ScanResult], metadata: ReportMetadata) -> bytes:
    output = io.BytesIO()
    rows = _rows(results)
    summary = pd.DataFrame(
        [
            {"item": "title", "value": metadata.title},
            {"item": "target", "value": metadata.target},
            {"item": "tester", "value": metadata.tester},
            {"item": "generated_at", "value": metadata.generated_at},
            {"item": "mode", "value": metadata.mode.value},
            {"item": "total_results", "value": len(results)},
        ]
    )
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        summary.to_excel(writer, sheet_name="Summary", index=False)
        pd.DataFrame(rows).to_excel(writer, sheet_name="Results", index=False)
        pd.DataFrame([row for row in rows if row["risk"] in {"High", "Medium"}]).to_excel(writer, sheet_name="Findings", index=False)
    return output.getvalue()


def build_word_report(results: list[ScanResult], metadata: ReportMetadata) -> bytes:
    document = Document()
    document.add_heading(metadata.title, level=0)
    document.add_heading("Test Overview", level=1)
    document.add_paragraph(f"Target: {metadata.target}")
    document.add_paragraph(f"Tester: {metadata.tester}")
    document.add_paragraph(f"Generated At: {metadata.generated_at}")
    document.add_paragraph(f"Mode: {metadata.mode.value}")
    document.add_heading("Findings", level=1)
    table = document.add_table(rows=1, cols=5)
    headers = table.rows[0].cells
    for index, label in enumerate(["Method", "URL", "Status", "Risk", "Confidence"]):
        headers[index].text = label
    for result in results:
        row = table.add_row().cells
        row[0].text = result.candidate.method
        row[1].text = result.candidate.url
        row[2].text = result.status.value
        row[3].text = result.risk.value
        row[4].text = f"{result.confidence:.2f}"
    document.add_heading("Recommendations", level=1)
    for result in results:
        document.add_paragraph(f"{result.candidate.url}: {result.recommendation or result.error}")
    output = io.BytesIO()
    document.save(output)
    return output.getvalue()


def build_pdf_report(results: list[ScanResult], metadata: ReportMetadata) -> bytes:
    output = io.BytesIO()
    styles = getSampleStyleSheet()
    story = [
        Paragraph(metadata.title, styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"Target: {metadata.target}", styles["Normal"]),
        Paragraph(f"Tester: {metadata.tester}", styles["Normal"]),
        Paragraph(f"Generated At: {metadata.generated_at}", styles["Normal"]),
        Paragraph(f"Mode: {metadata.mode.value}", styles["Normal"]),
        Spacer(1, 12),
        Paragraph("Findings", styles["Heading1"]),
    ]
    data = [["Method", "URL", "Status", "Risk", "Confidence"]]
    for result in results:
        data.append([result.candidate.method, result.candidate.url, result.status.value, result.risk.value, f"{result.confidence:.2f}"])
    story.append(Table(data, repeatRows=1))
    SimpleDocTemplate(output, pagesize=A4).build(story)
    return output.getvalue()
```

- [ ] **Step 4: Run report tests**

Run: `pytest tests/test_reporting.py -q`

Expected: PASS.

- [ ] **Step 5: Commit reporting**

```powershell
git add authz_tool/reporting.py tests/test_reporting.py
git commit -m "feat: add report exports"
```

## Task 8: Streamlit UI

**Files:**
- Create: `app.py`
- Create: `tests/test_app_smoke.py`

- [ ] **Step 1: Write failing app smoke test**

Create `tests/test_app_smoke.py` with:

```python
import importlib


def test_app_module_imports_without_running_scan():
    module = importlib.import_module("app")
    assert hasattr(module, "main")
```

- [ ] **Step 2: Run app smoke test to verify RED**

Run: `pytest tests/test_app_smoke.py -q`

Expected: FAIL because `app.py` does not exist.

- [ ] **Step 3: Implement Streamlit app**

Create `app.py` with:

```python
from __future__ import annotations

from datetime import datetime

import streamlit as st

from authz_tool.discovery import discover_from_url
from authz_tool.importers import import_csv, import_har, import_json, import_manual
from authz_tool.models import AccountRole, AccountSession, ReportMetadata, ScanConfig, TestMode
from authz_tool.reporting import build_excel_report, build_pdf_report, build_word_report
from authz_tool.scanner import Scanner
from authz_tool.session_utils import missing_required_roles, parse_header_lines, role_label


def _mode_from_label(label: str) -> TestMode:
    return {
        "水平越权": TestMode.HORIZONTAL,
        "垂直越权": TestMode.VERTICAL,
        "同时测试": TestMode.BOTH,
    }[label]


def _roles_for_mode(mode: TestMode) -> list[AccountRole]:
    if mode == TestMode.HORIZONTAL:
        return [AccountRole.PEER_A, AccountRole.PEER_B]
    if mode == TestMode.VERTICAL:
        return [AccountRole.LOW_PRIV, AccountRole.HIGH_PRIV]
    return [AccountRole.PEER_A, AccountRole.PEER_B, AccountRole.HIGH_PRIV]


def _parse_accounts(mode: TestMode) -> list[AccountSession]:
    accounts: list[AccountSession] = []
    for role in _roles_for_mode(mode):
        label = role_label(role, mode)
        raw = st.session_state.get(f"headers_{role.value}", "")
        if raw.strip():
            accounts.append(AccountSession(label=label, role=role, headers=parse_header_lines(raw)))
    return accounts


def _load_candidates(target_url: str, run_discovery: bool, accounts: list[AccountSession]):
    candidates = []
    manual = st.session_state.get("manual_requests", "")
    if manual.strip():
        candidates.extend(import_manual(manual))
    uploaded = st.session_state.get("uploaded_interfaces")
    if uploaded:
        raw = uploaded.getvalue().decode("utf-8", errors="ignore")
        name = uploaded.name.lower()
        if name.endswith(".har"):
            candidates.extend(import_har(raw, target_url))
        elif name.endswith(".json"):
            candidates.extend(import_json(raw))
        elif name.endswith(".csv"):
            candidates.extend(import_csv(raw))
        else:
            st.warning("仅支持 HAR、JSON、CSV 文件。")
    if run_discovery and target_url:
        headers = accounts[0].headers if accounts else {}
        candidates.extend(discover_from_url(target_url, headers=headers, max_pages=20, delay_seconds=0.5))
    return candidates


def main() -> None:
    st.set_page_config(page_title="自动化越权渗透测试工具", layout="wide")
    st.title("自动化越权渗透测试工具")
    st.info("仅用于已授权目标。默认跳过可能改变状态的请求，并隐藏报告中的敏感会话信息。")

    with st.sidebar:
        target_url = st.text_input("登录页面或目标 Base URL", help="示例：https://example.test")
        mode = _mode_from_label(st.radio("测试类型", ["水平越权", "垂直越权", "同时测试"]))
        allow_state = st.checkbox("允许重放导入的状态变更请求", value=False)
        run_discovery = st.checkbox("启用同域低速只读发现", value=False)
        st.subheader("账号 Cookie / Header")
        for role in _roles_for_mode(mode):
            st.text_area(f"{role_label(role, mode)} Headers", key=f"headers_{role.value}", height=110)

    st.subheader("接口来源")
    st.file_uploader("导入 HAR / JSON / CSV", key="uploaded_interfaces", type=["har", "json", "csv"])
    st.text_area("手工接口清单，每行一个 URL 或 METHOD URL", key="manual_requests", height=140)

    if "scan_results" not in st.session_state:
        st.session_state.scan_results = []

    if st.button("开始测试", type="primary"):
        accounts = _parse_accounts(mode)
        missing = missing_required_roles(mode, accounts)
        candidates = _load_candidates(target_url, run_discovery, accounts)
        if not target_url.startswith(("http://", "https://")):
            st.error("目标地址必须以 http:// 或 https:// 开头。")
        elif missing:
            st.error("缺少账号角色：" + ", ".join(role_label(role, mode) for role in missing))
        elif not candidates:
            st.error("请至少导入或输入一个接口。")
        else:
            progress = st.progress(0)
            status_box = st.empty()
            results = []
            scanner = Scanner()
            config = ScanConfig(target_url=target_url, mode=mode, accounts=accounts, allow_state_changing_replay=allow_state)
            for event in scanner.scan(candidates, config):
                results.append(event.result)
                progress.progress(event.completed / event.total)
                status_box.write(f"进度：{event.completed}/{event.total}，预计剩余：{event.eta_seconds:.1f}s")
            st.session_state.scan_results = results

    results = st.session_state.scan_results
    if results:
        st.subheader("接口测试结果")
        table_rows = [
            {
                "index": index,
                "method": result.candidate.method,
                "url": result.candidate.url,
                "status": result.status.value,
                "risk": result.risk.value,
                "confidence": round(result.confidence, 2),
            }
            for index, result in enumerate(results)
        ]
        st.dataframe(table_rows, use_container_width=True)
        selected = st.number_input("查看详情 index", min_value=0, max_value=len(results) - 1, value=0)
        result = results[int(selected)]
        st.subheader("详情")
        st.json(
            {
                "method": result.candidate.method,
                "url": result.candidate.url,
                "status": result.status.value,
                "risk": result.risk.value,
                "confidence": result.confidence,
                "evidence": [e.__dict__ for e in result.evidence],
                "recommendation": result.recommendation,
                "error": result.error,
            }
        )
        metadata = ReportMetadata(
            title="Authorization Test Report",
            target=target_url or "target",
            tester="tester",
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            mode=mode,
        )
        st.download_button("导出 Excel", build_excel_report(results, metadata), file_name="authz-report.xlsx")
        st.download_button("导出 Word", build_word_report(results, metadata), file_name="authz-report.docx")
        st.download_button("导出 PDF", build_pdf_report(results, metadata), file_name="authz-report.pdf")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run app smoke test**

Run: `pytest tests/test_app_smoke.py -q`

Expected: PASS.

- [ ] **Step 5: Start Streamlit manually**

Run: `streamlit run app.py --server.headless true`

Expected: Streamlit starts and prints a local URL.

- [ ] **Step 6: Commit Streamlit UI**

```powershell
git add app.py tests/test_app_smoke.py
git commit -m "feat: add streamlit interface"
```

## Task 9: Integration Verification And Final Polish

**Files:**
- Modify: `README.md`
- Modify only if tests reveal a concrete issue: files created in earlier tasks

- [ ] **Step 1: Run complete test suite**

Run: `pytest`

Expected: PASS.

- [ ] **Step 2: Verify required files exist**

Run: `python -c "import pathlib; required=['app.py','authz_tool/models.py','authz_tool/session_utils.py','authz_tool/importers.py','authz_tool/comparison.py','authz_tool/scanner.py','authz_tool/discovery.py','authz_tool/reporting.py']; missing=[p for p in required if not pathlib.Path(p).exists()]; assert not missing, missing; print('all required files exist')"`

Expected: prints `all required files exist`.

- [ ] **Step 3: Verify report builders create non-empty artifacts**

Run: `pytest tests/test_reporting.py -q`

Expected: PASS.

- [ ] **Step 4: Verify Streamlit entrypoint imports**

Run: `python -c "import app; print(app.main.__name__)"`

Expected: prints `main`.

- [ ] **Step 5: Update README with first-run workflow**

Append this section to `README.md`:

```markdown
## 第一版使用流程

1. 输入授权测试目标的登录页或 Base URL。
2. 选择水平越权、垂直越权或同时测试。
3. 按界面提示填入测试账号的 Cookie/Header。
4. 导入 HAR、JSON、CSV，或手工输入接口清单。
5. 点击“开始测试”并查看进度、预计剩余时间和接口结果。
6. 选择结果 index 查看详情。
7. 导出 Excel、Word 或 PDF 报告。
```

- [ ] **Step 6: Run final verification**

Run: `pytest`

Expected: PASS.

- [ ] **Step 7: Commit final polish**

```powershell
git add README.md
git commit -m "docs: add usage workflow"
```

## Plan Self-Review

- Spec coverage: Tasks cover Streamlit UI, horizontal/vertical/combined modes, target URL input, account role validation, imported interfaces, optional discovery helper, progress events, detail review, and Excel/Word/PDF reports.
- Safety coverage: Scanner skips state-changing methods by default, report/UI helpers redact sensitive headers, discovery stays same-origin.
- Type consistency: `AccountRole`, `TestMode`, `RequestCandidate`, `ScanConfig`, `ScanResult`, `ProgressEvent`, and `ReportMetadata` names are consistent across tasks.
- Test coverage: Tests are defined for account validation, parsing/redaction, importers, response comparison, scanner decisions, discovery, reporting, and app import.
