from __future__ import annotations

import base64
from io import BytesIO
import re
import zlib
from zipfile import ZipFile

from authz_tool.models import (
    AccountRole,
    ComparisonEvidence,
    ReportMetadata,
    RequestCandidate,
    ResultStatus,
    RiskLevel,
    ScanResult,
    TestMode,
)
from authz_tool.reporting import build_excel_report, build_pdf_report, build_word_report


def sample_metadata() -> ReportMetadata:
    return ReportMetadata(
        title="Authorization Test Report",
        target="https://example.test",
        tester="Codex",
        generated_at="2026-07-06 15:30",
        mode=TestMode.BOTH,
        notes="Authorized local validation only.",
    )


def sample_result() -> ScanResult:
    candidate = RequestCandidate(
        method="GET",
        url="https://example.test/api/users/12345/orders?expand=permissions",
        headers={
            "Cookie": "sid=secret",
            "Authorization": "Bearer secret",
        },
        body="token=secret",
        name="Order access check",
        source="manual",
    )
    evidence = ComparisonEvidence(
        baseline_role=AccountRole.PEER_A,
        replay_role=AccountRole.PEER_B,
        baseline_status=200,
        replay_status=200,
        similarity=0.96,
        baseline_length=1024,
        replay_length=998,
        summary="Peer account received similar order content.",
    )
    return ScanResult(
        candidate=candidate,
        status=ResultStatus.TESTED,
        risk=RiskLevel.HIGH,
        confidence=0.91,
        evidence=[evidence],
        recommendation="Enforce object ownership checks and retest with peer accounts.",
        error="",
        elapsed_ms=321,
    )


def sensitive_metadata() -> ReportMetadata:
    metadata = sample_metadata()
    return ReportMetadata(
        title=metadata.title,
        target=metadata.target,
        tester=metadata.tester,
        generated_at=metadata.generated_at,
        mode=metadata.mode,
        notes=(
            "Authorization: Basic note-secret\n"
            "Cookie: theme=leak\n"
            "metadata password=notes-pw"
        ),
    )


def sensitive_result() -> ScanResult:
    candidate = RequestCandidate(
        method="GET",
        url=(
            "https://example.test/api/users?"
            "secret=query-secret&api_key=query-api-key&password=query-password&monkey=visible"
        ),
        name="Sensitive query check",
        source="manual",
    )
    evidence = ComparisonEvidence(
        baseline_role=AccountRole.PEER_A,
        replay_role=AccountRole.PEER_B,
        baseline_status=200,
        replay_status=200,
        similarity=0.96,
        baseline_length=1024,
        replay_length=998,
        summary=(
            "Proxy-Authorization: Basic proxy-secret; "
            "Set-Cookie: auth=evidence-cookie; csrf=evidence-csrf"
        ),
    )
    return ScanResult(
        candidate=candidate,
        status=ResultStatus.TESTED,
        risk=RiskLevel.HIGH,
        confidence=0.91,
        evidence=[evidence],
        recommendation="Rotate credential=recommendation-credential and sig=recommendation-sig.",
        error="Replay failed with apikey=error-api-key and xsrf=error-xsrf.",
        elapsed_ms=321,
    )


def assert_no_sensitive_values(blob: bytes) -> None:
    for forbidden in (
        b"sid=secret",
        b"Bearer secret",
        b"token=secret",
        b"note-secret",
        b"theme=leak",
        b"notes-pw",
        b"query-secret",
        b"query-api-key",
        b"query-password",
        b"proxy-secret",
        b"evidence-cookie",
        b"evidence-csrf",
        b"recommendation-credential",
        b"recommendation-sig",
        b"error-api-key",
        b"error-xsrf",
    ):
        assert forbidden not in blob


def xlsx_docx_text(blob: bytes) -> bytes:
    with ZipFile(BytesIO(blob)) as archive:
        return b"\n".join(archive.read(name) for name in archive.namelist())


def reportlab_pdf_stream_text(blob: bytes) -> bytes:
    streams = []
    for match in re.finditer(rb"stream\n(.*?)endstream", blob, re.S):
        encoded_stream = match.group(1).strip()
        streams.append(zlib.decompress(base64.a85decode(encoded_stream, adobe=True)))
    return b"\n".join(streams)


def test_build_excel_report_returns_xlsx_bytes_without_sensitive_values():
    report = build_excel_report([sample_result()], sample_metadata())

    assert report.startswith(b"PK")
    assert_no_sensitive_values(report)
    assert_no_sensitive_values(xlsx_docx_text(report))


def test_build_word_report_returns_docx_bytes_without_sensitive_values():
    report = build_word_report([sample_result()], sample_metadata())

    assert report.startswith(b"PK")
    assert_no_sensitive_values(report)
    assert_no_sensitive_values(xlsx_docx_text(report))


def test_build_pdf_report_returns_pdf_bytes_without_sensitive_values():
    report = build_pdf_report([sample_result()], sample_metadata())

    assert report.startswith(b"%PDF")
    assert_no_sensitive_values(report)
    assert_no_sensitive_values(reportlab_pdf_stream_text(report))


def test_reports_redact_sensitive_values_from_all_reported_text_paths():
    reports = [
        (build_excel_report([sensitive_result()], sensitive_metadata()), xlsx_docx_text),
        (build_word_report([sensitive_result()], sensitive_metadata()), xlsx_docx_text),
        (build_pdf_report([sensitive_result()], sensitive_metadata()), reportlab_pdf_stream_text),
    ]

    for report, extract_text in reports:
        assert_no_sensitive_values(report)
        text = extract_text(report)
        assert_no_sensitive_values(text)
        assert b"monkey=visible" in text
        assert b"redacted" in text


def test_build_pdf_report_includes_required_section_structure():
    report = build_pdf_report([sample_result()], sample_metadata())
    text = reportlab_pdf_stream_text(report)

    assert b"Authorization Test Report" in text
    assert b"Test Overview" in text
    assert b"Scope and Authorization Assumptions" in text
    assert b"Findings and Details" in text
    assert b"Recommendations and Retest Method" in text
    assert b"authorized account sessions" in text
    assert b"declared target" in text
    assert b"credential-bearing headers and bodies" in text
    sections = [
        b"Authorization Test Report",
        b"Test Overview",
        b"Scope and Authorization Assumptions",
        b"Results",
        b"Findings and Details",
        b"Recommendations and Retest Method",
    ]
    section_positions = [text.index(section) for section in sections]
    assert section_positions == sorted(section_positions)
