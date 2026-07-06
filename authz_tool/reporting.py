from __future__ import annotations

from collections import Counter
from io import BytesIO
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from xml.sax.saxutils import escape

import pandas as pd
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from authz_tool.models import ReportMetadata, ScanResult


SENSITIVE_KEYS = {
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "credential",
    "credentials",
    "cookie",
    "csrf",
    "key",
    "password",
    "passwd",
    "proxy-authorization",
    "secret",
    "set-cookie",
    "sid",
    "sig",
    "signature",
    "session",
    "sessionid",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "jwt",
    "xsrf",
}


SENSITIVE_KEY_PARTS = {
    "auth",
    "authorization",
    "cookie",
    "credential",
    "credentials",
    "csrf",
    "jwt",
    "passwd",
    "password",
    "secret",
    "session",
    "sessionid",
    "sid",
    "sig",
    "signature",
    "token",
    "xsrf",
}


SENSITIVE_HEADER_PATTERN = re.compile(
    r"(?i)\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie)\s*:\s*"
    r".*?(?=(?:[;\r\n]\s*(?:Authorization|Proxy-Authorization|Cookie|Set-Cookie)\s*:)|[\r\n]|$)"
)
SENSITIVE_KEY_VALUE_PATTERN = re.compile(r"(?i)\b([A-Za-z][A-Za-z0-9_-]*)=([^;\s&]+)")
SENSITIVE_TEXT_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"),
)


def build_excel_report(results: list[ScanResult], metadata: ReportMetadata) -> bytes:
    output = BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        pd.DataFrame(_summary_rows(results, metadata)).to_excel(
            writer,
            sheet_name="Summary",
            index=False,
        )
        pd.DataFrame(_result_rows(results)).to_excel(
            writer,
            sheet_name="Results",
            index=False,
        )
        pd.DataFrame(_finding_rows(results)).to_excel(
            writer,
            sheet_name="Findings",
            index=False,
        )
        pd.DataFrame(_methodology_rows(metadata)).to_excel(
            writer,
            sheet_name="Methodology",
            index=False,
        )

        for worksheet in writer.book.worksheets:
            for column_cells in worksheet.columns:
                width = min(
                    max(len(str(cell.value or "")) for cell in column_cells) + 2,
                    60,
                )
                worksheet.column_dimensions[column_cells[0].column_letter].width = width

    return output.getvalue()


def build_word_report(results: list[ScanResult], metadata: ReportMetadata) -> bytes:
    document = Document()
    section = document.sections[0]
    section.top_margin = Inches(0.7)
    section.bottom_margin = Inches(0.7)
    section.left_margin = Inches(0.75)
    section.right_margin = Inches(0.75)

    title = document.add_heading(_safe_text(metadata.title), 0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER

    document.add_heading("Test Overview", level=1)
    overview_table = document.add_table(rows=1, cols=2)
    overview_table.style = "Table Grid"
    for key, value in _summary_rows(results, metadata):
        cells = overview_table.add_row().cells
        cells[0].text = key
        cells[1].text = value
    overview_table._tbl.remove(overview_table.rows[0]._tr)

    document.add_heading("Scope and Authorization Assumptions", level=1)
    document.add_paragraph(_scope_authorization_text())

    document.add_heading("Results", level=1)
    _add_word_table(
        document,
        ["Method", "URL", "Status", "Risk", "Confidence", "Recommendation"],
        [
            [
                row["Method"],
                row["URL"],
                row["Status"],
                row["Risk"],
                row["Confidence"],
                row["Recommendation"],
            ]
            for row in _result_rows(results)
        ],
    )

    document.add_heading("Findings and Details", level=1)
    _add_word_table(
        document,
        [
            "Finding",
            "Baseline Role",
            "Replay Role",
            "Baseline Status",
            "Replay Status",
            "Similarity",
            "Evidence Summary",
        ],
        [
            [
                row["Finding"],
                row["Baseline Role"],
                row["Replay Role"],
                row["Baseline Status"],
                row["Replay Status"],
                row["Similarity"],
                row["Evidence Summary"],
            ]
            for row in _finding_rows(results)
        ],
    )

    document.add_heading("Recommendations and Retest Method", level=1)
    for item in _recommendation_lines(results):
        document.add_paragraph(item, style="List Bullet")

    output = BytesIO()
    document.save(output)
    return output.getvalue()


def build_pdf_report(results: list[ScanResult], metadata: ReportMetadata) -> bytes:
    output = BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=0.45 * inch,
        leftMargin=0.45 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title=_safe_text(metadata.title),
    )
    styles = getSampleStyleSheet()
    story: list[Any] = []

    story.append(Paragraph(_pdf_text(metadata.title), styles["Title"]))
    story.append(Spacer(1, 0.15 * inch))
    story.append(Paragraph("Test Overview", styles["Heading1"]))
    story.append(_pdf_table(["Field", "Value"], _summary_rows(results, metadata), styles))
    story.append(Spacer(1, 0.12 * inch))

    story.append(Paragraph("Scope and Authorization Assumptions", styles["Heading1"]))
    story.append(Paragraph(_scope_authorization_text(), styles["BodyText"]))
    story.append(Spacer(1, 0.12 * inch))

    story.append(Paragraph("Results", styles["Heading1"]))
    result_rows = [
        [
            row["Method"],
            row["URL"],
            row["Status"],
            row["Risk"],
            row["Confidence"],
            row["Recommendation"],
        ]
        for row in _result_rows(results)
    ]
    story.append(
        _pdf_table(
            ["Method", "URL", "Status", "Risk", "Confidence", "Recommendation"],
            result_rows,
            styles,
            col_widths=[0.55 * inch, 2.0 * inch, 0.65 * inch, 0.55 * inch, 0.7 * inch, 2.2 * inch],
        )
    )
    story.append(Spacer(1, 0.12 * inch))

    story.append(Paragraph("Findings and Details", styles["Heading1"]))
    finding_rows = [
        [
            row["Finding"],
            row["Baseline Role"],
            row["Replay Role"],
            row["Baseline Status"],
            row["Replay Status"],
            row["Similarity"],
            row["Evidence Summary"],
        ]
        for row in _finding_rows(results)
    ]
    story.append(
        _pdf_table(
            [
                "Finding",
                "Baseline",
                "Replay",
                "Base",
                "Replay",
                "Sim.",
                "Evidence Summary",
            ],
            finding_rows,
            styles,
            col_widths=[
                1.1 * inch,
                0.7 * inch,
                0.7 * inch,
                0.5 * inch,
                0.55 * inch,
                0.45 * inch,
                2.7 * inch,
            ],
        )
    )
    story.append(Spacer(1, 0.12 * inch))

    story.append(Paragraph("Recommendations and Retest Method", styles["Heading1"]))
    for item in _recommendation_lines(results):
        story.append(Paragraph(f"- {item}", styles["BodyText"]))

    document.build(story)
    return output.getvalue()


def _summary_rows(results: list[ScanResult], metadata: ReportMetadata) -> list[tuple[str, str]]:
    risk_counts = Counter(_enum_value(result.risk) for result in results)
    return [
        ("Title", _safe_text(metadata.title)),
        ("Target", _safe_url(metadata.target)),
        ("Tester", _safe_text(metadata.tester)),
        ("Generated At", _safe_text(metadata.generated_at)),
        ("Mode", _enum_value(metadata.mode)),
        ("Total Requests", str(len(results))),
        ("High Findings", str(risk_counts.get("High", 0))),
        ("Medium Findings", str(risk_counts.get("Medium", 0))),
        ("Low Findings", str(risk_counts.get("Low", 0))),
        ("Informational Findings", str(risk_counts.get("Info", 0))),
        ("Notes", _safe_text(metadata.notes or "N/A")),
    ]


def _result_rows(results: list[ScanResult]) -> list[dict[str, str]]:
    rows = []
    for index, result in enumerate(results, start=1):
        rows.append(
            {
                "ID": f"AUTHZ-{index:03d}",
                "Name": _safe_text(result.candidate.name or f"Request {index}"),
                "Method": _safe_text(result.candidate.method.upper()),
                "URL": _safe_url(result.candidate.url),
                "Status": _enum_value(result.status),
                "Risk": _enum_value(result.risk),
                "Confidence": _format_confidence(result.confidence),
                "Evidence Summary": _safe_text(_joined_evidence(result)),
                "Recommendation": _safe_text(result.recommendation or _default_recommendation()),
                "Error": _safe_text(result.error or ""),
                "Elapsed (ms)": str(result.elapsed_ms),
            }
        )
    return rows


def _finding_rows(results: list[ScanResult]) -> list[dict[str, str]]:
    rows = []
    for index, result in enumerate(results, start=1):
        finding_id = f"AUTHZ-{index:03d}"
        if not result.evidence:
            rows.append(
                {
                    "Finding": finding_id,
                    "URL": _safe_url(result.candidate.url),
                    "Risk": _enum_value(result.risk),
                    "Baseline Role": "N/A",
                    "Replay Role": "N/A",
                    "Baseline Status": "N/A",
                    "Replay Status": "N/A",
                    "Similarity": "N/A",
                    "Evidence Summary": _safe_text(result.error or "No comparison evidence recorded."),
                    "Recommendation": _safe_text(result.recommendation or _default_recommendation()),
                }
            )
            continue

        for evidence in result.evidence:
            rows.append(
                {
                    "Finding": finding_id,
                    "URL": _safe_url(result.candidate.url),
                    "Risk": _enum_value(result.risk),
                    "Baseline Role": _enum_value(evidence.baseline_role),
                    "Replay Role": _enum_value(evidence.replay_role),
                    "Baseline Status": str(evidence.baseline_status),
                    "Replay Status": str(evidence.replay_status),
                    "Similarity": f"{evidence.similarity:.2%}",
                    "Evidence Summary": _safe_text(evidence.summary),
                    "Recommendation": _safe_text(result.recommendation or _default_recommendation()),
                }
            )
    return rows


def _methodology_rows(metadata: ReportMetadata) -> list[dict[str, str]]:
    return [
        {
            "Section": "Authorization",
            "Description": (
                "Use only authorized test accounts and compare peer or privilege "
                "responses according to the selected mode."
            ),
        },
        {
            "Section": "Sensitive Data Handling",
            "Description": (
                "Raw Cookie, Authorization, Set-Cookie, session, and token values "
                "are excluded from generated reports."
            ),
        },
        {
            "Section": "Retest",
            "Description": (
                "After remediation, replay the same safe request candidates with "
                f"mode {_enum_value(metadata.mode)} and verify unauthorized access is denied."
            ),
        },
    ]


def _scope_authorization_text() -> str:
    return (
        "Testing was performed against the declared target using authorized "
        "account sessions. Reported evidence is summarized and excludes raw "
        "credential-bearing headers and bodies."
    )


def _recommendation_lines(results: list[ScanResult]) -> list[str]:
    lines = [
        _safe_text(result.recommendation)
        for result in results
        if result.recommendation.strip()
    ]
    lines.append(
        "Retest with the same authorized accounts after remediation and confirm "
        "peer or lower-privilege sessions cannot access unauthorized objects."
    )
    return lines


def _add_word_table(document: Document, headers: list[str], rows: list[list[str]]) -> None:
    table = document.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    for cell, header in zip(table.rows[0].cells, headers, strict=True):
        cell.text = header

    data_rows = rows or [["N/A"] * len(headers)]
    for row in data_rows:
        cells = table.add_row().cells
        for cell, value in zip(cells, row, strict=True):
            cell.text = _safe_text(value)


def _pdf_table(
    headers: list[str],
    rows: list[list[str]] | list[tuple[str, str]],
    styles: Any,
    col_widths: list[float] | None = None,
) -> Table:
    data = [[Paragraph(_pdf_text(header), styles["BodyText"]) for header in headers]]
    normalized_rows = rows or [["N/A"] * len(headers)]
    for row in normalized_rows:
        data.append([Paragraph(_pdf_text(value), styles["BodyText"]) for value in row])

    table = Table(data, colWidths=col_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#D9EAF7")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#1F2937")),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#9CA3AF")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _joined_evidence(result: ScanResult) -> str:
    summaries = [evidence.summary for evidence in result.evidence if evidence.summary.strip()]
    return " | ".join(summaries) if summaries else result.error or "No comparison evidence recorded."


def _default_recommendation() -> str:
    return "Enforce server-side authorization checks and retest with alternate authorized accounts."


def _format_confidence(confidence: float) -> str:
    if confidence <= 1:
        return f"{confidence:.0%}"
    return f"{confidence:.2f}"


def _enum_value(value: Any) -> str:
    return str(getattr(value, "value", value))


def _safe_url(url: str) -> str:
    text = _safe_text(url)
    parts = urlsplit(text)
    if not parts.query:
        return text

    query = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        safe_value = "<redacted>" if _is_sensitive_key(key) else value
        query.append((key, safe_value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _safe_text(value: Any) -> str:
    text = "" if value is None else str(value)
    text = SENSITIVE_HEADER_PATTERN.sub(_redacted_header_match, text)
    text = SENSITIVE_KEY_VALUE_PATTERN.sub(_redacted_key_value_match, text)
    for pattern in SENSITIVE_TEXT_PATTERNS:
        text = pattern.sub(_redacted_match, text)
    return text


def _pdf_text(value: Any) -> str:
    return escape(_safe_text(value))


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower()
    compact = re.sub(r"[^a-z0-9]+", "", normalized)
    if normalized in SENSITIVE_KEYS or compact in SENSITIVE_KEYS:
        return True

    parts = [part for part in re.split(r"[^a-z0-9]+", normalized) if part]
    if any(part in SENSITIVE_KEY_PARTS for part in parts):
        return True
    return "api" in parts and "key" in parts


def _redacted_header_match(match: re.Match[str]) -> str:
    return f"{match.group(1)}: <redacted>"


def _redacted_key_value_match(match: re.Match[str]) -> str:
    key = match.group(1)
    if _is_sensitive_key(key):
        return f"{key}=<redacted>"
    return match.group(0)


def _redacted_match(match: re.Match[str]) -> str:
    if match.lastindex and match.lastindex >= 2:
        return f"{match.group(1)}=<redacted>"
    return "Bearer <redacted>"
