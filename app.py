from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

import pandas as pd
import streamlit as st

from authz_tool.discovery import discover_from_url
from authz_tool.importers import import_csv, import_har, import_json, import_manual
from authz_tool.models import (
    AccountRole,
    AccountSession,
    ReportMetadata,
    RequestCandidate,
    ScanConfig,
    ScanResult,
    TestMode,
)
from authz_tool.reporting import build_excel_report, build_pdf_report, build_word_report
from authz_tool.scanner import Scanner
from authz_tool.session_utils import missing_required_roles, parse_header_lines, redact_headers, role_label


MODE_OPTIONS = {
    "水平越权": TestMode.HORIZONTAL,
    "垂直越权": TestMode.VERTICAL,
    "同时测试": TestMode.BOTH,
}
ROLE_INPUTS = {
    TestMode.HORIZONTAL: (
        ("peer_a", AccountRole.PEER_A),
        ("peer_b", AccountRole.PEER_B),
    ),
    TestMode.VERTICAL: (
        ("low_priv", AccountRole.LOW_PRIV),
        ("high_priv", AccountRole.HIGH_PRIV),
    ),
    TestMode.BOTH: (
        ("low_peer_a", AccountRole.PEER_A),
        ("low_peer_b", AccountRole.PEER_B),
        ("high_priv", AccountRole.HIGH_PRIV),
    ),
}


def main() -> None:
    st.set_page_config(page_title="授权越权测试工具", layout="wide")
    st.title("自动化越权渗透测试工具")
    st.warning("授权测试提醒：仅在明确授权的目标、账号和接口范围内测试；默认跳过 POST/PUT/PATCH/DELETE 等状态变更请求。")

    target_url = st.text_input("目标登录页面或 Base URL", placeholder="https://example.com/login")
    mode_label = st.radio("选择模式", list(MODE_OPTIONS), horizontal=True)
    mode = MODE_OPTIONS[mode_label]

    allow_state_changing = st.checkbox(
        "我已确认授权范围，允许重放状态变更请求（POST/PUT/PATCH/DELETE）",
        value=False,
    )
    timeout_seconds = st.number_input("请求超时（秒）", min_value=1.0, max_value=60.0, value=10.0, step=1.0)

    st.subheader("账号 Cookie/Header")
    account_result = _account_inputs(mode)

    st.subheader("接口来源")
    source_result = _candidate_inputs(target_url, account_result.accounts, timeout_seconds)

    problems = _validate_inputs(target_url, mode, account_result.accounts, source_result.candidates)
    for problem in problems:
        st.error(problem)

    if st.button("开始测试", type="primary", disabled=bool(problems)):
        _run_scan(
            target_url=target_url.strip(),
            mode=mode,
            accounts=account_result.accounts,
            candidates=source_result.candidates,
            timeout_seconds=float(timeout_seconds),
            allow_state_changing=allow_state_changing,
        )

    results = st.session_state.get("scan_results", [])
    if results:
        _render_results(results)
        _render_downloads(results, target_url.strip(), mode)


class AccountInputResult:
    def __init__(self, accounts: list[AccountSession]) -> None:
        self.accounts = accounts


class CandidateInputResult:
    def __init__(self, candidates: list[RequestCandidate]) -> None:
        self.candidates = candidates


def _account_inputs(mode: TestMode) -> AccountInputResult:
    accounts: list[AccountSession] = []
    for display_label, role in ROLE_INPUTS[mode]:
        with st.expander(f"{display_label} Cookie/Header", expanded=True):
            enabled = st.checkbox(f"启用 {display_label}", value=True, key=f"{mode.value}_{display_label}_enabled")
            raw_headers = st.text_area(
                f"{display_label} Headers",
                placeholder="Cookie: sid=...\nAuthorization: Bearer ...",
                height=110,
                key=f"{mode.value}_{display_label}_headers",
            )
            try:
                headers = parse_header_lines(raw_headers)
                if headers:
                    st.caption(f"已读取 Header：{', '.join(redact_headers(headers).keys())}")
                if enabled and headers:
                    accounts.append(AccountSession(label=display_label, role=role, headers=headers, enabled=True))
            except ValueError as exc:
                st.error(f"{display_label} Header 格式错误：{exc}")
    return AccountInputResult(accounts)


def _candidate_inputs(
    target_url: str,
    accounts: list[AccountSession],
    timeout_seconds: float,
) -> CandidateInputResult:
    candidates: list[RequestCandidate] = []

    uploads = st.file_uploader(
        "上传 HAR / JSON / CSV",
        type=["har", "json", "csv"],
        accept_multiple_files=True,
    )
    for uploaded_file in uploads:
        try:
            raw = uploaded_file.getvalue().decode("utf-8-sig")
            candidates.extend(_import_uploaded(uploaded_file.name, raw, target_url.strip() or None))
        except Exception as exc:
            st.error(f"{uploaded_file.name} 导入失败：{exc}")

    manual_raw = st.text_area(
        "手工接口清单",
        placeholder="GET https://example.com/api/me\nPOST https://example.com/api/search",
        height=140,
    )
    if manual_raw.strip():
        try:
            candidates.extend(import_manual(manual_raw))
        except Exception as exc:
            st.error(f"手工接口清单解析失败：{exc}")

    with st.expander("可选同域低速只读发现"):
        enable_discovery = st.checkbox("启用同域低速只读发现", value=False)
        max_pages = st.number_input("最多抓取页面数", min_value=1, max_value=100, value=20, step=1)
        crawl_delay = st.number_input("抓取间隔（秒）", min_value=0.0, max_value=10.0, value=0.5, step=0.1)
        if enable_discovery:
            if _is_valid_http_url(target_url):
                try:
                    headers = dict(accounts[0].headers) if accounts else None
                    discovered = discover_from_url(
                        target_url.strip(),
                        headers=headers,
                        max_pages=int(max_pages),
                        delay_seconds=float(crawl_delay),
                        timeout_seconds=float(timeout_seconds),
                    )
                    candidates.extend(discovered)
                    st.info(f"发现 {len(discovered)} 个同域只读候选接口。")
                except Exception as exc:
                    st.error(f"同域发现失败：{exc}")
            else:
                st.info("填写有效目标 URL 后才能启用同域发现。")

    deduped = _dedupe_candidates(candidates)
    st.caption(f"当前候选接口：{len(deduped)} 个")
    return CandidateInputResult(deduped)


def _import_uploaded(name: str, raw: str, base_url: str | None) -> list[RequestCandidate]:
    suffix = name.rsplit(".", 1)[-1].lower()
    if suffix == "har":
        return import_har(raw, base_url=base_url)
    if suffix == "json":
        return import_json(raw)
    if suffix == "csv":
        return import_csv(raw)
    raise ValueError("仅支持 HAR、JSON、CSV 文件")


def _validate_inputs(
    target_url: str,
    mode: TestMode,
    accounts: list[AccountSession],
    candidates: list[RequestCandidate],
) -> list[str]:
    problems: list[str] = []
    if not _is_valid_http_url(target_url):
        problems.append("目标登录页面或 Base URL 必须以 http:// 或 https:// 开头，并包含有效域名。")

    missing_roles = missing_required_roles(mode, accounts)
    if missing_roles:
        labels = ", ".join(role_label(role, mode) for role in missing_roles)
        problems.append(f"缺少必需账号：{labels}。请为这些账号填写 Cookie/Header。")

    if not candidates:
        problems.append("请至少提供一个接口候选：上传文件、填写手工清单，或启用同域发现。")
    return problems


def _run_scan(
    target_url: str,
    mode: TestMode,
    accounts: list[AccountSession],
    candidates: list[RequestCandidate],
    timeout_seconds: float,
    allow_state_changing: bool,
) -> None:
    progress_bar = st.progress(0)
    eta_text = st.empty()
    results_box = st.empty()
    results: list[ScanResult] = []
    config = ScanConfig(
        target_url=target_url,
        mode=mode,
        accounts=tuple(accounts),
        timeout_seconds=timeout_seconds,
        allow_state_changing_replay=allow_state_changing,
    )

    scan_candidates = _candidates_for_scan(candidates, allow_state_changing)
    for event in Scanner().scan(scan_candidates, config):
        results.append(event.result)
        fraction = event.completed / event.total if event.total else 1
        progress_bar.progress(min(1.0, fraction))
        eta_text.text(
            f"进度 {event.completed}/{event.total}，已用 {event.elapsed_seconds:.1f}s，ETA {event.eta_seconds:.1f}s"
        )
        results_box.dataframe(_result_rows(results), use_container_width=True)

    st.session_state["scan_results"] = results
    eta_text.success(f"扫描完成，共 {len(results)} 个结果。")


def _render_results(results: list[ScanResult]) -> None:
    st.subheader("扫描结果")
    rows = _result_rows(results)
    selected_index = _selected_result_index(rows)
    if selected_index is None:
        return

    st.markdown("#### 选择/查看详情")
    result = results[selected_index]
    st.write(
        {
            "method": result.candidate.method.upper(),
            "url": result.candidate.url,
            "status": _value(result.status),
            "risk": _value(result.risk),
            "confidence": f"{result.confidence:.0%}" if result.confidence <= 1 else f"{result.confidence:.2f}",
            "evidence": [evidence.summary for evidence in result.evidence],
            "recommendation": result.recommendation,
            "error": result.error,
        }
    )


def _selected_result_index(rows: list[dict[str, Any]]) -> int | None:
    try:
        event = st.dataframe(
            pd.DataFrame(rows),
            use_container_width=True,
            hide_index=True,
            on_select="rerun",
            selection_mode="single-row",
        )
        selection = getattr(event, "selection", None)
        selected_rows = getattr(selection, "rows", []) if selection is not None else []
        if selected_rows:
            return int(selected_rows[0])
    except TypeError:
        pass

    if not rows:
        return None
    labels = [f"{row['ID']} {row['Method']} {row['URL']}" for row in rows]
    label = st.selectbox("选择/查看详情", labels)
    return labels.index(label)


def _render_downloads(results: list[ScanResult], target_url: str, mode: TestMode) -> None:
    st.subheader("导出报告")
    metadata = ReportMetadata(
        title="授权越权测试报告",
        target=target_url,
        tester="本地 Streamlit UI",
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        mode=mode,
        notes="授权范围内本地测试；报告不包含原始 Cookie 或 Authorization。",
    )
    col_excel, col_word, col_pdf = st.columns(3)
    with col_excel:
        st.download_button(
            "下载 Excel",
            data=build_excel_report(results, metadata),
            file_name="authz_report.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    with col_word:
        st.download_button(
            "下载 Word",
            data=build_word_report(results, metadata),
            file_name="authz_report.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
    with col_pdf:
        st.download_button(
            "下载 PDF",
            data=build_pdf_report(results, metadata),
            file_name="authz_report.pdf",
            mime="application/pdf",
        )


def _result_rows(results: list[ScanResult]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for index, result in enumerate(results, start=1):
        rows.append(
            {
                "ID": f"AUTHZ-{index:03d}",
                "Method": result.candidate.method.upper(),
                "URL": result.candidate.url,
                "Status": _value(result.status),
                "Risk": _value(result.risk),
                "Confidence": f"{result.confidence:.0%}" if result.confidence <= 1 else f"{result.confidence:.2f}",
                "Elapsed(ms)": result.elapsed_ms,
            }
        )
    return rows


def _dedupe_candidates(candidates: list[RequestCandidate]) -> list[RequestCandidate]:
    deduped: dict[tuple[str, str], RequestCandidate] = {}
    for candidate in candidates:
        deduped.setdefault((candidate.method.upper(), candidate.url), candidate)
    return list(deduped.values())


def _candidates_for_scan(
    candidates: list[RequestCandidate],
    allow_state_changing: bool,
) -> list[RequestCandidate]:
    if allow_state_changing:
        return candidates
    return [replace(candidate, replay_allowed=False) for candidate in candidates]


def _is_valid_http_url(url: str) -> bool:
    parsed = urlparse(url.strip())
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _value(value: Any) -> str:
    return str(getattr(value, "value", value))


if __name__ == "__main__":
    main()
