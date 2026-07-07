from __future__ import annotations

from dataclasses import replace
from datetime import datetime
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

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
from authz_tool.session_utils import missing_required_roles, parse_header_lines, redact_headers


MODE_OPTIONS = {
    "水平越权": TestMode.HORIZONTAL,
    "垂直越权": TestMode.VERTICAL,
    "同时测试": TestMode.BOTH,
}
ROLE_INPUTS = {
    TestMode.HORIZONTAL: (
        ("同权限账号A", AccountRole.PEER_A),
        ("同权限账号B", AccountRole.PEER_B),
    ),
    TestMode.VERTICAL: (
        ("低权限账号", AccountRole.LOW_PRIV),
        ("高权限账号", AccountRole.HIGH_PRIV),
    ),
    TestMode.BOTH: (
        ("低权限账号A", AccountRole.PEER_A),
        ("低权限账号B", AccountRole.PEER_B),
        ("高权限账号", AccountRole.HIGH_PRIV),
    ),
}
STATUS_LABELS = {
    "pending": "待处理",
    "running": "运行中",
    "tested": "已测试",
    "skipped": "已跳过",
    "error": "错误",
}
RISK_LABELS = {
    "High": "高",
    "Medium": "中",
    "Low": "低",
    "Info": "信息",
}
ROLE_LABELS = {
    AccountRole.PEER_A.value: "账号A",
    AccountRole.PEER_B.value: "账号B",
    AccountRole.LOW_PRIV.value: "低权限账号",
    AccountRole.HIGH_PRIV.value: "高权限账号",
}
UI_SENSITIVE_KEYS = {
    "api_key",
    "apikey",
    "auth",
    "authorization",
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
    "xsrf",
}
UI_SENSITIVE_KEY_PARTS = {
    "api",
    "auth",
    "authorization",
    "cookie",
    "csrf",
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
UI_SENSITIVE_HEADER_PATTERN = re.compile(
    r"(?i)\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie)\s*:\s*"
    r".*?(?=(?:[;\r\n]\s*(?:Authorization|Proxy-Authorization|Cookie|Set-Cookie)\s*:)|[\r\n]|$)"
)
UI_SENSITIVE_KEY_VALUE_PATTERN = re.compile(r"(?i)\b([A-Za-z][A-Za-z0-9_-]*)=([^;\s&]+)")
UI_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+\S+")


def main() -> None:
    st.set_page_config(page_title="授权越权测试工具", layout="wide")
    st.title("自动化越权渗透测试工具")
    st.warning("授权测试提醒：仅在明确授权的目标、账号和接口范围内测试；默认跳过 POST/PUT/PATCH/DELETE 等状态变更请求。")

    target_url = st.text_input("目标登录页面或基础地址", placeholder="https://example.com/login")
    mode_label = st.radio("选择模式", list(MODE_OPTIONS), horizontal=True)
    mode = MODE_OPTIONS[mode_label]

    allow_state_changing = st.checkbox(
        "我已确认授权范围，允许重放状态变更请求（POST/PUT/PATCH/DELETE）",
        value=False,
    )
    timeout_seconds = st.number_input("请求超时（秒）", min_value=1.0, max_value=60.0, value=10.0, step=1.0)

    st.subheader("账号会话信息（Cookie 或 Header）")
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
        with st.expander(f"{display_label} 会话信息（Cookie 或 Header）", expanded=True):
            enabled = st.checkbox(f"启用 {display_label}", value=True, key=f"{mode.value}_{display_label}_enabled")
            raw_headers = st.text_area(
                f"{display_label} 请求头",
                placeholder="Cookie: sid=...\nAuthorization: Bearer ...",
                height=110,
                key=f"{mode.value}_{display_label}_headers",
            )
            try:
                headers = parse_header_lines(raw_headers)
                if headers:
                    st.caption(f"已读取请求头：{', '.join(redact_headers(headers).keys())}")
                if enabled and headers:
                    accounts.append(AccountSession(label=display_label, role=role, headers=headers, enabled=True))
            except ValueError as exc:
                st.error(f"{display_label} 请求头格式错误：{exc}")
    return AccountInputResult(accounts)


def _candidate_inputs(
    target_url: str,
    accounts: list[AccountSession],
    timeout_seconds: float,
) -> CandidateInputResult:
    candidates: list[RequestCandidate] = []

    uploads = st.file_uploader(
        "上传接口文件（HAR / JSON / CSV）",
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
                col_run, col_clear = st.columns(2)
                with col_run:
                    run_discovery = st.button("运行同域发现")
                with col_clear:
                    clear_discovery = st.button("清空发现结果")
                if clear_discovery:
                    st.session_state.pop("discovery_result", None)
                    st.session_state["discovered_candidates"] = []
                    st.info("已清空同域发现结果。")
                if run_discovery:
                    try:
                        normalized_target_url = target_url.strip()
                        headers = dict(accounts[0].headers) if accounts else None
                        discovered = discover_from_url(
                            normalized_target_url,
                            headers=headers,
                            max_pages=int(max_pages),
                            delay_seconds=float(crawl_delay),
                            timeout_seconds=float(timeout_seconds),
                        )
                        st.session_state["discovery_result"] = {
                            "target_url": normalized_target_url,
                            "candidates": discovered,
                        }
                        st.session_state["discovered_candidates"] = []
                        st.info(f"发现 {len(discovered)} 个同域只读候选接口。")
                    except Exception as exc:
                        st.error(f"同域发现失败：{_safe_ui_text(exc)}")
                discovered_count = len(_session_discovered_candidates(st.session_state, target_url))
                if discovered_count:
                    st.caption(f"已保存同域发现候选：{discovered_count} 个。")
            else:
                st.info("填写有效目标地址后才能启用同域发现。")

    scoped_candidates, rejected_candidates = _scope_candidates(
        _merge_candidate_sources(candidates, st.session_state, target_url),
        target_url,
    )
    if rejected_candidates:
        st.warning(_rejected_candidates_warning(rejected_candidates))

    deduped = _dedupe_candidates(scoped_candidates)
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
        problems.append("目标登录页面或基础地址必须以 http:// 或 https:// 开头，并包含有效域名。")

    missing_roles = missing_required_roles(mode, accounts)
    if missing_roles:
        labels = ", ".join(_role_input_label(role, mode) for role in missing_roles)
        problems.append(f"缺少必需账号：{labels}。请为这些账号填写 Cookie 或 Header 请求头。")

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
            f"进度 {event.completed}/{event.total}，已用 {event.elapsed_seconds:.1f}s，预计剩余 {event.eta_seconds:.1f}s"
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
        _safe_result_detail(result)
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
    labels = [f"{row['编号']} {row['请求方法']} {row['接口地址']}" for row in rows]
    label = st.selectbox("选择/查看详情", labels)
    return labels.index(label)


def _render_downloads(results: list[ScanResult], target_url: str, mode: TestMode) -> None:
    st.subheader("导出报告")
    metadata = ReportMetadata(
        title="授权越权测试报告",
        target=target_url,
        tester="本地页面",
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
                "编号": f"AUTHZ-{index:03d}",
                "请求方法": result.candidate.method.upper(),
                "接口地址": _safe_ui_url(result.candidate.url),
                "状态": _status_label(result.status),
                "风险等级": _risk_label(result.risk),
                "置信度": _confidence_label(result.confidence),
                "耗时(ms)": result.elapsed_ms,
            }
        )
    return rows


def _safe_result_detail(result: ScanResult) -> dict[str, Any]:
    return {
        "请求方法": result.candidate.method.upper(),
        "接口地址": _safe_ui_url(result.candidate.url),
        "状态": _status_label(result.status),
        "风险等级": _risk_label(result.risk),
        "置信度": _confidence_label(result.confidence),
        "证据摘要": [
            {
                "基准账号": _role_label(evidence.baseline_role),
                "重放账号": _role_label(evidence.replay_role),
                "基准状态码": evidence.baseline_status,
                "重放状态码": evidence.replay_status,
                "相似度": f"{evidence.similarity:.0%}",
                "基准响应长度": evidence.baseline_length,
                "重放响应长度": evidence.replay_length,
                "摘要": _safe_ui_text(evidence.summary),
            }
            for evidence in result.evidence
        ],
        "修复建议": _safe_ui_text(result.recommendation),
        "错误信息": _safe_ui_text(result.error),
    }


def _merge_candidate_sources(
    candidates: list[RequestCandidate],
    session_state: Any,
    target_url: str,
) -> list[RequestCandidate]:
    return [*candidates, *_session_discovered_candidates(session_state, target_url)]


def _scope_candidates(
    candidates: list[RequestCandidate],
    target_url: str,
) -> tuple[list[RequestCandidate], list[RequestCandidate]]:
    if not _is_valid_http_url(target_url):
        return list(candidates), []

    target = urlparse(target_url.strip())
    accepted: list[RequestCandidate] = []
    rejected: list[RequestCandidate] = []

    for candidate in candidates:
        parsed = urlparse(candidate.url.strip())
        if (
            parsed.scheme in {"http", "https"}
            and parsed.netloc
            and parsed.scheme == target.scheme
            and parsed.netloc == target.netloc
        ):
            accepted.append(candidate)
        else:
            rejected.append(candidate)

    return accepted, rejected


def _rejected_candidates_warning(candidates: list[RequestCandidate], limit: int = 3) -> str:
    samples = [_safe_ui_url(candidate.url) for candidate in candidates[:limit]]
    suffix = ""
    if samples:
        suffix = " 示例：" + "；".join(samples)
        if len(candidates) > limit:
            suffix += "；..."
    return f"已拒绝 {len(candidates)} 个不在目标同源范围内的候选接口。{suffix}"


def _session_discovered_candidates(session_state: Any, target_url: str) -> list[RequestCandidate]:
    discovery_result = session_state.get("discovery_result", {})
    if not isinstance(discovery_result, dict):
        return []
    if discovery_result.get("target_url") != target_url.strip():
        return []

    discovered = discovery_result.get("candidates", [])
    return list(discovered) if discovered else []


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


def _safe_ui_url(url: Any) -> str:
    text = _safe_ui_text(url)
    parts = urlsplit(text)
    if not parts.query:
        return text

    query = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        safe_value = "<redacted>" if _is_ui_sensitive_key(key) else value
        query.append((key, safe_value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def _safe_ui_text(value: Any) -> str:
    text = "" if value is None else str(value)
    text = UI_SENSITIVE_HEADER_PATTERN.sub(_redacted_ui_header, text)
    text = UI_SENSITIVE_KEY_VALUE_PATTERN.sub(_redacted_ui_key_value, text)
    return UI_BEARER_PATTERN.sub("Bearer <redacted>", text)


def _is_ui_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower()
    compact = re.sub(r"[^a-z0-9]+", "", normalized)
    if normalized in UI_SENSITIVE_KEYS or compact in UI_SENSITIVE_KEYS:
        return True

    parts = [part for part in re.split(r"[^a-z0-9]+", normalized) if part]
    if "api" in parts and "key" in parts:
        return True
    return any(part in UI_SENSITIVE_KEY_PARTS for part in parts)


def _redacted_ui_header(match: re.Match[str]) -> str:
    return f"{match.group(1)}: <redacted>"


def _redacted_ui_key_value(match: re.Match[str]) -> str:
    key = match.group(1)
    if _is_ui_sensitive_key(key):
        return f"{key}=<redacted>"
    return match.group(0)


def _value(value: Any) -> str:
    return str(getattr(value, "value", value))


def _status_label(value: Any) -> str:
    raw = _value(value)
    return STATUS_LABELS.get(raw, raw)


def _risk_label(value: Any) -> str:
    raw = _value(value)
    return RISK_LABELS.get(raw, raw)


def _role_label(value: Any) -> str:
    raw = _value(value)
    return ROLE_LABELS.get(raw, raw)


def _role_input_label(role: AccountRole, mode: TestMode) -> str:
    for label, configured_role in ROLE_INPUTS[mode]:
        if configured_role == role:
            return label
    return _role_label(role)


def _confidence_label(confidence: float) -> str:
    return f"{confidence:.0%}" if confidence <= 1 else f"{confidence:.2f}"


if __name__ == "__main__":
    main()
