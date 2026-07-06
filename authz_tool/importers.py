from __future__ import annotations

import csv
import json
from io import StringIO
from typing import Any
from urllib.parse import urlparse

from authz_tool.models import RequestCandidate


COMMON_HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
TRUE_VALUES = {"1", "true", "yes", "y"}


def import_manual(raw: str) -> list[RequestCandidate]:
    candidates: list[RequestCandidate] = []

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue

        method, url = _split_manual_line(line)
        candidates.append(RequestCandidate(method=method, url=url, source="manual"))

    return candidates


def import_json(raw: str) -> list[RequestCandidate]:
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("JSON importer expects a list of request objects")

    candidates: list[RequestCandidate] = []
    for item in data:
        if not isinstance(item, dict) or not item.get("url"):
            raise ValueError("JSON request object must include url")

        candidates.append(
            RequestCandidate(
                method=_method(item.get("method")),
                url=str(item["url"]),
                headers=_dict_or_empty(item.get("headers")),
                body=item.get("body"),
                name=str(item.get("name", "")),
                source=str(item.get("source", "json")),
                replay_allowed=_parse_replay_allowed(item.get("replay_allowed", False)),
            )
        )

    return candidates


def import_csv(raw: str) -> list[RequestCandidate]:
    candidates: list[RequestCandidate] = []
    reader = csv.DictReader(StringIO(raw))

    for row in reader:
        url = (row.get("url") or "").strip()
        if not url:
            continue

        candidates.append(
            RequestCandidate(
                method=_method(row.get("method")),
                url=url,
                name=(row.get("name") or "").strip(),
                source=(row.get("source") or "csv").strip() or "csv",
                replay_allowed=_parse_replay_allowed(row.get("replay_allowed", False)),
            )
        )

    return candidates


def import_har(raw: str, base_url: str | None = None) -> list[RequestCandidate]:
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("HAR importer expects an object")

    log = data.get("log", {})
    if not isinstance(log, dict):
        raise ValueError("HAR importer expects log to be an object")

    entries = log.get("entries", [])
    if not isinstance(entries, list):
        raise ValueError("HAR importer expects entries to be a list")

    candidates: list[RequestCandidate] = []

    for entry in entries:
        if not isinstance(entry, dict):
            continue

        request = entry.get("request", {})
        if not isinstance(request, dict):
            continue

        url = request.get("url")
        if not url or not _same_origin(str(url), base_url):
            continue

        post_data = request.get("postData") or {}
        body = post_data.get("text") if isinstance(post_data, dict) else None
        candidates.append(
            RequestCandidate(
                method=_method(request.get("method")),
                url=str(url),
                headers=_har_headers(request.get("headers", [])),
                body=body,
                source="har",
                replay_allowed=False,
            )
        )

    return candidates


def _split_manual_line(line: str) -> tuple[str, str]:
    parts = line.split(maxsplit=1)
    if len(parts) == 2 and parts[0].upper() in COMMON_HTTP_METHODS:
        return parts[0].upper(), parts[1].strip()

    return "GET", line


def _method(value: Any) -> str:
    method = str(value or "GET").strip().upper()
    return method or "GET"


def _dict_or_empty(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}

    return {str(key): str(header_value) for key, header_value in value.items()}


def _parse_replay_allowed(value: Any) -> bool:
    if isinstance(value, bool):
        return value

    return str(value).strip().lower() in TRUE_VALUES


def _har_headers(headers: Any) -> dict[str, str]:
    if not isinstance(headers, list):
        return {}

    parsed: dict[str, str] = {}
    for header in headers:
        if isinstance(header, dict) and "name" in header and "value" in header:
            parsed[str(header["name"])] = str(header["value"])

    return parsed


def _same_origin(url: str, base_url: str | None) -> bool:
    if base_url is None:
        return True

    parsed_url = urlparse(url)
    parsed_base = urlparse(base_url)
    return (
        parsed_url.scheme in {"http", "https"}
        and parsed_base.scheme in {"http", "https"}
        and parsed_url.scheme == parsed_base.scheme
        and parsed_url.netloc == parsed_base.netloc
    )
