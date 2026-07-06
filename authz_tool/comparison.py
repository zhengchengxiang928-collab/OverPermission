from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import parse_qs, urlparse

from authz_tool.models import RiskLevel


VOLATILE_KEYS = {
    "updated",
    "updated_at",
    "created",
    "created_at",
    "timestamp",
    "time",
    "date",
}
SUCCESS_CODES = {200, 201, 202, 203, 204, 206}

_OBJECT_ID_QUERY_KEYS = {"id", "userid", "uid", "orderid", "accountid"}
_LONG_NUMBER_RE = re.compile(r"\b\d{10,}\b")
_WHITESPACE_RE = re.compile(r"\s+")


def normalize_body(text: str) -> str:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        normalized = _WHITESPACE_RE.sub(" ", text).strip()
        return _LONG_NUMBER_RE.sub("<number>", normalized)

    stripped = _strip_volatile_keys(parsed)
    return json.dumps(stripped, sort_keys=True, ensure_ascii=False)


def similarity_score(left: str, right: str) -> float:
    normalized_left = normalize_body(left)
    normalized_right = normalize_body(right)
    if not normalized_left and not normalized_right:
        return 1.0
    return SequenceMatcher(None, normalized_left, normalized_right).ratio()


def classify_similarity(
    baseline_status: int,
    replay_status: int,
    similarity: float,
    url: str,
) -> tuple[RiskLevel, float]:
    if replay_status not in SUCCESS_CODES:
        return RiskLevel.INFO, 0.0

    if baseline_status in SUCCESS_CODES:
        if similarity >= 0.85 and _looks_object_specific(url):
            return RiskLevel.HIGH, min(1.0, similarity)
        if similarity >= 0.70:
            return RiskLevel.MEDIUM, similarity
        if similarity >= 0.50:
            return RiskLevel.LOW, similarity

    return RiskLevel.INFO, similarity


def _strip_volatile_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _strip_volatile_keys(child)
            for key, child in value.items()
            if key not in VOLATILE_KEYS
        }
    if isinstance(value, list):
        return [_strip_volatile_keys(item) for item in value]
    return value


def _looks_object_specific(url: str) -> bool:
    parsed = urlparse(url)
    if any(segment.isdigit() for segment in parsed.path.split("/") if segment):
        return True

    query = parse_qs(parsed.query, keep_blank_values=True)
    return any(key.lower() in _OBJECT_ID_QUERY_KEYS for key in query)
