from __future__ import annotations

import re
import time
from collections.abc import Callable
from urllib.parse import urljoin, urlparse, urlunparse

import requests
from bs4 import BeautifulSoup

from authz_tool.models import RequestCandidate


FetchHtml = Callable[[str, dict[str, str] | None, float], str]

_API_LOOKING_PATH = re.compile(r"^/(?:api(?:/|$)|admin(?:/|$)|v\d+(?:/|$))", re.IGNORECASE)
_QUOTED_URL = re.compile(r"""(?P<quote>["'])(?P<url>(?:https?://[^"'\s<>]+|/[^"'\s<>]+))(?P=quote)""")


def discover_from_html(base_url: str, html: str) -> list[RequestCandidate]:
    if not _valid_http_url(base_url):
        return []

    urls: list[str] = []
    for raw_url in _extract_raw_urls(html):
        absolute_url = _normalize_url(base_url, raw_url)
        if not absolute_url:
            continue
        if not _same_origin(base_url, absolute_url):
            continue
        if not _is_api_looking_url(absolute_url):
            continue
        urls.append(absolute_url)

    return [
        RequestCandidate(method="GET", url=url, source="crawl")
        for url in _dedupe(urls)
    ]


def discover_from_url(
    start_url: str,
    headers: dict[str, str] | None = None,
    max_pages: int = 20,
    delay_seconds: float = 0.5,
    timeout_seconds: float = 10.0,
    fetcher: FetchHtml | None = None,
) -> list[RequestCandidate]:
    if max_pages <= 0 or not _valid_http_url(start_url):
        return []

    fetch = fetcher or _default_fetcher
    headers_for_fetch = dict(headers) if headers is not None else None
    queue = [start_url]
    visited: set[str] = set()
    candidates: dict[str, RequestCandidate] = {}

    while queue and len(visited) < max_pages:
        current_url = queue.pop(0)
        if current_url in visited:
            continue
        if not _same_origin(start_url, current_url):
            continue

        if visited and delay_seconds > 0:
            time.sleep(delay_seconds)

        html = fetch(current_url, headers_for_fetch, timeout_seconds)
        visited.add(current_url)

        for candidate in discover_from_html(current_url, html):
            candidates.setdefault(candidate.url, candidate)

        for link in _extract_page_links(current_url, html):
            if link in visited or link in queue:
                continue
            if not _same_origin(start_url, link):
                continue
            queue.append(link)

    return list(candidates.values())


def _default_fetcher(url: str, headers: dict[str, str] | None, timeout_seconds: float) -> str:
    response = requests.get(url, headers=headers, timeout=timeout_seconds, allow_redirects=False)
    response.raise_for_status()
    return response.text


def _extract_raw_urls(html: str) -> list[str]:
    soup = BeautifulSoup(html, "html.parser")
    raw_urls: list[str] = []

    attr_by_tag = {"a": "href", "link": "href", "script": "src"}
    for tag in soup.find_all(attr_by_tag.keys()):
        value = tag.get(attr_by_tag[tag.name])
        if isinstance(value, str):
            raw_urls.append(value)

    raw_urls.extend(match.group("url") for match in _QUOTED_URL.finditer(html))
    return raw_urls


def _extract_page_links(base_url: str, html: str) -> list[str]:
    soup = BeautifulSoup(html, "html.parser")
    links: list[str] = []
    for tag in soup.find_all("a"):
        href = tag.get("href")
        if not isinstance(href, str):
            continue
        absolute_url = _normalize_url(base_url, href)
        if absolute_url and _same_origin(base_url, absolute_url):
            links.append(absolute_url)
    return _dedupe(links)


def _normalize_url(base_url: str, raw_url: str) -> str | None:
    raw_url = raw_url.strip()
    if not raw_url:
        return None

    parsed_raw = urlparse(raw_url)
    if parsed_raw.scheme and parsed_raw.scheme not in {"http", "https"}:
        return None

    absolute_url = urljoin(base_url, raw_url)
    parsed = urlparse(absolute_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None

    return urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", parsed.query, ""))


def _same_origin(base_url: str, url: str) -> bool:
    base = urlparse(base_url)
    other = urlparse(url)
    if base.scheme not in {"http", "https"} or other.scheme not in {"http", "https"}:
        return False
    if not base.netloc or not other.netloc:
        return False
    return base.scheme == other.scheme and base.netloc == other.netloc


def _valid_http_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _is_api_looking_url(url: str) -> bool:
    parsed = urlparse(url)
    return bool(_API_LOOKING_PATH.match(parsed.path))


def _dedupe(urls: list[str]) -> list[str]:
    return list(dict.fromkeys(urls))
