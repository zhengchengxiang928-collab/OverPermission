from __future__ import annotations

from authz_tool.discovery import discover_from_html, discover_from_url


def test_discover_from_html_extracts_same_origin_api_looking_urls() -> None:
    html = """
    <html>
      <head>
        <link href="/v1/openapi.json" rel="preload">
        <script src="/api/app.js"></script>
      </head>
      <body>
        <a href="/admin/users">admin</a>
        <a href="https://evil.test/api/users">offsite</a>
        <script>
          const usersUrl = "/api/users?active=true";
          fetch("https://example.test/v1/reports");
          fetch("https://other.example.test/admin/secret");
        </script>
      </body>
    </html>
    """

    candidates = discover_from_html("https://example.test/app/index.html", html)

    assert [(candidate.method, candidate.url, candidate.source) for candidate in candidates] == [
        ("GET", "https://example.test/v1/openapi.json", "crawl"),
        ("GET", "https://example.test/api/app.js", "crawl"),
        ("GET", "https://example.test/admin/users", "crawl"),
        ("GET", "https://example.test/api/users?active=true", "crawl"),
        ("GET", "https://example.test/v1/reports", "crawl"),
    ]


def test_discover_from_html_requires_valid_http_same_origin_base() -> None:
    html = '<a href="/api/users">users</a><script>fetch("/admin/users")</script>'

    assert discover_from_html("/local/path", html) == []
    assert discover_from_html("file:///tmp/index.html", html) == []


def test_discover_from_html_rejects_cross_scheme_same_netloc_url() -> None:
    html = '<a href="http://example.test/api/me">x</a>'

    assert discover_from_html("https://example.test/app", html) == []


def test_discover_from_url_uses_fetcher_and_obeys_origin_limits_delay_and_dedup(monkeypatch) -> None:
    fetched: list[tuple[str, dict[str, str] | None, float]] = []
    sleeps: list[float] = []
    pages = {
        "https://example.test/": """
            <a href="/docs">docs</a>
            <a href="/admin/users">admin</a>
            <script>fetch("/api/users")</script>
        """,
        "https://example.test/docs": """
            <a href="/v1/reports">reports</a>
            <a href="https://evil.test/admin">evil</a>
            <script>fetch("/api/users")</script>
        """,
        "https://example.test/admin/users": '<a href="/api/ignored-by-max-pages">ignored</a>',
    }

    def fetcher(url: str, headers: dict[str, str] | None, timeout_seconds: float) -> str:
        fetched.append((url, headers, timeout_seconds))
        return pages[url]

    monkeypatch.setattr("authz_tool.discovery.time.sleep", sleeps.append)

    candidates = discover_from_url(
        "https://example.test/",
        headers={"Authorization": "Bearer test"},
        max_pages=2,
        delay_seconds=0.01,
        timeout_seconds=3.5,
        fetcher=fetcher,
    )

    assert fetched == [
        ("https://example.test/", {"Authorization": "Bearer test"}, 3.5),
        ("https://example.test/docs", {"Authorization": "Bearer test"}, 3.5),
    ]
    assert sleeps == [0.01]
    assert [(candidate.method, candidate.url, candidate.source) for candidate in candidates] == [
        ("GET", "https://example.test/admin/users", "crawl"),
        ("GET", "https://example.test/api/users", "crawl"),
        ("GET", "https://example.test/v1/reports", "crawl"),
    ]


def test_discover_from_url_default_fetcher_uses_requests_get_and_raises(monkeypatch) -> None:
    calls: list[tuple[str, dict[str, str] | None, float, bool]] = []
    raised = False

    class FakeResponse:
        text = '<script>fetch("/api/users")</script>'

        def raise_for_status(self) -> None:
            nonlocal raised
            raised = True

    def fake_get(
        url: str,
        headers: dict[str, str] | None,
        timeout: float,
        allow_redirects: bool,
    ) -> FakeResponse:
        calls.append((url, headers, timeout, allow_redirects))
        return FakeResponse()

    monkeypatch.setattr("authz_tool.discovery.requests.get", fake_get)

    candidates = discover_from_url(
        "https://example.test/",
        headers={"Authorization": "Bearer test"},
        max_pages=1,
        delay_seconds=0.0,
        timeout_seconds=3.5,
    )

    assert calls == [("https://example.test/", {"Authorization": "Bearer test"}, 3.5, False)]
    assert raised is True
    assert [(candidate.method, candidate.url, candidate.source) for candidate in candidates] == [
        ("GET", "https://example.test/api/users", "crawl"),
    ]


def test_discover_from_url_default_fetcher_does_not_follow_redirects(monkeypatch) -> None:
    calls: list[tuple[str, bool]] = []

    class FakeResponse:
        status_code = 302
        text = "302 Found"

        def raise_for_status(self) -> None:
            return None

    def fake_get(
        url: str,
        headers: dict[str, str] | None,
        timeout: float,
        allow_redirects: bool,
    ) -> FakeResponse:
        calls.append((url, allow_redirects))
        return FakeResponse()

    monkeypatch.setattr("authz_tool.discovery.requests.get", fake_get)

    candidates = discover_from_url(
        "https://example.test/",
        headers={"Authorization": "Bearer test"},
        max_pages=1,
        delay_seconds=0.0,
        timeout_seconds=3.5,
    )

    assert calls == [("https://example.test/", False)]
    assert candidates == []


def test_discover_from_url_rejects_invalid_start_url_before_fetching() -> None:
    fetched: list[str] = []

    def fetcher(url: str, headers: dict[str, str] | None, timeout_seconds: float) -> str:
        fetched.append(url)
        return '<script>fetch("/api/users")</script>'

    assert discover_from_url("/local/path", fetcher=fetcher) == []
    assert discover_from_url("file:///tmp/index.html", fetcher=fetcher) == []
    assert fetched == []


def test_discover_from_url_does_not_cross_scheme_for_same_netloc() -> None:
    fetched: list[str] = []
    pages = {
        "https://example.test/app": """
            <a href="http://example.test/docs">docs</a>
            <script>fetch("http://example.test/api/me")</script>
        """,
        "http://example.test/docs": '<script>fetch("http://example.test/api/other")</script>',
    }

    def fetcher(url: str, headers: dict[str, str] | None, timeout_seconds: float) -> str:
        fetched.append(url)
        return pages[url]

    assert discover_from_url("https://example.test/app", max_pages=5, delay_seconds=0, fetcher=fetcher) == []
    assert fetched == ["https://example.test/app"]
