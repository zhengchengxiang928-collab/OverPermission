import json

import pytest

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


def test_import_har_excludes_cross_scheme_same_host():
    raw = json.dumps({
        "log": {
            "entries": [
                {"request": {"method": "GET", "url": "https://example.test/api/me", "headers": []}},
                {"request": {"method": "GET", "url": "http://example.test/api/insecure", "headers": []}},
            ]
        }
    })
    candidates = import_har(raw, base_url="https://example.test")
    assert [c.url for c in candidates] == ["https://example.test/api/me"]


def test_import_har_rejects_non_object_top_level():
    with pytest.raises(ValueError, match="HAR"):
        import_har("[]")


def test_import_har_rejects_non_list_entries():
    raw = json.dumps({"log": {"entries": "bad"}})
    with pytest.raises(ValueError, match="HAR"):
        import_har(raw)


def test_import_har_skips_malformed_entries():
    raw = json.dumps({
        "log": {
            "entries": [
                "bad",
                {"request": "bad"},
                {
                    "request": {
                        "method": "POST",
                        "url": "https://example.test/api/search",
                        "headers": [],
                        "postData": "bad",
                    }
                },
            ]
        }
    })
    candidates = import_har(raw, base_url="https://example.test")
    assert len(candidates) == 1
    assert candidates[0].body is None
