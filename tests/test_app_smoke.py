from __future__ import annotations

import importlib
import sys

from authz_tool.scanner import Scanner


def test_app_import_exposes_main_without_auto_running_scan(monkeypatch) -> None:
    def fail_if_scan_runs(*args, **kwargs):
        raise AssertionError("app import must not start a scan")

    monkeypatch.setattr(Scanner, "scan", fail_if_scan_runs)
    sys.modules.pop("app", None)

    app = importlib.import_module("app")

    assert hasattr(app, "main")
    assert app.main.__name__ == "main"
