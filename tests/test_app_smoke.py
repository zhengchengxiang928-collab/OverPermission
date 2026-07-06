from __future__ import annotations

import importlib
import sys

from authz_tool.scanner import Scanner
from authz_tool.models import RequestCandidate


def test_app_import_exposes_main_without_auto_running_scan(monkeypatch) -> None:
    def fail_if_scan_runs(*args, **kwargs):
        raise AssertionError("app import must not start a scan")

    monkeypatch.setattr(Scanner, "scan", fail_if_scan_runs)
    sys.modules.pop("app", None)

    app = importlib.import_module("app")

    assert hasattr(app, "main")
    assert app.main.__name__ == "main"


def test_candidates_for_scan_respects_ui_replay_checkbox() -> None:
    sys.modules.pop("app", None)
    app = importlib.import_module("app")
    candidate = RequestCandidate(method="POST", url="https://example.test/update", replay_allowed=True)

    blocked_candidates = app._candidates_for_scan([candidate], allow_state_changing=False)
    allowed_candidates = app._candidates_for_scan([candidate], allow_state_changing=True)

    assert blocked_candidates[0].replay_allowed is False
    assert allowed_candidates[0].replay_allowed is True
