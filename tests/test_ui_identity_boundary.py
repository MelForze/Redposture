"""Current-user output must demonstrate the candidate's own identity boundary."""

from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core import web_panels
from tests.test_web_panels import _response


@pytest.mark.parametrize("product,key", [("kibana", "username"), ("opensearch_dashboards", "user_name")])
@pytest.mark.parametrize(
    "mode,expected",
    [
        ("protected", True),
        ("different_identity", True),
        ("same_identity", None),
        ("proxy_html", None),
        ("unavailable", None),
        ("truncated_denial", None),
        ("transport_denial", None),
    ],
)
def test_identity_requires_completed_candidate_boundary(monkeypatch, product, key, mode, expected):
    calls = []
    long_cause = "upstream verifier failed " + "cause-" * 100
    controls = {
        "protected": _response(401, {"message": "authentication required"}),
        "different_identity": _response(200, {key: "anonymous-reader"}),
        "same_identity": _response(200, {key: "admin"}),
        "proxy_html": _response(200, "<html>gateway landing page</html>"),
        "unavailable": _response(503, long_cause),
        "truncated_denial": replace(_response(403, long_cause), truncated=True),
        "transport_denial": replace(_response(401, {}), error=long_cause),
    }

    def get(_pool, _base, path, **kwargs: Any):
        headers = kwargs.get("headers") or {}
        calls.append((path, headers))
        if path == "/api/status":
            return _response(200, {"version": {"number": "8.15.0"}})
        if headers.get("Authorization") and headers["Authorization"] != web_panels._basic("admin", "candidate"):
            return _response(401, {"message": "control rejected"})
        return _response(200, {key: "admin"}) if headers.get("Authorization") else controls[mode]

    monkeypatch.setattr(web_panels, "HttpSessionPool", lambda **_: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(web_panels, "_get", get)
    context = SimpleNamespace(
        args=SimpleNamespace(timeout=1, secure=False, _proxy_config=None),
        credential=SimpleNamespace(username="admin", password="candidate"),
    )
    original = {"ui_product": product, "ui": {"endpoint": "http://qa.invalid"}}
    result = web_panels.authenticate_panel(context, original)
    assert result["provided_credentials_ok"] is expected
    assert result["credential_state"] == ("valid" if expected else "unverified")
    assert calls[0][1]["Authorization"].startswith("Basic ")
    assert calls[1][1] == {}
    assert len(calls) == (4 if expected else 2)
    if mode in {"unavailable", "truncated_denial", "transport_denial"}:
        assert long_cause in result["ui"]["credential_proof"]
    assert "session_authorization" not in original["ui"]
