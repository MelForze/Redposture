"""Unexecuted proposed policy boundary; root must approve expected scope first."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core import web_panels
from tests.test_web_panels import _FIXTURES, _response


@pytest.mark.parametrize(
    "body,final_path,expected",
    [
        ("<html>temporary upstream response</html>", "/browser/", None),
        ("<html><script>pgadmin.browser</script></html>", "/browser/", False),
        ("<html>login_user</html>", "/login", True),
    ],
    ids=["generic200-not-protected-read", "existing-authenticated-browser-marker", "login-redirect-gate"],
)
def test_actual_pgadmin_detector_keeps_product_but_requires_its_own_anonymous_browser_context(
    monkeypatch, body, final_path, expected
):
    routes = dict(_FIXTURES["postgres"])
    calls = []
    base = "http://qa.invalid:5050"

    def get(_pool, _base, path, **_kwargs):
        calls.append(path)
        if path == "/browser/":
            return _response(200, body, final_url=base + final_path)
        return routes.get(path, _response(404, {}))

    monkeypatch.setattr(web_panels, "HttpSessionPool", lambda **_kwargs: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(web_panels, "_get", get)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=5050,
        target=SimpleNamespace(scheme="http", path="", explicit_port=5050),
        args=SimpleNamespace(timeout=1, secure=False, _proxy_config=None),
        lifecycle_state=None,
    )
    result = web_panels.detect_panel("postgres", ctx)
    assert result is not None and result["ui_product"] == "pgadmin"
    assert result["is_ui"] is True and result["detection_status"] == "confirmed"
    assert result["auth_required"] is expected and result["ui"]["auth_required"] is expected
    assert result["ui"]["anonymous_read"] is None
    assert result.get("provided_credentials_ok") is not True
    assert calls == ["/login", "/misc/ping", "/browser/"]
