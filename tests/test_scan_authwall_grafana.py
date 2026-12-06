"""Public bootdata is identity metadata, independent of protected auth APIs."""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.detection_io import DetectCall
from redposture_core.modules.grafana import actions


def bootdata_document(*, hidden=False):
    return {
        "user": {"isSignedIn": False},
        "assets": {"jsFiles": [{"filePath": "public/build/app.qa.js"}]},
        "settings": {
            "appUrl": "http://qa.invalid/",
            "appSubUrl": "",
            "datasources": {},
            "auth": {"disableLogin": False},
            "buildInfo": {
                "version": "" if hidden else "13.1.0",
                "versionString": "Grafana" if hidden else "Grafana v13.1.0",
                "hideVersion": hidden,
                "commit": "1234567abcdef",
                "buildstamp": 1790000000,
                "edition": "oss",
            },
        },
    }


@pytest.mark.parametrize("hidden", [False, True])
def test_typed_bootdata_proves_identity_while_preserving_hidden_version(hidden):
    assert actions._grafana_bootdata_identity(200, json.dumps(bootdata_document(hidden=hidden))) == (
        True,
        None if hidden else "13.1.0",
    )


@pytest.mark.parametrize(
    "path,value",
    [
        ("user", None),
        ("assets.jsFiles", []),
        ("assets.jsFiles", ["app.js"]),
        ("settings.auth.disableLogin", 0),
        ("settings.datasources", []),
        ("settings.buildInfo.versionString", "Other v13.1.0"),
        ("settings.buildInfo.versionString", "Grafana v11.0.0"),
        ("settings.buildInfo.commit", "unknown"),
        ("settings.buildInfo.buildstamp", True),
        ("settings.buildInfo.version", "invalid"),
    ],
)
def test_incomplete_wrong_brand_or_incoherent_bootdata_is_never_identity(path, value):
    doc = copy.deepcopy(bootdata_document())
    current = doc
    parts = path.split(".")
    for key in parts[:-1]:
        current = current[key]
    current[parts[-1]] = value
    assert actions._grafana_bootdata_identity(200, json.dumps(doc)) == (False, None)


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500])
def test_bootdata_error_status_never_becomes_product_proof(status):
    assert actions._grafana_bootdata_identity(status, json.dumps(bootdata_document())) == (False, None)


def test_sync_and_native_continuation_use_identical_authwall_decision(monkeypatch):
    calls = []

    def request(host, port, path, timeout):
        calls.append(path)
        return (200, json.dumps(bootdata_document()), {}) if path == "/bootdata" else (401, "denied", {})

    monkeypatch.setattr(actions, "_http_request", request)
    monkeypatch.setattr(actions, "_infer_grafana_auth_required", lambda *a, **k: None)
    ctx = SimpleNamespace(
        host="qa.invalid", port=3000, lifecycle_state=None, args=SimpleNamespace(timeout=0.5, retries=0)
    )
    options = {"show_datasources": False, "check_urls": []}
    sync = actions.detect_grafana(ctx, options)
    sync_calls = list(calls)
    calls.clear()
    steps = actions._ASYNC_DETECT_STEPS[actions.detect_grafana](ctx, options)
    try:
        step = next(steps)
        while True:
            assert isinstance(step, DetectCall)
            step = steps.send(step.function(*step.args, **step.kwargs))
    except StopIteration as finished:
        native = finished.value
    finally:
        steps.close()
    assert sync_calls == calls
    assert calls[:3] == ["/api/health", "/login", "/bootdata"]
    for record in (sync, native):
        assert record["is_grafana"] is True and record["server_version"] == "13.1.0"
        assert record["auth_required"] is None and not record["provided_credentials"]


def test_clean_foreign_http_does_not_get_an_additional_bootdata_request(monkeypatch):
    calls = []

    def request(host, port, path, timeout):
        calls.append(path)
        return 404, "not found", {}

    monkeypatch.setattr(actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="qa.invalid", port=3000, lifecycle_state=None, args=SimpleNamespace(timeout=0.5, retries=0)
    )
    assert actions.detect_grafana(ctx, {"show_datasources": False, "check_urls": []})["is_grafana"] is False
    assert calls == ["/api/health", "/login"]


@pytest.mark.parametrize(
    "flags", [{"truncated": True}, {"error": "EOF"}, {"redirect_history": ("https://elsewhere.invalid/bootdata",)}]
)
def test_unclean_bootdata_cannot_replace_the_original_api_origin(flags):
    from redposture_core.clients.http_api import HttpResponse
    from tests.test_http_effective_origin import SequencePool

    class TrackingPool(SequencePool):
        def request(self, _method: str, url: str, **_kwargs: Any) -> HttpResponse:
            self.options = _kwargs
            return super().request(_method, url, **_kwargs)

    previous = vars(actions._THREAD_LOCAL_HTTP).copy()
    state = actions.GrafanaLifecycleState(scheme="https", host="qa.invalid", port=3443)
    pool = TrackingPool(
        [
            HttpResponse(
                200,
                json.dumps(bootdata_document()).encode(),
                {},
                final_url="https://elsewhere.invalid/bootdata",
                **flags,
            )
            for _ in range(2)
        ]
    )
    state.http = cast(Any, pool)
    actions._activate_grafana_transport(state)
    try:
        with pytest.raises((OSError, ValueError)):
            actions._http_request("qa.invalid", 3443, "/bootdata", 0.5)
        assert (state.scheme, state.host, state.port) == ("https", "qa.invalid", 3443)
        assert pool.options["response_size_cap"] == actions._DETECT_RESPONSE_CAP
        assert pool.options["allow_cross_origin_redirects"] is False
        assert len(pool.calls) == (2 if flags.get("error") else 1)
    finally:
        state.close()
        vars(actions._THREAD_LOCAL_HTTP).clear()
        vars(actions._THREAD_LOCAL_HTTP).update(previous)


def test_recursive_bootdata_cannot_escape_the_metadata_validator():
    body = "[" * 1500 + "0" + "]" * 1500
    assert actions._grafana_bootdata_identity(200, body) == (False, None)
