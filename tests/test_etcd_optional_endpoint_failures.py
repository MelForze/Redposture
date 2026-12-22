"""A confirmed etcd version survives failures of independent API probes."""

from __future__ import annotations

import urllib.error
from typing import Any, cast

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.etcd import actions

_V2 = "/v2/keys?recursive=true"
_AUTH = "/v3/auth/status"
_RANGE = "/v3/kv/range"


@pytest.mark.parametrize("faults", [(_V2,), (_AUTH,), (_RANGE,), (_V2, _AUTH, _RANGE)])
def test_optional_probe_failure_keeps_identity_and_unknown_access(
    monkeypatch: pytest.MonkeyPatch, faults: tuple[str, ...]
) -> None:
    def request(_host: str, _port: int, _method: str, path: str, _timeout: float, **_kwargs: Any) -> tuple[int, str]:
        if path == "/version":
            return 200, '{"etcdserver":"3.5.14","etcdcluster":"3.5.0"}'
        if path in faults:
            raise urllib.error.URLError(f"controlled failure at {path}")
        return (404, "{}") if path == _V2 else (503, "{}")

    monkeypatch.setattr(actions, "_http_json_request", request)
    record = actions._audit_etcd_host("fixture.invalid", 2379, 1, 0, False, False, None)
    assert record["is_etcd"] is True and record["server_version"] == "3.5.14"
    assert record["status"] == "unknown_auth" and record["auth_required"] is None
    assert record["api_has_access"] == {"v2": None, "v3": None}
    assert record["key_count"] is None and "controlled failure" in record["error"]
    assert record["credential_attempts"] == []


def test_failed_optional_auth_status_does_not_discard_successful_range(monkeypatch: pytest.MonkeyPatch) -> None:
    def request(_host: str, _port: int, _method: str, path: str, _timeout: float, **_kwargs: Any) -> tuple[int, str]:
        if path == "/version":
            return 200, '{"etcdserver":"3.5.14","etcdcluster":"3.5.0"}'
        if path == _AUTH:
            raise urllib.error.URLError("controlled auth status failure")
        if path == _RANGE:
            return 200, '{"header":{"revision":"3"},"count":"0"}'
        return 404, "{}"

    monkeypatch.setattr(actions, "_http_json_request", request)
    record = actions._audit_etcd_host("fixture.invalid", 2379, 1, 0, False, False, None)
    assert record["is_etcd"] is True and record["status"] == "open_no_auth"
    assert record["auth_required"] is False and record["api_has_access"]["v3"] is True
    assert record["key_count"] == 0


def test_optional_failure_does_not_invent_etcd_without_version_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    def request(_host: str, _port: int, _method: str, path: str, _timeout: float, **_kwargs: Any) -> tuple[int, str]:
        if path == "/version":
            return 200, '{"version":"3.5.14"}'
        raise urllib.error.URLError("controlled failure without product proof")

    monkeypatch.setattr(actions, "_http_json_request", request)
    record = actions._audit_etcd_host("fixture.invalid", 2379, 1, 0, False, False, None)
    assert record["is_etcd"] is False and record["auth_required"] is None


def test_bad_redirect_from_confirmed_https_is_not_replaced_by_plaintext_error(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class Pool:
        def request(self, _method: str, url: str, **_kwargs: Any) -> HttpResponse:
            calls.append(url)
            assert len(calls) == 1, "a malformed HTTP redirect cannot justify a scheme downgrade"
            return HttpResponse(303, b"", {"Location": "https://["}, error="Invalid IPv6 URL", final_url=url)

    state = actions._EtcdHttpLifecycle(pool=cast(Any, Pool()), scheme="https", host="fixture.invalid", port=443)
    monkeypatch.setattr(actions._ETCD_HTTP_LOCAL, "state", state, raising=False)
    with pytest.raises(urllib.error.URLError, match="Invalid IPv6 URL"):
        actions._http_json_request("fixture.invalid", 443, "GET", _V2, 1)
    assert calls == ["https://fixture.invalid:443" + _V2]


@pytest.mark.parametrize("fault", [_V2, _AUTH, _RANGE])
@pytest.mark.parametrize("recovers", [True, False])
def test_optional_failure_preserves_existing_retry_opportunity(
    monkeypatch: pytest.MonkeyPatch, fault: str, recovers: bool
) -> None:
    calls: list[str] = []

    def request(_host: str, _port: int, _method: str, path: str, _timeout: float, **_kwargs: Any) -> tuple[int, str]:
        calls.append(path)
        if path == "/version":
            return 200, '{"etcdserver":"3.5.14","etcdcluster":"3.5.0"}'
        if path == fault and (not recovers or calls.count(fault) == 1):
            raise urllib.error.URLError("controlled transient/permanent failure")
        if path == _RANGE:
            return 200, '{"header":{"revision":"3"},"count":"3"}'
        return (404, "{}") if path == _V2 else (503, "{}")

    monkeypatch.setattr(actions, "_http_json_request", request)
    monkeypatch.setattr(actions, "_retry_delay", lambda _attempt: 0)
    record = actions._audit_etcd_host("fixture.invalid", 2379, 1, 1, False, False, None)
    assert calls.count("/version") == calls.count(fault) == 2
    assert record["is_etcd"] is True and record["server_version"] == "3.5.14"
    count = None if fault == _RANGE and not recovers else 3
    assert record["key_count"] == count
    assert record["auth_required"] is (None if count is None else False)
