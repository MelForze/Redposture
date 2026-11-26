"""Prepared bad-tail controls: only parsed closed fields of the same object."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.data_discovery import prepare_discovery_request
from redposture_core.modules.nexus.discover import discover_repository_configuration
from redposture_core.modules.registry import actions, stage
from redposture_core.storage_discovery import DiscoveryCollector
from tests.test_nexus_repository_configuration import DETAIL, PRIOR, detail, repository, source

CLOSED_URI = "https://qa:qa-complete-prefix!42@upstream.invalid/repository"
OLD_VALUE = "qa-legacy-asset-before-detail!42"
OPEN_VALUE = "qa-unfinished-value-not-a-finding!42"
ARRAY_VALUE = "qa-value-in-unclosed-array-item!42"


def run_partial(
    mode: str, *, identity: str = "matching", tail_kind: str = "open_password", transport: str = "stream"
) -> tuple[dict[str, Any], list[str]]:
    value = detail()
    value["proxy"]["remoteUrl"] = CLOSED_URI
    if identity == "foreign":
        value["name"] = "other"
    elif identity == "missing":
        del value["type"]
    head = json.dumps(value).encode()[:-1]
    tail = (
        b',"items":[{"password":' + json.dumps(ARRAY_VALUE).encode() + b',"unfinished":'
        if tail_kind == "array_item"
        else b',"password":"' + OPEN_VALUE.encode()
    )
    if mode == "malformed":
        tail = b',"tail":!}'
    elif mode == "invalid_utf8":
        tail = b',"tail":"\xff"}'
    calls: list[str] = []

    class Pool:
        def request_stream(self, method: str, url: str, **kwargs: Any) -> Any:
            assert method == "GET"
            calls.append(url)
            kwargs["on_response"](200, {})
            error = "connection reset by peer" if mode == "transport" else None
            truncated = mode in {"transport", "truncated"}
            try:
                # The URI and identity are fully parsed before a later chunk
                # fails. This does not require recovering bytes a decoder never
                # accepted or repairing an unfinished scalar/array item.
                kwargs["on_chunk"](head)
                kwargs["on_chunk"](tail)
            except (ValueError, UnicodeError) as exc:
                # Match the real pool's callback-exception-to-error boundary.
                error = str(exc)
                truncated = True
            return SimpleNamespace(error=error, truncated=truncated)

    def get(path: str, _cap: int) -> Any:
        if transport == "stream":
            return actions._http_request("qa.invalid", 8081, "GET", path, 1, response_size_cap=_cap)
        calls.append(path)
        assert mode != "invalid_utf8", "UTF8 control intentionally uses already-parsed earlier chunks"
        headers = {"x-redposture-truncated": "true"} if mode == "truncated" else {}
        return 200, head + tail, headers, "connection reset by peer" if mode == "transport" else None

    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8081,
        args=SimpleNamespace(discover_time=30, timeout=1),
        lifecycle_state=actions.RegistryLifecycleState(
            http=cast(Any, Pool()), host="qa.invalid", port=8081, scheme="http"
        )
        if transport == "stream"
        else None,
    )
    collector = DiscoveryCollector("nexus", ctx, PRIOR)
    collector.add("nexus/repository/qa/asset/legacy.env", {"password": OLD_VALUE})
    assert discover_repository_configuration(collector, get, ctx, repository())
    return collector.result(), calls


@pytest.mark.parametrize("mode", ["transport", "truncated", "malformed", "invalid_utf8"])
def test_matching_identity_keeps_closed_uri_and_completed_legacy_asset_before_later_failure(mode: str) -> None:
    report, calls = run_partial(mode)
    values = {item["value"] for item in report["findings"]}
    assert {OLD_VALUE, CLOSED_URI} <= values
    assert OPEN_VALUE not in values and ARRAY_VALUE not in values
    finding = next(item for item in report["findings"] if item["value"] == CLOSED_URI)
    assert finding["object_path"] == "$.nexus/repository/qa/configuration.proxy.remoteUrl"
    row = source(report)
    assert row["requested"] == 1 and row["read"] == row["denied"] == 0 and not row["complete"]
    assert report["status"] == "partial" and len(calls) == (2 if mode == "transport" else 1)


@pytest.mark.parametrize("mode", ["transport", "truncated", "malformed", "invalid_utf8"])
@pytest.mark.parametrize("identity", ["missing", "foreign"])
def test_unproven_partial_identity_does_not_publish_uri_or_lose_earlier_asset(mode: str, identity: str) -> None:
    report, calls = run_partial(mode, identity=identity)
    assert {item["value"] for item in report["findings"]} == {OLD_VALUE}
    assert source(report)["read"] == 0 and not source(report)["complete"]
    assert len(calls) == (2 if mode == "transport" else 1)


@pytest.mark.parametrize("mode", ["transport", "truncated"])
def test_closed_scalar_inside_unfinished_array_item_is_not_repaired_into_finding(mode: str) -> None:
    report, _ = run_partial(mode, tail_kind="array_item")
    values = {item["value"] for item in report["findings"]}
    assert {OLD_VALUE, CLOSED_URI} <= values
    assert ARRAY_VALUE not in values
    assert not source(report)["complete"]


@pytest.mark.parametrize("mode", ["transport", "truncated", "malformed"])
def test_capped_transport_also_keeps_only_validated_closed_fields(mode: str) -> None:
    report, calls = run_partial(mode, transport="capped")
    values = {item["value"] for item in report["findings"]}
    assert {OLD_VALUE, CLOSED_URI} <= values and OPEN_VALUE not in values
    assert source(report)["read"] == 0 and not source(report)["complete"]
    assert len(calls) == 1


@pytest.mark.parametrize("status", [401, 403])
def test_detail_access_denial_with_empty_transport_error_does_not_change_completed_authentication(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    from redposture_core.modules.registry import actions

    # Exercise the production registry data/discovery caller, preserving its
    # completed actor result. Denial here concerns config, not authentication.
    args = parse_args(
        [
            "nexus",
            "-t",
            "qa.invalid:8081",
            "-u",
            "qa_reader",
            "-p",
            "dummy-password",
            "--discover",
            "--repository",
            "qa",
        ]
    )
    prepare_discovery_request(args)
    base = {
        **PRIOR,
        "host": "qa.invalid",
        "port": 8081,
        "auth_required": True,
        "provided_credentials_ok": True,
        "credential_verified": True,
        "effective_username": "qa_reader",
    }
    record = AuditRecord.from_mapping(base, module="nexus")
    monkeypatch.setattr(actions, "collect_registry_data", lambda _ctx, prior, _opts: prior.to_dict())

    def http(_host: str, _port: int, method: str, path: str, _timeout: float, **kwargs: Any) -> Any:
        assert method == "GET" and kwargs["headers"] == actions._auth_headers("qa_reader", "dummy-password", None)
        if path == "/service/rest/v1/repositories":
            return 200, json.dumps([repository()]).encode(), {}, None
        if path.startswith("/service/rest/v1/components?"):
            return 200, b'{"items":[],"continuationToken":null}', {}, None
        assert path == DETAIL
        return status, b'{"password":"qa-denied-body!42"}', {}, ""

    monkeypatch.setattr(actions, "_http_request", http)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8081,
        target=None,
        args=args,
        credential=SimpleNamespace(username="qa_reader", password="dummy-password", token=None),
    )
    spec = stage.build_registry_spec(args, product="nexus")
    assert spec.data is not None
    result = spec.data(ctx, record).to_dict()
    for key in ("status", "auth_required", "provided_credentials_ok", "credential_verified", "effective_username"):
        assert result[key] == base[key]
    row = source(result["content_discovery"])
    assert row["read"] == 0 and row["denied"] == 1 and not row["complete"]
