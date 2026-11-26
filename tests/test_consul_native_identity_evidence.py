"""An observable token-self object is not automatically this token's identity."""

from __future__ import annotations

import ipaddress
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.consul import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_http_fixtures import profile_token, response
from scripts.profile_module_performance import BASE_IP, Fixture


@pytest.mark.parametrize("carrier", [None, "matching", "neutral"])
def test_consul_identity_without_secret_cannot_verify_a_candidate(monkeypatch: Any, carrier: str | None) -> None:
    calls = []

    def read(*args: Any, **kwargs: Any) -> tuple[Any, ...]:
        calls.append(kwargs.get("headers"))
        return 200, {"AccessorID": "public-identity", "Description": "public", "Local": False}, None, False, False

    monkeypatch.setattr(actions, "_consul_get_json_any", read)
    headers = [("X-Consul-Token", "candidate")] if carrier == "matching" else [("X-Tenant", "qa")] if carrier else []
    with custom_http_headers(headers):
        result = actions._acl_token_self_probe(
            "localhost", 8500, 1, scheme="http", insecure=False, headers={"X-Consul-Token": "candidate"}
        )
    assert result["ok"] is None and result["accessor_id"] is None
    assert "SecretID" in result["error"]
    assert calls == [{"X-Consul-Token": "candidate"}], "Do not introduce extra unauthenticated fallback or attempts"


@pytest.mark.parametrize("secret,expected", [("candidate", True), ("other", None), (None, None), (["candidate"], None)])
def test_consul_exact_native_secret_proof_has_typed_ownership(
    monkeypatch: Any, secret: Any, expected: bool | None
) -> None:
    monkeypatch.setattr(
        actions,
        "_consul_get_json_any",
        lambda *a, **k: (
            200,
            {"AccessorID": "native-accessor", "SecretID": secret, "Local": False},
            None,
            False,
            False,
        ),
    )
    result = actions._acl_token_self_probe(
        "localhost", 8500, 1, scheme="http", insecure=False, headers={"X-Consul-Token": "candidate"}
    )
    assert result["ok"] is expected
    assert result["accessor_id"] == ("native-accessor" if expected is True else None)


class PublicIdentity(Fixture):
    def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
        if method == "GET" and path == "/v1/acl/token/self":
            return response(200, {"AccessorID": "public-identity", "Description": "public", "Local": False})
        return super()._http_reply(method, path, headers, body, host)


def _run(peers: list[Fixture]) -> dict[int, dict[str, Any]]:
    args = parse_args(
        [
            "consul",
            "-t",
            ",".join(f"http://127.0.0.1:{p.port}" for p in peers),
            "--token",
            profile_token("consul", "valid"),
            "--keys",
            "--services",
            "--agents",
            "--workers",
            "2",
            "--timeout",
            "1",
        ]
    )
    runner = AuditCommandRunner(args=args, spec=stage.build_consul_spec(args), emit_line=lambda _: None)
    try:
        result = runner.run_plan(stage.build_consul_plan(args))
        assert result.detected_count == len(result.records) == len(peers)
        return {r["port"]: r for r in result.records}
    finally:
        runner._close_all_lifecycle_states()


def test_consul_public_identity_keeps_read_scopes_but_not_token_proof() -> None:
    peer = PublicIdentity(
        "consul",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer])[peer.port]
        assert record["is_consul"] is True and record["auth_valid"] is None and record["auth_identity_ok"] is None
        assert record["token"] == profile_token("consul", "valid")
        assert record["auth_scopes"]["kv"]["ok"] is True and record["auth_scopes"]["kv"]["count"] == 3
        assert "SecretID" in record["auth_identity_error"]
    finally:
        peer.close()


@pytest.mark.parametrize("public_first", [True, False])
def test_consul_public_and_native_identities_do_not_cross_targets(public_first: bool) -> None:
    peers = [
        factory(
            "consul",
            {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
            0,
            False,
            mode="credentials",
            auth_case="valid",
            bind_host="127.0.0.1",
        )
        for factory in (PublicIdentity, Fixture)
    ]
    try:
        records = _run(peers if public_first else list(reversed(peers)))
        assert records[peers[0].port]["auth_valid"] is None
        assert records[peers[1].port]["auth_valid"] is True
        assert all(r["token"] == profile_token("consul", "valid") for r in records.values())
    finally:
        for peer in reversed(peers):
            peer.close()
