"""An operator header must not authenticate a different submitted credential."""

from __future__ import annotations

import asyncio
import base64
import importlib
import ipaddress
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.http_headers import custom_http_headers
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_contracts import accepted_claim
from scripts.performance_http_fixtures import profile_pair, profile_token, response
from scripts.profile_module_performance import BASE_IP, Fixture, module_options

TOKEN_HEADERS = {
    "vault": ("X-Vault-Token", ""),
    "nomad": ("X-Nomad-Token", ""),
    "jupyter": ("Authorization", "token "),
    "consul": ("X-Consul-Token", ""),
    "kubeapi": ("Authorization", "Bearer "),
    "qdrant": ("api-key", ""),
    "gitlab": ("PRIVATE-TOKEN", ""),
    "keycloak": ("Authorization", "Bearer "),
}
PAIR_MODULES = ("airflow", "grafana", "jenkins", "rabbitmq", "elastic", "harbor", "nexus", "docker-registry")


def _header(module: str, valid: bool) -> tuple[str, str]:
    if module in TOKEN_HEADERS:
        name, prefix = TOKEN_HEADERS[module]
        return name, prefix + profile_token(module, "valid" if valid else "invalid")
    user, password = profile_pair(module, "credentials", "valid" if valid else "invalid")
    return "Authorization", "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


@pytest.mark.parametrize("module", (*PAIR_MODULES, *TOKEN_HEADERS))
def test_custom_header_fixture_has_independent_protected_baseline(module: str, record_property: Any) -> None:
    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peer = Fixture(module, {index: "positive"}, 0, False, mode="credentials", auth_case="valid", bind_host="127.0.0.1")
    runner = None
    try:
        args = parse_args(
            module_options(module, "credentials", f"http://127.0.0.1:{peer.port}", 0.3, auth_case="valid")
            + ["--format", "json", "--workers", "1"]
        )
        stage = importlib.import_module(f"redposture_core.modules.{module.replace(chr(45), chr(95))}.stage")
        factory = module.replace("-", "_")
        if module in {"vault", "nomad", "jupyter"}:
            assert stage.policy.validate_args(args, Console(no_color=True)) is None
        runner = AuditCommandRunner(
            args=args, spec=getattr(stage, f"build_{factory}_spec")(args), emit_line=lambda _: None
        )
        result = runner.run_plan(getattr(stage, f"build_{factory}_plan")(args))
        record_property("baseline", repr(result.records))
        assert result.detected_count == 1 and len(result.records) == 1
        assert result.records[0]["auth_required"] is not False
        assert accepted_claim(result.records[0])
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


@pytest.mark.parametrize("module", (*PAIR_MODULES, *TOKEN_HEADERS))
@pytest.mark.parametrize("override_valid", [True, False])
def test_shadowed_credential_has_no_valid_or_invalid_verdict(
    module: str, override_valid: bool, record_property: Any, monkeypatch: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    # The user withdrew -H/--header. Preserve this matrix as an explicit
    # command-boundary regression, not a claim that old internal overrides
    # were repaired in every producer. Unsupported input never reaches a scan.
    from redposture_core import cli

    name, value = _header(module, override_valid)
    options = module_options(
        module, "credentials", "http://127.0.0.1:1", 0.3, auth_case="invalid" if override_valid else "valid"
    )
    if module in PAIR_MODULES and override_valid:
        options[options.index("-u") + 1] = profile_pair(module, "credentials", "valid")[0]
    dispatched: list[bool] = []

    def dispatch(*_args: Any, **_kwargs: Any) -> int:
        dispatched.append(True)
        return 0

    monkeypatch.setattr(cli, "_run_command", dispatch)
    with pytest.raises(SystemExit) as error:
        cli.main(options + ["-H", f"{name}: {value}"])
    record_property("scope", "retired operator-header CLI; no request or credential verdict")
    assert error.value.code == 2 and not dispatched
    assert "-H" in capsys.readouterr().err


@pytest.mark.parametrize("override_valid", [True, False])
def test_qdrant_legacy_header_context_keeps_read_source_separate(override_valid: bool) -> None:
    from redposture_core.modules.qdrant import actions

    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peer = Fixture(
        "qdrant", {index: "positive"}, 0, False, mode="credentials", auth_case="valid", bind_host="127.0.0.1"
    )
    header = _header("qdrant", override_valid)
    try:
        with custom_http_headers([header]):
            record = actions._audit_qdrant_host(
                "127.0.0.1",
                peer.port,
                0.3,
                0,
                api_key=profile_token("qdrant", "invalid" if override_valid else "valid"),
                show_collections=True,
                dump_requested=False,
                collection_name=None,
                ssrf_urls=None,
            )
        assert record["is_qdrant"] is True
        assert record["auth_required"] is None and record["anonymous_access"] is None
        assert record["provided_credentials_ok"] is None and record["api_key_access"] is None
        assert record["http_auth_context"]["source"] == "custom_headers"
        assert record["http_auth_context"]["request_access"] == ("allowed" if override_valid else "denied")
        if override_valid:
            assert record["collections_source"] == "custom_headers"
            assert record["collections_count"] == 3
    finally:
        peer.close()


@pytest.mark.parametrize(
    ("verdict", "marker", "fragment", "color"),
    [(None, "[*]", "API key unverified", "orange"), (False, "[-]", "API key rejected", "white")],
)
def test_qdrant_header_text_palette_and_json_keep_verdict_scope(
    verdict: bool | None, marker: str, fragment: str, color: str, capsys: pytest.CaptureFixture[str]
) -> None:
    from redposture_core.modules.qdrant import actions

    class Painter:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def _paint(self, text: str, name: str, _stream: Any) -> str:
            self.calls.append((text, name))
            return text

        def plain(self, _line: str) -> None:
            pass

    record = {
        "host": "localhost",
        "port": 6333,
        "status": "unknown_auth",
        "auth_required": None,
        "api_key_provided": True,
        "provided_credentials_ok": verdict,
        "http_auth_context": {"source": "custom_headers", "reason": "full scope detail " * 100},
    }
    line = actions._format_record(record, "txt")
    assert marker in line and fragment in line
    assert "[+]" not in line and "\x1b" not in line
    painter = Painter()
    assert actions._render_colored_qdrant_line(painter, line)
    assert any(fragment in text and painted == color for text, painted in painter.calls)
    assert actions._render_colored_qdrant_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    import json

    assert json.loads(actions._format_record(record, "json")) == record
    painter.calls.clear()
    assert actions._render_colored_qdrant_line(painter, actions._format_detect_record(record, "txt"))
    assert any("auth required:unknown" in text and painted == "orange" for text, painted in painter.calls)


@pytest.mark.parametrize("allowed_first", [True, False])
def test_qdrant_custom_header_read_evidence_does_not_cross_targets(allowed_first: bool) -> None:
    from redposture_core.modules.qdrant import stage

    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peers = [
        Fixture("qdrant", {index: "positive"}, 0, False, mode="credentials", auth_case=kind, bind_host="127.0.0.1")
        for kind in ("valid", "invalid")
    ]
    runner = None
    try:
        ordered = peers if allowed_first else list(reversed(peers))
        targets = ",".join(f"http://127.0.0.1:{peer.port}" for peer in ordered)
        args = parse_args(
            module_options("qdrant", "credentials", targets, 0.3, auth_case="invalid")
            + ["--format", "json", "--workers", "2", "--collections"]
        )
        runner = AuditCommandRunner(args=args, spec=stage.build_qdrant_spec(args), emit_line=lambda _: None)
        with custom_http_headers([_header("qdrant", True)]):
            result = runner.run_plan(stage.build_qdrant_plan(args))
        assert result.detected_count == len(result.records) == 2
        records = {record["port"]: record for record in result.records}
        assert records[peers[0].port]["collections_count"] == 3
        assert records[peers[0].port]["http_auth_context"]["request_access"] == "allowed"
        assert records[peers[1].port]["collections_count"] is None
        assert records[peers[1].port]["http_auth_context"]["request_access"] == "denied"
        assert all(
            record["provided_credentials_ok"] is None and record["anonymous_access"] is None
            for record in records.values()
        )
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        for peer in reversed(peers):
            peer.close()


@pytest.mark.parametrize("valid", [True, False])
@pytest.mark.parametrize("legacy", [True, False])
def test_qdrant_matching_header_preserves_explicit_rejection_without_inventing_anonymity(
    valid: bool, legacy: bool
) -> None:
    from redposture_core.modules.qdrant import actions, stage

    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peer = Fixture(
        "qdrant", {index: "positive"}, 0, False, mode="credentials", auth_case="valid", bind_host="127.0.0.1"
    )
    runner = None
    try:
        token = profile_token("qdrant", "valid" if valid else "invalid")
        with custom_http_headers([("api-key", token)]):
            if legacy:
                record = actions._audit_qdrant_host(
                    "127.0.0.1",
                    peer.port,
                    0.3,
                    0,
                    api_key=token,
                    show_collections=True,
                    dump_requested=False,
                    collection_name=None,
                    ssrf_urls=None,
                )
            else:
                args = parse_args(
                    module_options(
                        "qdrant",
                        "credentials",
                        f"http://127.0.0.1:{peer.port}",
                        0.3,
                        auth_case="valid" if valid else "invalid",
                    )
                    + ["--format", "json", "--workers", "1"]
                )
                runner = AuditCommandRunner(args=args, spec=stage.build_qdrant_spec(args), emit_line=lambda _: None)
                record = runner.run_plan(stage.build_qdrant_plan(args)).records[0]
        assert record["provided_credentials_ok"] is (None if valid else False)
        assert record["api_key_access"] is (None if valid else False)
        assert record["auth_required"] is None and record["anonymous_access"] is None
        assert not record["http_auth_context"]["replaced_header_names"]
        assert record["http_auth_context"]["request_access"] == ("allowed" if valid else "denied")
        if not valid:
            assert "anonymous control" not in str(record.get("credential_verification_reason") or "")
        line = actions._format_record(record, "txt")
        assert ("API key unverified" if valid else "API key rejected") in line
        assert "[+]" not in line
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


def test_qdrant_header_late_verifier_failure_keeps_completed_catalogue() -> None:
    from redposture_core.modules.qdrant import stage

    class Peer(Fixture):
        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/collections":
                calls.append(path)
                if len(calls) > 1:
                    return response(503, {"status": {"error": "late verifier unavailable; catalogue already read"}})
            return super()._http_reply(method, path, headers, body, host)

    calls: list[str] = []
    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peer = Peer("qdrant", {index: "positive"}, 0, False, mode="credentials", auth_case="valid", bind_host="127.0.0.1")
    runner = None
    try:
        args = parse_args(
            module_options("qdrant", "credentials", f"http://127.0.0.1:{peer.port}", 0.3, auth_case="invalid")
            + ["--format", "json", "--workers", "1", "--collections"]
        )
        runner = AuditCommandRunner(args=args, spec=stage.build_qdrant_spec(args), emit_line=lambda _: None)
        with custom_http_headers([_header("qdrant", True)]):
            record = runner.run_plan(stage.build_qdrant_plan(args)).records[0]
        assert len(calls) >= 2
        assert record["collections_count"] == 3 and record["collections_source"] == "custom_headers"
        assert record["provided_credentials_ok"] is None and record["api_key_access"] is None
        assert record["http_auth_context"]["request_access"] == "unknown"  # Latest request, not the earlier read.
        assert record["collections_list_error"] == "late verifier unavailable; catalogue already read"
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


@pytest.mark.parametrize("allowed", [True, False])
def test_qdrant_custom_header_sync_async_detection_parity(allowed: bool) -> None:
    from redposture_core.modules.qdrant import stage
    from tests.test_state_evidence_runtime_lifecycle import target

    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peer = Fixture(
        "qdrant", {index: "positive"}, 0, False, mode="credentials", auth_case="valid", bind_host="127.0.0.1"
    )
    runner = None
    try:
        args = parse_args(
            module_options("qdrant", "credentials", f"http://127.0.0.1:{peer.port}", 0.3, auth_case="invalid")
            + ["--format", "json", "--workers", "1"]
        )
        runner = AuditCommandRunner(args=args, spec=stage.build_qdrant_spec(args), emit_line=lambda _: None)
        with custom_http_headers([_header("qdrant", allowed)]):
            sync = runner._run_detect_with_state("127.0.0.1", peer.port, target(peer.port), None)
            runner._close_lifecycle_state(sync.lifecycle_state)
            native = asyncio.run(runner._run_async_detect_with_state("127.0.0.1", peer.port, target(peer.port), None))
        assert native is not None
        left, right = sync.record.to_dict(), native.record.to_dict()
        fields = (
            "is_qdrant",
            "auth_required",
            "anonymous_access",
            "status",
            "version",
            "collections_count",
            "collections_source",
            "http_auth_context",
            "auth_inference_error",
        )
        assert {k: left.get(k) for k in fields} == {k: right.get(k) for k in fields}
        assert left["is_qdrant"] is True and left["auth_required"] is None
        assert left["http_auth_context"]["request_access"] == ("allowed" if allowed else "denied")
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()
