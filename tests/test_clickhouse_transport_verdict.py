"""Real module pipeline with controlled connection outcomes.

This tests the utility's translation of a possible post-detection transport
failure; it does not accuse a vendor response/parser or fabricate a final record.
"""

from __future__ import annotations

import json

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.modules.clickhouse import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner


def _run_actual_pipeline(monkeypatch, fault):
    calls = []
    challenge = actions._ChProbeError(
        "Code: 516. Authentication failed", kind="auth", confirms_service=True, auth_required=True, code=516
    )
    transport = actions._ChProbeError("connection reset during authenticated startup", kind="transport", retryable=True)

    def connect(protocol, host, port, timeout, username, password, **kwargs):
        calls.append(("detect", protocol, host, port, timeout, username, kwargs.get("database")))
        # A preceding real product-specific challenge can complete detection
        # before the candidate's distinct connection is reset.
        assert (username, password) == ("default", "")
        return None, challenge

    def operational(protocol, host, port, timeout, username, password, database, **_kwargs):
        calls.append(("auth", protocol, host, port, timeout, username, database))
        assert (username, password) == ("qa-user", "qa-secret")
        return None, challenge if fault == "rejected" else transport

    monkeypatch.setattr(actions, "_connect_and_probe", connect)
    monkeypatch.setattr(actions, "_open_operational_session", operational)
    monkeypatch.setattr(actions, "_query_rows", lambda *_a, **_k: pytest.fail("no SQL without a usable session"))
    args = parse_args(
        [
            "clickhouse",
            "-t",
            "qa.invalid:9000",
            "-u",
            "qa-user",
            "-p",
            "qa-secret",
            "--protocol",
            "native",
            "--timeout",
            "1",
            "--retries",
            "0",
            "--no-color",
        ]
    )
    spec = stage.build_clickhouse_spec(args)
    assert spec.detect is not None and spec.auth is not None and spec.data is not None
    lines = []
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lines.append)
    result = runner.run_plan(stage.build_clickhouse_plan(args))
    assert result.record_count == 1 and result.detected_count == 1
    assert [(r[0], r[1], r[2], r[3], r[4], r[5]) for r in calls] == [
        ("detect", "native", "qa.invalid", 9000, 1.0, "default"),
        ("auth", "native", "qa.invalid", 9000, 1.0, "qa-user"),
    ]
    assert all(r[6] == "default" for r in calls)
    return json.loads(json.dumps(result.records[0])), lines


@pytest.mark.parametrize("fault,expected", [("transport", None), ("rejected", False)])
def test_actual_pipeline_typed_attempt_separates_transport_from_explicit_auth_rejection(monkeypatch, fault, expected):
    public, _lines = _run_actual_pipeline(monkeypatch, fault)
    assert public["is_clickhouse"] is True and public["auth_required"] is True
    assert public["provided_credentials_ok"] is expected
    assert public["auth_status"] == ("error" if fault == "transport" else "rejected")
    assert "auth_attempts" not in public
    assert len(public["credential_attempts"]) == 1
    assert public["credential_attempts"][0]["ok"] is expected
    assert public["credential_attempts"][0]["username"] == "qa-user"
    assert "\x1b" not in json.dumps(public)


def test_actual_module_renderer_does_not_mark_transport_failure_as_rejected_pair(monkeypatch):
    public, lines = _run_actual_pipeline(monkeypatch, "transport")
    assert public["provided_credentials_ok"] is None
    assert "connection reset during authenticated startup" in str(public["error"])
    assert not any("[-] qa-user:qa-secret" in line for line in lines)
    assert any("[*] qa-user:qa-secret" in line and "unverified" in line.lower() for line in lines)
    assert all("\x1b" not in line for line in lines)


@pytest.mark.parametrize("fault,expected", [("transport", None), ("rejected", False)])
def test_legacy_direct_caller_preserves_the_same_credential_verdict(monkeypatch, fault, expected):
    calls = []

    def connect(_protocol, _host, _port, _timeout, username, _password, **_kwargs):
        calls.append(username)
        if username == "default" or fault == "rejected":
            return None, actions._ChProbeError(
                "Code:516 authentication failed",
                kind="auth",
                code=516,
                confirms_service=True,
                auth_required=True,
            )
        return None, actions._ChProbeError("connection reset", kind="transport", retryable=True)

    monkeypatch.setattr(actions, "_connect_and_probe", connect)
    monkeypatch.setattr(actions, "_query_rows", lambda *_a, **_k: pytest.fail("no SQL without session"))
    result = actions._audit_clickhouse_host_on_protocol_legacy(
        host="qa.invalid",
        port=9000,
        timeout=1,
        retries=0,
        username="qa-user",
        password="qa-secret",
        defcreds=False,
        database="default",
        protocol="native",
        show_databases=False,
        show_tables=False,
        show_columns=False,
        table_targets=[],
        table_columns=[],
        dump_table_rows=False,
        execute_command=None,
        sql_command=None,
    )
    assert calls == ["default", "qa-user"]
    assert result["provided_credentials_ok"] is expected
    assert result["auth_attempts"][0]["ok"] is expected


@pytest.mark.parametrize(
    "verdict,marker,pair_color", [(True, "[+]", "true_red"), (False, "[-]", "white"), (None, "[*]", "white")]
)
def test_attempt_tri_state_palette_and_saved_output(monkeypatch, capsys, tmp_path, verdict, marker, pair_color):
    record = {
        "host": "qa.invalid",
        "port": 9000,
        "status": "auth_required",
        "credential_attempts": [{"username": "qa", "password": "fixture", "ok": verdict}],
    }
    lines = actions._format_auth_attempt_detail_records(record, "txt")
    assert len(lines) == 1 and marker + " qa:fixture" in lines[0]
    assert ("unverified" in lines[0]) == (verdict is None)
    console = Console(no_color=True)
    painted = []
    monkeypatch.setattr(console, "_paint", lambda text, color, _stream: painted.append((text, color)) or text)
    assert actions._render_colored_clickhouse_line(console, lines[0])
    assert any("qa:fixture" in text and color == pair_color for text, color in painted)
    if verdict is None:
        assert any("unverified" in text and color == "orange" for text, color in painted)
    saved = tmp_path / "result.txt"
    saved.write_text("\n".join(lines))
    encoded = actions._format_record(record, "json")
    assert "\x1b" not in saved.read_text() + encoded + capsys.readouterr().out
    assert json.loads(encoded)["credential_attempts"][0]["ok"] is verdict
