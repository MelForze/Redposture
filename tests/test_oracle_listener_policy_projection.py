"""Listener reachability and a named probe are not anonymous-policy proof."""

import json
import socket
from dataclasses import replace
from types import SimpleNamespace

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.modules.oracle import actions, stage
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import AuditCommandRunner
from redposture_core.targeting import ScanTargetSpec


def test_unknown_listener_policy_is_orange_and_no_color_is_plain(capsys):
    class RecordingConsole:
        def __init__(self):
            self.paints = []

        def _paint(self, text, color, _stream):
            self.paints.append((text, color))
            return text

        def plain(self, _text, color=None):
            pass

    record = actions._base_record("127.0.0.1", 15210, service="OWN", sid=None, protocol="tcp")
    record.update(is_oracle=True, status="auth_required", auth_required=None)
    line = actions._format_detect_record(record, "txt")
    console = RecordingConsole()
    assert actions._render_colored_oracle_line(console, line)
    assert ("auth required:unknown", "orange") in console.paints
    assert actions._render_colored_oracle_line(Console(no_color=True), line)
    assert capsys.readouterr().out == line + "\n"
    assert "\x1b" not in line


@pytest.mark.parametrize("value", [True, False, None, 1, "True"])
def test_policy_projection_requires_exact_descriptor_and_boolean(value):
    rows = [
        {"protocol": "tcps", "service": "OWN", "sid": None, "auth_required": True},
        {"protocol": "tcp", "service": "OTHER", "sid": None, "auth_required": True},
        {"protocol": "tcp", "service": "OWN", "sid": "OTHER", "auth_required": True},
        {"protocol": "tcp", "service": "OWN", "sid": None, "auth_required": value},
    ]
    expected = value if isinstance(value, bool) else None
    assert actions._selected_listener_auth_required(rows, protocol="tcp", service="OWN", sid=None) is expected
    assert actions._selected_listener_auth_required(rows, protocol="tcp", service="ABSENT", sid=None) is None


@pytest.mark.parametrize("output_format", ["txt", "json"])
@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("accepted", None),
        ("denial", True),
        ("mixed", None),
        ("cancel_unknown", None),
        ("cancel_denial", True),
        ("listener_only", None),
    ],
)
def test_selected_listener_policy_survives_configured_saved_output(
    monkeypatch, tmp_path, output_format, mode, expected
):
    calls = []
    connections = []

    def unexpected_network(*_args, **_kwargs):
        pytest.fail("controlled listener policy must not use a real socket")

    monkeypatch.setattr(socket, "create_connection", unexpected_network)
    monkeypatch.setattr(socket.socket, "connect", unexpected_network)

    def listener(*_args, **kwargs):
        calls.append(("listener", kwargs["protocol"]))
        return {
            "ok": True,
            "text": "(DESCRIPTION=(ERR=1189))",
            "listener_password_protected": mode == "listener_only",
            "listener_restricted": mode == "listener_only",
        }

    class Client:
        closed = False

        def close(self):
            assert not self.closed
            self.closed = True

    def open_client(*_args, **kwargs):
        calls.append(("connect", kwargs["service"], kwargs["sid"], kwargs["protocol"], kwargs["username"]))
        if kwargs["username"] != "REDPOSTURE_PROBE":
            assert mode.startswith("cancel_")
            raise NestedSchedulerCancelled("owned cancellation before user identity proof")
        assert kwargs["password"] == "redposture-probe-password"
        if mode in {"denial", "cancel_denial"} or kwargs["service"] == "OTHER":
            raise actions.OracleAuthError("ORA-01017: invalid username/password; logon denied")
        peer = Client()
        connections.append(peer)
        return peer

    monkeypatch.setattr(actions, "tns_listener_command", listener)
    monkeypatch.setattr(actions, "_open_client", open_client)
    output = tmp_path / ("result." + output_format)
    argv = [
        "oracle",
        "-t",
        "127.0.0.1:15210",
        "--protocol",
        "tcp",
        "--timeout",
        "1",
        "--retries",
        "0",
        "--workers",
        "1",
        "--no-color",
        "-f",
        output_format,
        "-o",
        str(output),
    ]
    if mode != "listener_only":
        argv += ["--service-list", "OWN,OTHER"] if mode == "mixed" else ["--service", "OWN"]
    if mode.startswith("cancel_"):
        argv += ["-u", "candidate", "-p", "owned-secret"]
    args = parse_args(argv)
    plan = stage.build_oracle_plan(args)
    target = ScanTargetSpec(host="127.0.0.1", scheme="http", explicit_port=15210, surface_hint="backend")
    plan = replace(
        plan,
        target_plan=None,
        targets_by_port={},
        target_specs_by_port={15210: (target,)},
        ports=(15210,),
        workers=1,
    )
    result = AuditCommandRunner(
        args=args,
        spec=stage.build_oracle_spec(args),
        logger=SimpleNamespace(log=lambda *_a, **_k: None),
        emit_line=lambda _line: None,
    ).run_plan(plan)
    assert result.detected_count == 1 and len(result.records) == 1
    record = result.records[0]
    (tmp_path / "typed-record.json").write_text(json.dumps(record, indent=2))
    assert record["is_oracle"] is True and record["status"] == "auth_required"
    assert type(record["auth_required"]) is type(expected) and record["auth_required"] == expected
    assert record["connect_service"] == ("FREEPDB1" if mode == "listener_only" else "OWN")
    assert all(peer.closed for peer in connections)
    text = output.read_text()
    assert "\x1b" not in text
    if output_format == "json":
        saved = [json.loads(line) for line in text.splitlines() if line.strip()]
        saved = [item for value in saved for item in (value if isinstance(value, list) else [value])]
        audits = [item for item in saved if item.get("service") == "oracle" and "status" in item and "host" in item]
        assert len(audits) == 1
        assert type(audits[0]["auth_required"]) is type(expected) and audits[0]["auth_required"] == expected
        assert audits[0]["listener_targets"] == record["listener_targets"]
    else:
        policy = "unknown" if expected is None else str(expected)
        assert f"(auth required:{policy})" in text
        assert "[-]" not in text and "[+]" not in text
    if mode == "mixed":
        assert [(row["service"], row["auth_required"]) for row in record["listener_targets"]] == [
            ("OWN", None),
            ("OTHER", True),
        ]
    if mode.startswith("cancel_"):
        assert record["cancelled"] is True and record["credential_verification_status"] == "stopped"
        assert record["credential_attempts"][0]["ok"] is None
        assert record["credential_attempts"][0]["error"] == "owned cancellation before user identity proof"
        assert "owned cancellation" in record["error"]
        assert calls[-1] == ("connect", "OWN", None, "tcp", "candidate")
    else:
        assert record.get("credential_attempts", []) == []
        assert all(call[-1] == "REDPOSTURE_PROBE" for call in calls if call[0] == "connect")
