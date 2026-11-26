"""An explicit config read may survive Metadata ACL denial, never SASL demand."""

import json
import struct
from dataclasses import replace
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients import kafka
from redposture_core.data_discovery import prepare_discovery_request
from redposture_core.modules.kafka import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
from redposture_core.targeting import ScanTargetSpec
from tests.test_kafka_returned_config_discovery import Socket, string


class Listener(Socket):
    def __init__(self, sasl):
        super().__init__(version=4)
        self.sasl = sasl
        self.protocol = []

    def sendall(self, packet):
        reader = kafka._KafkaReader(packet[4:])
        api, version, correlation = reader.read_i16(), reader.read_i16(), reader.read_i32()
        self.protocol.append(api)
        if api == 32:
            return super().sendall(packet)
        assert reader.read_string() == "redposture"
        if api == 18:
            body = struct.pack(">ihi", correlation, 0, 2) + struct.pack(">hhhhhh", 17, 0, 1, 32, 0, 4)
        elif api == 17:
            code = 34 if self.sasl is False else 0 if self.sasl is True else 99
            body = struct.pack(">ihi", correlation, code, int(self.sasl is True))
            if self.sasl is True:
                body += string("PLAIN")
        elif api == 3:
            assert version == 0
            body = struct.pack(">ii", correlation, 1) + struct.pack(">i", 7) + string("127.0.0.1")
            body += struct.pack(">ii", 9092, 1) + struct.pack(">h", 29) + string("selected") + struct.pack(">i", 0)
        else:
            pytest.fail(f"unexpected active/data protocol API {api}")
        self.pending = struct.pack(">i", len(body)) + body


@pytest.mark.parametrize("sasl", [False, True, None])
@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_detect_to_saved_explicit_anonymous_config_only_read(monkeypatch, tmp_path, sasl, fmt):
    listener = Listener(sasl)
    session = kafka.KafkaSession(listener, "plaintext", (None, None), api_versions={})
    monkeypatch.setattr(actions.KafkaSession, "open", lambda *_a, **_kw: session)
    monkeypatch.setattr(actions, "_read_dump_topics", lambda **_kw: pytest.fail("message read on denied Metadata"))
    monkeypatch.setattr(actions, "_probe_kafka_acl_state", lambda **_kw: pytest.fail("ACL probe on config-only route"))
    path = tmp_path / ("actual." + fmt)
    args = parse_args(
        [
            "kafka",
            "-t",
            "127.0.0.1:9092",
            "--discover",
            "--topic",
            "selected",
            "--no-color",
            "--retries",
            "0",
            "--timeout",
            "1",
            "-f",
            fmt,
            "-o",
            str(path),
        ]
    )
    prepare_discovery_request(args)
    plan = stage.build_kafka_plan(args)
    target = ScanTargetSpec(host="127.0.0.1", scheme="kafka", explicit_port=9092, surface_hint="backend")
    plan = replace(
        plan, target_plan=None, targets_by_port={}, target_specs_by_port={9092: (target,)}, ports=(9092,), workers=1
    )
    result = AuditCommandRunner(
        args=args,
        spec=stage.build_kafka_spec(args),
        logger=SimpleNamespace(log=lambda *_a, **_kw: None),
        emit_line=lambda _line: None,
    ).run_plan(plan)
    assert result.detected_count == 1 and len(result.records) == 1
    record = result.records[0]
    assert record["status"] == "auth_required" and record["auth_required"] is True
    assert record.get("provided_credentials_ok") is not True
    assert (
        stage._kafka_credential_gate(
            SimpleNamespace(username=None, password=None), AuditRecord.from_mapping(record, module="kafka")
        )[0]
        is False
    )
    assert listener.requests == ([[(2, "selected")]] if sasl is False else [])
    if sasl is False:
        assert [r["value"] for r in record["content_discovery"]["findings"]] == ["postgres://qa:cfg-pass@db.invalid/db"]
    text = path.read_text()
    assert "\x1b" not in text and "object at" not in text
    if fmt == "json":
        saved = [json.loads(line) for line in text.splitlines() if line.strip()]
        assert any(r.get("auth_required") is True for r in saved)
    elif sasl is False:
        assert 'Value="postgres://qa:cfg-pass@db.invalid/db"' in text
    assert listener.closed


@pytest.mark.parametrize("fault", ["closed", "new_session", "endpoint"])
def test_anonymous_config_proof_is_bound_to_exact_live_session_and_target(monkeypatch, fault):
    listener = Listener(False)
    session = kafka.KafkaSession(listener, "plaintext", (None, None), api_versions={})
    monkeypatch.setattr(actions.KafkaSession, "open", lambda *_a, **_kw: session)
    args = parse_args(["kafka", "-t", "127.0.0.1:9092", "--discover", "--topic", "selected", "--retries", "0"])
    state = actions.KafkaLifecycleState()
    ctx = SimpleNamespace(
        host="127.0.0.1", port=9092, lifecycle_state=state, args=args, credential=AuditCredentialRun(source="anonymous")
    )
    options = stage._build_kafka_lifecycle_options(args)
    try:
        detected = actions.detect_kafka(ctx, options)
        if fault == "closed":
            session.close()
        elif fault == "new_session":
            state.anonymous_session = kafka.KafkaSession(
                Listener(False), "plaintext", (None, None), api_versions={32: (0, 4)}
            )
        else:
            ctx.host = "other.invalid"
        result = actions.collect_kafka_configuration_only(ctx, detected, options)
        assert not listener.requests
        assert result["content_discovery"]["status"] == "partial"
        assert result["auth_required"] is True and result["status"] == "auth_required"
    finally:
        session.close()
        state.close()


@pytest.mark.parametrize(
    "option",
    [
        "execute",
        "os_shell",
        "probe_topic",
        "probe_write",
        "write_message",
        "write_file",
        "username",
        "password",
        "defcreds",
    ],
)
def test_read_only_public_config_gate_is_disabled_by_every_active_or_credential_option(option):
    args = parse_args(["kafka", "-t", "127.0.0.1:9092", "--discover", "--topic", "selected"])
    setattr(
        args, option, "owned" if option in {"execute", "write_message", "write_file", "username", "password"} else True
    )
    assert stage.build_kafka_spec(args).discover_public_on_auth_required is False


def test_auth_required_ui_never_uses_native_configuration_continuation(monkeypatch):
    args = parse_args(["kafka", "-t", "127.0.0.1:9092", "--discover", "--topic", "selected"])
    monkeypatch.setattr(actions, "collect_kafka_configuration_only", lambda *_a: pytest.fail("native reader on UI"))
    record = AuditRecord.from_mapping(
        {"status": "auth_required", "is_kafka": True, "is_kafka_ui": True}, module="kafka"
    )
    data = stage.build_kafka_spec(args).data
    assert data is not None
    assert data(SimpleNamespace(), record) is record


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_outer_message_cancellation_saves_completed_config_and_message(monkeypatch, tmp_path, fmt):
    from redposture_core.scheduler import NestedSchedulerCancelled

    class OpenListener(Listener):
        def sendall(self, packet):
            api, _version, correlation = struct.unpack(">hhi", packet[4:12])
            if api != 3:
                return super().sendall(packet)
            self.protocol.append(api)
            body = struct.pack(">ii", correlation, 1) + struct.pack(">i", 7) + string("127.0.0.1")
            body += struct.pack(">ii", 9092, 1) + struct.pack(">h", 0) + string("selected") + struct.pack(">i", 0)
            self.pending = struct.pack(">i", len(body)) + body

    listener = OpenListener(False)
    session = kafka.KafkaSession(listener, "plaintext", (None, None), api_versions={})
    monkeypatch.setattr(actions.KafkaSession, "open", lambda *_a, **_kw: session)

    reads = []

    def cancelled(**options):
        reads.append(options["topics"])
        options["on_message"]("selected", 0, 3, b'{"password":"completed-message-original!83"}')
        raise NestedSchedulerCancelled("owned cancelled after completed message prefix")

    monkeypatch.setattr(actions, "_read_dump_topics", cancelled)
    monkeypatch.setattr(actions, "_probe_kafka_acl_state", lambda **_kw: pytest.fail("optional RPC after cancellation"))
    path = tmp_path / ("actual." + fmt)
    args = parse_args(
        [
            "kafka",
            "-t",
            "127.0.0.1:9092",
            "--discover",
            "--topic",
            "selected",
            "--no-color",
            "--retries",
            "0",
            "-f",
            fmt,
            "-o",
            str(path),
        ]
    )
    prepare_discovery_request(args)
    plan = stage.build_kafka_plan(args)
    target = ScanTargetSpec(host="127.0.0.1", scheme="kafka", explicit_port=9092, surface_hint="backend")
    plan = replace(
        plan, target_plan=None, targets_by_port={}, target_specs_by_port={9092: (target,)}, ports=(9092,), workers=1
    )
    result = AuditCommandRunner(
        args=args,
        spec=stage.build_kafka_spec(args),
        logger=SimpleNamespace(log=lambda *_a, **_kw: None),
        emit_line=lambda _line: None,
    ).run_plan(plan)
    assert result.detected_count == 1 and len(result.records) == 1
    record = result.records[0]
    assert reads == [["selected"]]
    values = {r["value"] for r in record["content_discovery"]["findings"]}
    assert "completed-message-original!83" in values
    assert "postgres://qa:cfg-pass@db.invalid/db" in values
    assert record["cancelled"] is True and record["status"] == "open_no_auth" and record["auth_required"] is False
    assert "owned cancelled after completed message prefix" in str(record["error"])
    text = path.read_text()
    assert "\x1b" not in text and "object at" not in text
    if fmt == "txt":
        assert text.count('Value="completed-message-original!83"') == 1
    else:
        saved = [json.loads(line) for line in text.splitlines() if line.strip()]
        audit = next(r for r in saved if r.get("service") == "kafka" and r.get("content_discovery"))
        assert "completed-message-original!83" in {r["value"] for r in audit["content_discovery"]["findings"]}
    assert listener.closed
