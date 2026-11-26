"""DescribeConfigs is read-only returned configuration, not credential proof."""

from __future__ import annotations

import json
import struct
from types import SimpleNamespace

import pytest

from redposture_core.clients import kafka
from redposture_core.modules.kafka import actions


def string(value):
    return kafka._encode_kafka_nullable_string(value)


def configuration_response(correlation, resources, *, version=1):
    body = struct.pack(">iii", correlation, 0, len(resources))
    for resource_type, name, code, entries in resources:
        body += struct.pack(">h", code) + string("owned denial" if code else None)
        body += struct.pack(">b", resource_type) + string(name) + struct.pack(">i", len(entries))
        for key, value, sensitive in entries:
            body += string(key) + string(value) + struct.pack(">bbb", 0, 1, int(sensitive))
            if version >= 1:
                body += struct.pack(">i", 0)
            if version >= 3:
                body += b"\x00" + string(None)
    return struct.pack(">i", len(body)) + body


def unsigned(value):
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def compact(value):
    if value is None:
        return b"\x00"
    raw = value.encode()
    return unsigned(len(raw) + 1) + raw


def flexible_response(correlation, resources, *, root_tags=b"\x00"):
    body = struct.pack(">i", correlation) + b"\x00" + struct.pack(">i", 0) + unsigned(len(resources) + 1)
    for resource_type, name, code, entries in resources:
        body += struct.pack(">h", code) + compact("owned denial" if code else None)
        body += struct.pack(">b", resource_type) + compact(name) + unsigned(len(entries) + 1)
        for key, value, sensitive in entries:
            body += compact(key) + compact(value) + struct.pack(">bbb", 0, 1, int(sensitive))
            body += b"\x01\x00\x00\x00"  # Empty synonyms, type unknown, null docs, entry tags.
        body += b"\x00"  # Resource tags.
    body += root_tags
    return struct.pack(">i", len(body)) + body


class Socket:
    def __init__(self, respond=None, *, version=1):
        self.timeout = 1.0
        self.pending = b""
        self.requests = []
        self.closed = False
        self.version = version
        self.respond = respond or self.default_response

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout = value

    def getpeername(self):
        return "127.0.0.1", 9092

    def close(self):
        self.closed = True

    def sendall(self, value):
        reader = kafka._KafkaReader(value[4:])
        assert reader.read_i16() == 32
        assert reader.read_i16() == self.version
        correlation = reader.read_i32()
        assert reader.read_string() == "redposture"

        def varint():
            result = shift = 0
            while True:
                byte = reader.read_i8() & 255
                result |= (byte & 127) << shift
                if byte < 128:
                    return result
                shift += 7

        if self.version == 4:
            assert varint() == 0  # Request header tags.
            count = varint() - 1
        else:
            count = reader.read_i32()
        resources = []
        for _ in range(count):
            kind = reader.read_i8()
            if self.version == 4:
                name = reader._read(varint() - 1).decode()
                assert varint() == 0 and varint() == 0  # Null key list, resource tags.
            else:
                name = reader.read_string()
                assert reader.read_i32() == -1
            resources.append((kind, name))
        if self.version >= 1:
            assert reader.read_i8() == 0  # IncludeSynonyms=False.
        if self.version >= 3:
            assert reader.read_i8() == 0  # No documentation.
        if self.version == 4:
            assert varint() == 0  # Body root tags.
        assert reader.remaining() == 0
        self.requests.append(resources)
        self.pending = self.respond(correlation, resources)

    def default_response(self, correlation, resources):
        resources = [
            (
                kind,
                name,
                0,
                [("remote.url", "postgres://qa:cfg-pass@db.invalid/db", False), ("sasl.jaas.config", None, True)],
            )
            for kind, name in resources
        ]
        return (
            flexible_response(correlation, resources)
            if self.version == 4
            else configuration_response(
                correlation,
                resources,
                version=self.version,
            )
        )

    def recv(self, count):
        chunk, self.pending = self.pending[:count], self.pending[count:]
        return chunk


def collect(
    monkeypatch,
    *,
    topic=None,
    respond=None,
    brokers=None,
    cancel=None,
    discover=True,
    version=1,
    live_emit=None,
    socket_class=Socket,
    topic_names=("events", "other"),
    message_hook=None,
):
    sock = socket_class(respond, version=version)
    versions = {32: (0, version) if version <= 1 else (1, version)}
    session = kafka.KafkaSession(sock, "plaintext", (None, None), api_versions=versions)
    metadata = {
        "topic_map": {name: 1 for name in topic_names},
        "broker_map": brokers or {7: ("qa", 9092)},
        "api_versions": versions,
    }
    state = actions.KafkaLifecycleState(
        is_kafka=True,
        auth_required=False,
        transport_mode="plaintext",
        anonymous_metadata=metadata,
        anonymous_session=session,
    )
    ctx = SimpleNamespace(
        host="qa",
        port=9092,
        lifecycle_state=state,
        args=SimpleNamespace(discover=discover, discover_time=30, timeout=1, debug=False),
        credential=SimpleNamespace(username=None, password=None, source="anonymous"),
        cancelled=cancel or (lambda: False),
        live_emit=live_emit,
    )

    def messages(**options):
        callback = options.get("on_message")
        if callback is not None:
            callback(options["topics"][0], 0, 0, b'{"password":"owned-earlier-message!83"}')
        if message_hook is not None:
            return message_hook(options)
        return {name: [] for name in options["topics"]}, {}

    monkeypatch.setattr(actions, "_read_dump_topics", messages)
    monkeypatch.setattr(actions, "_probe_kafka_acl_state", lambda **_kwargs: ({}, {}))
    result = actions.collect_kafka_data(
        ctx,
        {"status": "open_no_auth", "auth_required": False},
        {
            "dump": True,
            "show_topics": False,
            "max_messages": None,
            "probe_write": False,
            "max_messages_explicit": False,
            "query_topic": topic,
        },
    )
    return result, sock, session


def test_explicit_topic_config_read_does_not_require_metadata_list_visibility(monkeypatch):
    result, sock, _session = collect(monkeypatch, topic="selected", topic_names=())
    assert sock.requests == [[(2, "selected")]]
    assert result["dump_error"] == "topic not found"  # Config read cannot upgrade Metadata evidence.
    rows = {r["id"]: r for r in result["content_discovery"]["sources"]}
    assert rows["kafka.topic_configurations"]["read"] == 1
    assert rows["kafka.broker_configurations"]["requested"] == 0


def test_configuration_is_not_starved_by_exhaustive_message_budget(monkeypatch):
    def exhaust(options):
        assert options["existing_session"].sock.requests == [[(4, "7")], [(2, "events"), (2, "other")]]
        return {}, {topic: "discover_time" for topic in options["topics"]}

    result, _sock, _session = collect(monkeypatch, message_hook=exhaust)
    rows = {r["id"]: r for r in result["content_discovery"]["sources"]}
    assert rows["kafka.broker_configurations"]["read"] == 1 and rows["kafka.topic_configurations"]["read"] == 2


def test_message_cancellation_retains_completed_config_and_no_later_optional_rpc(monkeypatch):
    from redposture_core.scheduler import NestedSchedulerCancelled

    def cancelled(_options):
        raise NestedSchedulerCancelled("owned message cancellation after config")

    result, sock, _session = collect(monkeypatch, message_hook=cancelled)
    assert result["cancelled"] is True and result["partial"] is True
    assert {r["value"] for r in result["content_discovery"]["findings"]} == {
        "owned-earlier-message!83",
        "postgres://qa:cfg-pass@db.invalid/db",
    }
    assert len(sock.requests) == 2


@pytest.mark.parametrize("phase", ["append", "finish"])
def test_error_store_failure_after_closed_config_retains_full_saved_output(monkeypatch, phase):
    from redposture_core.discovery_values import iter_json_chunks
    from redposture_core.modules.kafka import config_discovery

    class FailedErrorStore(list):
        def append(self, value):
            if phase == "append":
                raise OSError("owned error-store append failure")
            super().append(value)

        def finish(self):
            if phase == "finish":
                raise OSError("owned error-store finish failure")

    monkeypatch.setattr(config_discovery, "SpoolingValues", FailedErrorStore)

    def response(correlation, resources):
        rows = [
            (kind, name, 0 if kind == 4 else 29, [("remote.url", "postgres://qa:cfg-pass@db.invalid/db", False)])
            for kind, name in resources
        ]
        return flexible_response(correlation, rows)

    result, _sock, _session = collect(monkeypatch, respond=response, version=4)
    assert result["content_discovery"]["status"] == "partial"
    assert {r["value"] for r in result["content_discovery"]["findings"]} == {
        "owned-earlier-message!83",
        "postgres://qa:cfg-pass@db.invalid/db",
    }
    saved = "".join(iter_json_chunks(result))
    assert "owned denial" in saved and f"owned error-store {phase} failure" in saved


@pytest.mark.parametrize("metadata_kind", ["complete_denial", "missing", "transport"])
@pytest.mark.parametrize("discover", [True, False])
def test_explicit_discover_retains_only_synchronized_denial_session(monkeypatch, metadata_kind, discover):
    """Existing SASL=True callee evidence is held fixed; only retention is tested."""
    sock = Socket(version=4)
    session = kafka.KafkaSession(sock, "plaintext", ("qa", "owned-secret"), api_versions={32: (1, 4)})
    monkeypatch.setattr(session, "bootstrap", lambda **_kw: (True, None))

    def metadata(**_kw):
        if metadata_kind == "transport":
            raise OSError("owned metadata wire failure")
        return (
            {"auth_required": True, "topic_map": {}} if metadata_kind == "complete_denial" else None
        ), "owned Metadata denied"

    monkeypatch.setattr(session, "fetch_metadata", metadata)
    monkeypatch.setattr(actions.KafkaSession, "open", lambda *_a, **_kw: session)
    state = actions.KafkaLifecycleState(is_kafka=True, auth_required=True, transport_mode="plaintext")
    ctx = SimpleNamespace(
        host="qa",
        port=9092,
        lifecycle_state=state,
        credential=SimpleNamespace(username="qa", password="owned-secret", source="provided"),
        args=SimpleNamespace(discover=discover, timeout=1, retries=0, debug=False, topic="selected", discover_time=30),
    )
    options = {
        "dump": True,
        "show_topics": False,
        "max_messages": None,
        "probe_write": False,
        "max_messages_explicit": False,
        "query_topic": "selected",
    }
    try:
        authenticated = actions.authenticate_kafka(
            ctx, {"is_kafka": True, "status": "auth_required", "auth_required": True}, options
        )
        assert authenticated["provided_credentials_ok"] is True and authenticated["topic_count"] is None
        assert not state.credential_metadata
        should_retain = discover and metadata_kind == "complete_denial"
        assert (state.authenticated_session is session) is should_retain
        assert session.closed is not should_retain
        if discover:
            monkeypatch.setattr(actions, "_probe_kafka_acl_state", lambda **_kw: ({}, {}))
            result = actions.collect_kafka_data(ctx, authenticated, options)
            assert sock.requests == ([[(2, "selected")]] if should_retain else [])
            assert result["provided_credentials_ok"] is True and result["topic_count"] is None
    finally:
        state.close()


def test_returned_topic_and_current_broker_configuration_reaches_discovery(monkeypatch):
    result, sock, _session = collect(monkeypatch)
    assert sock.requests == [[(4, "7")], [(2, "events"), (2, "other")]]
    report = result["content_discovery"]
    assert report["status"] == "partial"
    assert any("sensitive_configuration_values_unavailable" in r for r in report["partial_reasons"])
    assert {finding["value"] for finding in report["findings"]} == {
        "owned-earlier-message!83",
        "postgres://qa:cfg-pass@db.invalid/db",
    }
    rows = {row["id"]: row for row in report["sources"]}
    assert rows["kafka.broker_configurations"]["read"] == 1
    assert rows["kafka.topic_configurations"]["read"] == 2
    assert result["config_discovery"]["hidden_values"] == 3


def test_explicit_topic_never_requests_global_broker_or_other_topic_configs(monkeypatch):
    result, sock, _session = collect(monkeypatch, topic="events")
    assert sock.requests == [[(2, "events")]]
    rows = {row["id"]: row for row in result["content_discovery"]["sources"]}
    assert rows["kafka.broker_configurations"]["requested"] == 0
    assert rows["kafka.topic_configurations"]["requested"] == 1


def test_unresolved_broker_identity_is_partial_without_advertised_endpoint_follow(monkeypatch):
    result, sock, _session = collect(monkeypatch, brokers={7: ("other.invalid", 9092)})
    assert sock.requests == [[(2, "events"), (2, "other")]]
    report = result["content_discovery"]
    assert report["status"] == "partial"
    assert any("broker_identity_unresolved" in reason for reason in report["partial_reasons"])
    row = next(row for row in report["sources"] if row["id"] == "kafka.broker_configurations")
    assert row["requested"] == 1 and row["read"] == row["denied"] == 0
    assert not row["complete"] and not row["unsupported"]


def test_config_values_and_exact_location_survive_saved_common_txt_json(monkeypatch):
    from redposture_core.data_discovery import render_discovery
    from redposture_core.discovery_values import iter_json_chunks

    result, _sock, _session = collect(monkeypatch, topic="events")
    encoded = "".join(iter_json_chunks(result))
    text = "\n".join(render_discovery("kafka", result))
    expected = "postgres://qa:cfg-pass@db.invalid/db"
    assert expected in text and json.loads(encoded)["content_discovery"]["findings"]
    assert 'kafka.topic_configs["events"].configs["remote.url"].value' in text.replace('\\"', '"')
    assert "\x1b" not in encoded + text and "object at" not in encoded + text


def test_advertised_flexible_version_preserves_value_beyond_legacy_string_limit(monkeypatch):
    from redposture_core.discovery_values import DiskBackedText, iter_json_chunks

    value = "postgres://qa:large-pass@db.invalid/" + "x" * 70000

    def response(correlation, resources):
        return flexible_response(
            correlation, [(kind, name, 0, [("remote.url", value, False)]) for kind, name in resources]
        )

    result, sock, _session = collect(monkeypatch, topic="events", respond=response, version=4)
    assert sock.requests == [[(2, "events")]]
    assert result["content_discovery"]["status"] == "complete"
    found = [r["value"] for r in result["content_discovery"]["findings"] if r["value"] != "owned-earlier-message!83"]
    assert len(found) == 1
    actual = "".join(found[0].iter_text_chunks()) if isinstance(found[0], DiskBackedText) else found[0]
    assert actual == value
    saved = json.loads("".join(iter_json_chunks(result)))
    assert value in [r["value"] for r in saved["content_discovery"]["findings"]]


def test_configuration_cancellation_retains_completed_config_and_skips_messages(monkeypatch):
    stop = [False]

    def emit(lines):
        if any("cfg-pass" in line for line in lines):
            stop[0] = True

    result, sock, session = collect(monkeypatch, cancel=lambda: stop[0], live_emit=emit)
    assert result["cancelled"] is True and result["partial"] is True
    assert result["content_discovery"]["status"] == "partial"
    assert {r["value"] for r in result["content_discovery"]["findings"]} == {
        "postgres://qa:cfg-pass@db.invalid/db",
    }
    assert sock.requests == [[(4, "7")]] and session.closed


def test_stale_socket_before_config_request_preserves_completed_output(monkeypatch):
    class Stale(Socket):
        def gettimeout(self):
            raise OSError("owned stale config socket detail")

    result, sock, session = collect(monkeypatch, socket_class=Stale)
    assert not sock.requests and session.closed
    assert result["content_discovery"]["status"] == "partial"
    assert [r["value"] for r in result["content_discovery"]["findings"]] == ["owned-earlier-message!83"]
    assert "owned stale config socket detail" in result["config_discovery"]["errors"][0]["error"]


@pytest.mark.parametrize("version", [0, 1, 2, 3, 4])
def test_advertised_nonflexible_and_flexible_versions_are_parsed_without_extra_requests(monkeypatch, version):
    result, sock, _session = collect(monkeypatch, topic="events", version=version)
    assert result["content_discovery"]["status"] == "partial"
    assert any(
        "sensitive_configuration_values_unavailable" in r for r in result["content_discovery"]["partial_reasons"]
    )
    assert sock.requests == [[(2, "events")]]


def test_minimal_compact_resources_and_nullable_configs_are_not_rejected_by_count_heuristics(monkeypatch):
    def response(correlation, resources):
        return flexible_response(correlation, [(kind, name, 0, []) for kind, name in resources])

    result, _sock, _session = collect(monkeypatch, respond=response, version=4, topic_names=("a", "b", "c"))
    assert result["content_discovery"]["status"] == "complete"
    rows = {r["id"]: r for r in result["content_discovery"]["sources"]}
    assert rows["kafka.topic_configurations"]["read"] == 3


@pytest.mark.parametrize(
    "code,denied,unsupported", [(29, True, False), (31, True, False), (35, False, True), (13, False, False)]
)
def test_resource_error_is_source_local_and_never_a_new_auth_verdict(monkeypatch, code, denied, unsupported):
    def response(correlation, resources):
        return flexible_response(
            correlation,
            [(kind, name, code, [("password", "not-authorized-content", False)]) for kind, name in resources],
        )

    result, _sock, _session = collect(monkeypatch, topic="events", respond=response, version=4)
    report = result["content_discovery"]
    row = next(r for r in report["sources"] if r["id"] == "kafka.topic_configurations")
    assert row["requested"] == 1 and row["read"] == 0 and not row["complete"]
    assert row["denied"] == int(denied) and row["unsupported"] is unsupported
    assert [r["value"] for r in report["findings"]] == ["owned-earlier-message!83"]
    assert result["status"] == "open_no_auth" and result["auth_required"] is False


@pytest.mark.parametrize("fault", ["foreign", "duplicate", "missing", "trailing", "correlation"])
def test_frame_resource_identity_and_exhaustion_never_claim_false_complete(monkeypatch, fault):
    def response(correlation, resources):
        rows = [(kind, name, 0, [("password", "owned-config-key!83", False)]) for kind, name in resources]
        if fault == "foreign":
            rows[0] = (2, "unrequested", 0, [("password", "foreign-must-not-scan", False)])
        elif fault == "duplicate":
            rows.append(rows[0])
        elif fault == "missing":
            rows = []
        packet = flexible_response(correlation + int(fault == "correlation"), rows)
        return struct.pack(">i", len(packet) - 3) + packet[4:] + b"!" if fault == "trailing" else packet

    result, sock, session = collect(monkeypatch, topic="events", respond=response, version=4)
    report = result["content_discovery"]
    row = next(r for r in report["sources"] if r["id"] == "kafka.topic_configurations")
    assert report["status"] == "partial" and not row["complete"] and not row["denied"]
    assert session.closed and len(sock.requests) == 1
    assert "foreign-must-not-scan" not in [r["value"] for r in report["findings"]]


def test_truncated_frame_retains_only_completed_configuration_entries(monkeypatch):
    def response(correlation, resources):
        rows = [
            (
                kind,
                name,
                0,
                [
                    ("remote.url", "postgres://qa:cfg-pass@db.invalid/db", False),
                    ("password", "unfinished-must-not-scan", False),
                ],
            )
            for kind, name in resources
        ]
        packet = flexible_response(correlation, rows)
        return packet[: packet.index(b"unfinished-must-not-scan") + 5]

    result, _sock, session = collect(monkeypatch, topic="events", respond=response, version=4)
    assert result["content_discovery"]["status"] == "partial" and session.closed
    assert {r["value"] for r in result["content_discovery"]["findings"]} == {
        "owned-earlier-message!83",
        "postgres://qa:cfg-pass@db.invalid/db",
    }


def test_duplicate_configuration_name_is_partial_and_not_a_second_finding(monkeypatch):
    def response(correlation, resources):
        return flexible_response(
            correlation,
            [
                (
                    kind,
                    name,
                    0,
                    [("password", "first-owned-secret!83", False), ("password", "second-must-not-scan", False)],
                )
                for kind, name in resources
            ],
        )

    result, _sock, _session = collect(monkeypatch, topic="events", respond=response, version=4)
    assert result["content_discovery"]["status"] == "partial"
    assert {r["value"] for r in result["content_discovery"]["findings"]} == {
        "owned-earlier-message!83",
        "first-owned-secret!83",
    }


def test_unknown_tags_are_consumed_but_not_scanned_as_configuration(monkeypatch):
    def response(correlation, resources):
        value = b'{"password":"tag-is-not-config"}'
        tags = b"\x01\x07" + unsigned(len(value)) + value
        return flexible_response(correlation, [(kind, name, 0, []) for kind, name in resources], root_tags=tags)

    result, _sock, _session = collect(monkeypatch, topic="events", respond=response, version=4)
    assert result["content_discovery"]["status"] == "complete"
    assert [r["value"] for r in result["content_discovery"]["findings"]] == ["owned-earlier-message!83"]


def test_config_reader_does_not_run_without_discover(monkeypatch):
    result, sock, _session = collect(monkeypatch, discover=False)
    assert not sock.requests and "config_discovery" not in result


def test_short_compact_nullable_config_entries_are_valid_unset_not_hidden(monkeypatch):
    def response(correlation, resources):
        return flexible_response(
            correlation, [(kind, name, 0, [(key, None, False) for key in "abcde"]) for kind, name in resources]
        )

    result, _sock, _session = collect(monkeypatch, topic="events", respond=response, version=4)
    assert result["content_discovery"]["status"] == "complete"
    assert result["config_discovery"]["unset_values"] == 5 and result["config_discovery"]["hidden_values"] == 0


def test_sensitive_null_records_visibility_limit_without_inventing_a_secret(monkeypatch):
    def response(correlation, resources):
        return flexible_response(
            correlation, [(kind, name, 0, [("ssl.password", None, True)]) for kind, name in resources]
        )

    result, _sock, _session = collect(monkeypatch, topic="events", respond=response, version=4)
    report = result["content_discovery"]
    assert report["status"] == "partial"
    assert any("sensitive_configuration_values_unavailable" in r for r in report["partial_reasons"])
    row = next(r for r in report["sources"] if r["id"] == "kafka.topic_configurations")
    assert row["read"] == 1 and row["complete"] is True
    assert result["config_discovery"]["hidden_values"] == 1 and result["config_discovery"]["unset_values"] == 0
    assert [r["value"] for r in report["findings"]] == ["owned-earlier-message!83"]


def test_long_disk_key_retains_its_semantic_field_hint_and_exact_place(monkeypatch):
    from redposture_core.discovery_values import DiskBackedText, iter_json_chunks

    key = "x" * 70000 + ".password"

    def response(correlation, resources):
        return flexible_response(
            correlation, [(kind, name, 0, [(key, "owned-low-entropy-password", False)]) for kind, name in resources]
        )

    result, _sock, _session = collect(monkeypatch, topic="events", respond=response, version=4)
    found = next(
        r
        for r in result["content_discovery"]["findings"]
        if ("".join(r["value"].iter_text_chunks()) if isinstance(r["value"], DiskBackedText) else r["value"])
        == "owned-low-entropy-password"
    )
    path = found["object_path"]
    actual = "".join(path.iter_text_chunks()) if isinstance(path, DiskBackedText) else path
    assert key in actual
    assert key in "".join(iter_json_chunks(result))


def test_explicit_keyboard_interrupt_closes_session_and_propagates(monkeypatch):
    seen = []

    class OwnedSocket(Socket):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            seen.append(self)

    def interrupted(*_args):
        raise KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        collect(monkeypatch, respond=interrupted, socket_class=OwnedSocket)
    assert len(seen) == 1 and seen[0].closed


def test_new_configuration_storage_failure_preserves_earlier_message_without_rpc(monkeypatch):
    from redposture_core.modules.kafka import config_discovery

    def failed_storage():
        raise OSError("owned configuration storage unavailable")

    monkeypatch.setattr(config_discovery, "SpoolingValues", failed_storage)
    result, sock, _session = collect(monkeypatch)
    assert not sock.requests
    report = result["content_discovery"]
    assert report["status"] == "partial"
    assert [r["value"] for r in report["findings"]] == ["owned-earlier-message!83"]
    assert "owned configuration storage unavailable" in result["config_discovery"]["errors"][0]["error"]
