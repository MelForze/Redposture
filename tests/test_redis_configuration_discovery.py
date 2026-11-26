"""Only the new post-key CONFIG GET source may add configuration reads."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.data_discovery import render_discovery
from redposture_core.discovery_values import DiskBackedText, iter_json_chunks
from redposture_core.modules.redis import actions, discovery
from redposture_core.scheduler import NestedSchedulerCancelled

CONFIG_SOURCE = "redis.server_configuration"
CONFIG_SECRET = "qa-config-value!83"
KEY_SECRET = "qa-completed-key!42"


def bulk(value: bytes) -> bytes:
    return b"$" + str(len(value)).encode() + b"\r\n" + value + b"\r\n"


def array(*values: bytes) -> bytes:
    return b"*" + str(len(values)).encode() + b"\r\n" + b"".join(values)


def config(*pairs: tuple[bytes, bytes]) -> bytes:
    return array(*(part for name, value in pairs for part in (bulk(name), bulk(value))))


def key_wire(*, selected: bool = False, present: bool = False) -> bytes:
    value = b"+string\r\n" + bulk(KEY_SECRET.encode())
    if selected:
        return value
    return array(bulk(b"0"), array(bulk(b"password")) if present else array()) + (value if present else b"")


class Socket:
    def __init__(self, payload: bytes, *, stop_at: int | None = None, hard: bool = False):
        self.payload = payload
        self.position = 0
        self.sent = bytearray()
        self.requests: list[int] = []
        self.closed = False
        self.cancelled = False
        self.stop_at = stop_at
        self.hard = hard

    def recv(self, size: int) -> bytes:
        self.requests.append(size)
        if self.stop_at is not None and self.position >= self.stop_at:
            self.cancelled = True
            if self.hard:
                raise KeyboardInterrupt
            raise NestedSchedulerCancelled("owned CONFIG frame cancelled")
        end = min(len(self.payload), self.position + size, self.stop_at or len(self.payload))
        value = self.payload[self.position : end]
        self.position = end
        return value

    def gettimeout(self) -> float:
        return 2.0

    def settimeout(self, timeout: float) -> None:
        assert timeout > 0

    def sendall(self, data: bytes) -> None:
        assert not self.closed
        self.sent.extend(data)

    def close(self) -> None:
        self.closed = True


def commands(sock: Socket) -> list[list[bytes]]:
    wire = bytes(sock.sent)
    position = 0
    result = []
    while position < len(wire):
        assert wire[position : position + 1] == b"*"
        line = wire.index(b"\r\n", position)
        count = int(wire[position + 1 : line])
        position = line + 2
        parts = []
        for _ in range(count):
            assert wire[position : position + 1] == b"$"
            line = wire.index(b"\r\n", position)
            size = int(wire[position + 1 : line])
            position = line + 2
            parts.append(wire[position : position + size])
            position += size
            assert wire[position : position + 2] == b"\r\n"
            position += 2
        result.append(parts)
    return result


def context(sock: Socket, *, selected=False, dump=False):
    return SimpleNamespace(
        host="qa",
        port=6379,
        args=SimpleNamespace(
            discover=True,
            discover_time=30,
            format="json",
            key="password" if selected else None,
            dump=dump,
            _discover_implicit_dump=False,
            defcreds=False,
        ),
        cancelled=lambda: sock.cancelled,
    )


def run(reply: bytes, *, selected=False, present=False, dump=False):
    first = key_wire(selected=selected, present=present)
    sock = Socket(first + reply)
    ctx = context(sock, selected=selected, dump=dump)
    result = discovery.discover_redis(ctx, {"status": "valid_credentials"}, sock)
    return result, sock


def source(result):
    return next(row for row in result["content_discovery"]["sources"] if row["id"] == CONFIG_SOURCE)


@pytest.mark.parametrize("name", [b"requirepass", b"masterauth", b"tls-key-file-pass", b"tls-client-key-file-pass"])
def test_documented_sensitive_config_names_use_actual_value_and_original_place(name):
    result, sock = run(config((name, CONFIG_SECRET.encode())))
    report = result["content_discovery"]
    assert report["status"] == "complete"
    assert [f["value"] for f in report["findings"]] == [CONFIG_SECRET]
    assert "server_configuration." + name.decode() in report["findings"][0]["object_path"]
    assert source(result)["requested"] == source(result)["read"] == 1 and source(result)["complete"]
    assert commands(sock) == [[b"SCAN", b"0", b"COUNT", b"500"], [b"CONFIG", b"GET", b"*"]]
    assert result["dump_error"] is None


@pytest.mark.parametrize("value", [b"redis", b"password", b"1"])
def test_config_schema_hint_does_not_require_a_high_entropy_password(value):
    result, _ = run(config((b"masterauth", value)))
    assert [f["value"] for f in result["content_discovery"]["findings"]] == [value.decode()]


def test_full_pattern_scans_unknown_module_config_without_resolving_external_references():
    value = "postgres://qa:qa-config-password!84@db.invalid/qa"
    result, sock = run(config((b"example.connection-uri", value.encode())))
    assert [f["value"] for f in result["content_discovery"]["findings"]] == [value]
    assert commands(sock)[-1] == [b"CONFIG", b"GET", b"*"]
    assert len(commands(sock)) == 2


def test_valid_empty_reply_is_complete_but_not_a_read_parameter():
    result, sock = run(array())
    assert source(result)["requested"] == 1 and source(result)["read"] == 0 and source(result)["complete"]
    assert result["content_discovery"]["status"] == "complete" and not result["content_discovery"]["findings"]
    assert sock.position == len(sock.payload)


def test_neutral_empty_and_masked_values_do_not_invent_recovered_plaintext():
    result, _ = run(
        config((b"maxmemory", b"1000000"), (b"masteruser", b"qa"), (b"requirepass", b""), (b"masterauth", b"******"))
    )
    assert source(result)["read"] == 4
    assert not result["content_discovery"]["findings"]


@pytest.mark.parametrize("name,value", [(b"tls-session-caching", b"yes"), (b"tls-session-cache-size", b"20480")])
def test_tls_session_cache_controls_are_not_session_credentials(name, value):
    result, _ = run(config((name, value)))
    assert source(result)["read"] == 1 and source(result)["complete"]
    assert not result["content_discovery"]["findings"]


def test_tls_cache_parameter_still_scans_content_without_session_field_hint():
    value = "postgres://qa:qa-cache-fixture!81@db.invalid/qa"
    result, _ = run(config((b"tls-session-caching", value.encode())))
    assert [f["value"] for f in result["content_discovery"]["findings"]] == [value]


@pytest.mark.parametrize(
    "error,denied,unsupported",
    [
        (b"", 0, False),
        (b"   ", 0, False),
        (b"NOPERM user has no permission", 1, False),
        (b"NOAUTH Authentication required", 1, False),
        (b"ERR unknown command 'CONFIG', with args beginning with: GET *", 0, True),
        (b"ERR unknown subcommand 'GET'. Try CONFIG HELP.", 0, True),
        (b"ERR server temporarily unavailable", 0, False),
    ],
)
def test_config_errors_are_source_local_and_keep_completed_key_data(error, denied, unsupported):
    result, sock = run(b"-" + error + b"\r\n", present=True, dump=True)
    report = result["content_discovery"]
    assert [f["value"] for f in report["findings"]] == [KEY_SECRET]
    assert report["status"] == "partial"
    row = source(result)
    assert row["read"] == 0 and row["denied"] == denied and row["unsupported"] is unsupported and not row["complete"]
    assert result["dump_error"] is None
    assert result["key_value_entries"][0]["key"] == "password"
    assert result["key_value_entries"][0]["value"] == KEY_SECRET
    assert commands(sock)[-1] == [b"CONFIG", b"GET", b"*"]


def test_explicit_key_does_not_widen_into_server_configuration():
    result, sock = run(config((b"requirepass", CONFIG_SECRET.encode())), selected=True)
    assert source(result)["requested"] == source(result)["read"] == 0
    assert not source(result)["complete"]
    assert commands(sock) == [[b"TYPE", b"password"], [b"GET", b"password"]]
    assert [f["value"] for f in result["content_discovery"]["findings"]] == [KEY_SECRET]


@pytest.mark.parametrize("tail", [b"", b"\r", b"XX"])
def test_incomplete_config_bulk_never_becomes_a_finding_and_keeps_prior_pair(tail):
    reply = (
        b"*4\r\n"
        + bulk(b"masterauth")
        + bulk(CONFIG_SECRET.encode())
        + bulk(b"requirepass")
        + b"$30\r\nunfinished"
        + tail
    )
    result, sock = run(reply, present=True)
    assert {f["value"] for f in result["content_discovery"]["findings"]} == {KEY_SECRET, CONFIG_SECRET}
    assert source(result)["read"] == 1 and not source(result)["complete"]
    assert result["content_discovery"]["status"] == "partial" and sock.closed
    assert result["dump_error"] is None


@pytest.mark.parametrize(
    "reply", [b"+OK\r\n", b":0\r\n", array(bulk(b"masterauth")), array(b":1\r\n", bulk(CONFIG_SECRET.encode()))]
)
def test_malformed_reply_never_claims_config_access(reply):
    result, sock = run(reply)
    assert source(result)["read"] == 0 and not source(result)["complete"]
    assert not result["content_discovery"]["findings"] and sock.closed


def test_null_config_value_is_unavailable_not_a_successful_empty_password():
    result, _ = run(array(bulk(b"masterauth"), b"$-1\r\n", bulk(b"requirepass"), bulk(CONFIG_SECRET.encode())))
    assert [f["value"] for f in result["content_discovery"]["findings"]] == [CONFIG_SECRET]
    assert source(result)["read"] == 1 and not source(result)["complete"] and source(result)["denied"] == 0


def test_duplicate_parameter_keeps_first_complete_value_and_does_not_duplicate_findings():
    result, _ = run(config((b"requirepass", CONFIG_SECRET.encode()), (b"requirepass", CONFIG_SECRET.encode())))
    assert [f["value"] for f in result["content_discovery"]["findings"]] == [CONFIG_SECRET]
    assert source(result)["read"] == 1 and not source(result)["complete"]


def test_large_config_value_is_disk_backed_full_and_bounded_in_recv():
    value = "qa-" + "Ab3-value!" * 100000 + "λ-tail"
    result, sock = run(config((b"masterauth", value.encode())))
    found = result["content_discovery"]["findings"]
    assert len(found) == 1 and isinstance(found[0]["value"], DiskBackedText)
    assert found[0]["value"].digest == hashlib.sha256(value.encode()).hexdigest()
    assert source(result)["read"] == 1 and source(result)["complete"]
    assert max(sock.requests) <= 65536


def test_binary_value_has_explicit_exact_base64_representation():
    raw = b"\xff\x00qa-binary-password\xfe"
    result, _ = run(config((b"requirepass", raw)))
    assert [f["value"] for f in result["content_discovery"]["findings"]] == ["base64:" + base64.b64encode(raw).decode()]
    assert source(result)["read"] == 1


@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_full_unicode_values_and_places_survive_common_saved_output(output_format):
    value = "qa-config!" + "λ" * 100
    result, _ = run(config((b"masterauth", value.encode())))
    encoded = "".join(iter_json_chunks(result))
    assert json.loads(encoded)["content_discovery"]["findings"][0]["value"] == value
    text = "\n".join(render_discovery("redis", result))
    assert json.dumps(value, ensure_ascii=False) in text and "server_configuration.masterauth" in text
    assert "\x1b" not in text + encoded and "DiskBackedText(" not in text + encoded


def test_actual_data_hook_keeps_completed_kv_and_config_after_new_phase_cancellation(monkeypatch):
    key_prefix = key_wire(present=True)
    config_prefix = b"*4\r\n" + bulk(b"masterauth") + bulk(CONFIG_SECRET.encode())
    sock = Socket(key_prefix + config_prefix, stop_at=len(key_prefix + config_prefix))
    ctx = context(sock)
    state = actions.RedisAuditLifecycleState(
        host="qa",
        port=6379,
        timeout=1,
        retries=0,
        debug=False,
        debug_emit=None,
        started=time.monotonic(),
        sock=sock,
        status="valid_credentials",
        is_redis=True,
        provided_credentials=True,
        provided_credentials_ok=True,
    )
    ctx.lifecycle_state = state
    monkeypatch.setattr(actions, "_count_redis_keys", lambda sock: (1, None))
    record = actions.redis_data_hook(
        ctx,
        AuditRecord.from_mapping(
            {"host": "qa", "port": 6379, "status": "valid_credentials", "provided_credentials_ok": True}, module="redis"
        ),
    )
    public = record.to_dict()
    report = public["content_discovery"]
    assert public["status"] == "valid_credentials" and public["key_count"] == 1
    assert {f["value"] for f in report["findings"]} == {KEY_SECRET, CONFIG_SECRET}
    assert report["status"] == "partial" and any("cancel" in reason for reason in report["partial_reasons"])
    assert source(public)["read"] == 1 and not source(public)["complete"] and sock.closed
    assert public["dump_error"] is None
    assert commands(sock) == [
        [b"SCAN", b"0", b"COUNT", b"500"],
        [b"TYPE", b"password"],
        [b"GET", b"password"],
        [b"CONFIG", b"GET", b"*"],
    ]


def test_early_key_cancellation_still_propagates_and_closes_socket():
    sock = Socket(b"", stop_at=0)
    with pytest.raises(NestedSchedulerCancelled):
        discovery.discover_redis(context(sock), {"status": "valid_credentials"}, sock)
    assert sock.closed


def test_large_utf8_boundary_keeps_every_original_byte():
    value = "qa-" + "a" * (65535 - 3) + "λ" + "-tail"
    result, _ = run(config((b"masterauth", value.encode())))
    found = result["content_discovery"]["findings"]
    assert len(found) == 1 and isinstance(found[0]["value"], DiskBackedText)
    assert found[0]["value"].digest == hashlib.sha256(value.encode()).hexdigest()


def test_large_binary_value_keeps_complete_explicit_representation():
    raw = b"\xff\x00" * 40000 + b"tail"
    expected = "base64:" + base64.b64encode(raw).decode()
    result, _ = run(config((b"masterauth", raw)))
    found = result["content_discovery"]["findings"]
    assert len(found) == 1 and isinstance(found[0]["value"], DiskBackedText)
    assert found[0]["value"].digest == hashlib.sha256(expected.encode()).hexdigest()


def test_long_parameter_name_remains_exact_without_materializing_its_path():
    name = "example." + "long" * 18000
    value = "postgres://qa:qa-config-password!84@db.invalid/qa"
    result, _ = run(config((name.encode(), value.encode())))
    found = result["content_discovery"]["findings"]
    assert len(found) == 1
    place = found[0]["object_path"]
    assert isinstance(place, DiskBackedText)
    expected = "$.server_configuration." + name
    assert place.digest == hashlib.sha256(expected.encode()).hexdigest()
    assert source(result)["read"] == 1 and source(result)["complete"]


@pytest.mark.parametrize("name", [b"", b"invalid\x00parameter", b"\xff\xfe"])
def test_invalid_parameter_identity_is_not_scanned(name):
    result, sock = run(config((name, CONFIG_SECRET.encode())))
    assert source(result)["read"] == 0 and not source(result)["complete"]
    assert not result["content_discovery"]["findings"] and sock.closed


def test_configuration_disk_failure_keeps_completed_key_report(monkeypatch):
    convert = discovery._configuration_text

    def fail(value, collector):
        if value == CONFIG_SECRET.encode():
            raise OSError("owned config temporary disk failure")
        return convert(value, collector)

    monkeypatch.setattr(discovery, "_configuration_text", fail)
    result, sock = run(config((b"masterauth", CONFIG_SECRET.encode())), present=True)
    assert result["dump_error"] is None and sock.closed
    assert [f["value"] for f in result["content_discovery"]["findings"]] == [KEY_SECRET]
    assert result["content_discovery"]["status"] == "partial"


def test_config_disk_conversion_uses_same_deadline_without_erasing_completed_keys(monkeypatch):
    convert = discovery._configuration_text

    def expire(value, collector):
        if isinstance(value, discovery.RedisBulk):
            collector.deadline = time.monotonic() - 1
        return convert(value, collector)

    monkeypatch.setattr(discovery, "_configuration_text", expire)
    result, sock = run(config((b"masterauth", b"large-config-" * 10000)), present=True)
    assert result["dump_error"] is None and sock.closed
    assert [f["value"] for f in result["content_discovery"]["findings"]] == [KEY_SECRET]
    assert any("discover_time" in reason for reason in result["content_discovery"]["partial_reasons"])
    assert source(result)["read"] == 0 and not source(result)["complete"]
