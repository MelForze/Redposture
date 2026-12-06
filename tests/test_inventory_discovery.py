"""Shared inventory discovery streams, schema gates and full-value output."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

from redposture_core.inventory_discovery import finish_discovery, new_collector, read_source, record_unread_source
from redposture_core.inventory_output import write_discovery, write_json


class Pool:
    timeout = 5.0

    def __init__(self, documents):
        self.documents = iter(documents)
        self.calls = []

    def request_stream(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        assert kwargs["follow_redirects_enabled"] is False
        status, value = next(self.documents)
        kwargs["on_response"](status, {"content-type": "application/json"})
        data = json.dumps(value, ensure_ascii=False).encode()
        for offset in range(0, len(data), 31):
            kwargs["on_chunk"](data[offset : offset + 31])
        return SimpleNamespace(status=status, error=None, truncated=False)


def test_source_failure_preserves_completed_findings_and_manifest():
    row = {"auth": {"status": "accepted"}}
    collector = new_collector("awx", "https://awx.invalid", row, 900)
    secret = "corpus-password-12345-🔑"
    pool = Pool([(200, {"results": [{"password": secret}]}), (403, {})])
    read_source(
        collector,
        pool,
        "https://awx.invalid",
        "/api/first",
        source_class="first",
        headers={},
        timeout=1,
        required_fields=("results",),
    )
    read_source(collector, pool, "https://awx.invalid", "/api/second", source_class="second", headers={}, timeout=1)
    finish_discovery(row, collector)
    data = row["content_discovery"]
    assert data["status"] == "partial"
    assert any(item["value"] == secret for item in data["findings"])
    manifest = {item["id"]: item for item in data["sources"]}
    assert manifest["awx.first"]["complete"] is True
    assert manifest["awx.second"]["denied"] == 1
    assert manifest["awx.second"]["complete"] is False


def test_denied_preflight_is_not_lost_after_another_collection_was_read():
    row = {"auth": {"status": "accepted"}}
    collector = new_collector("netbox", "https://netbox.invalid", row, 900)
    collector.mark_accessible_source()
    record_unread_source(collector, "devices", "denied")
    finish_discovery(row, collector)
    summary = row["content_discovery"]
    assert summary["status"] == "partial"
    assert summary["sources"] == [
        {
            "id": "netbox.devices",
            "implemented": True,
            "requested": 1,
            "read": 0,
            "denied": 1,
            "unsupported": False,
            "complete": False,
        }
    ]


def test_invalid_http_200_schema_never_becomes_a_secret_source():
    row = {"auth": {"status": "anonymous"}}
    collector = new_collector("wazuh", "https://wazuh.invalid", row, 900)
    pool = Pool([(200, {"error": 100, "data": {"password": "fake-error-response-secret"}})])
    read_source(
        collector,
        pool,
        "https://wazuh.invalid",
        "/manager/configuration",
        source_class="configuration",
        headers={},
        timeout=1,
        validate=lambda value: value.get("error") == 0,
    )
    finish_discovery(row, collector)
    assert not row["content_discovery"]["findings"]
    assert row["content_discovery"]["status"] == "partial"
    assert row["content_discovery"]["sources"][0]["complete"] is False


def test_rpc_reads_and_complete_large_value_survive_streaming_output(monkeypatch, tmp_path):
    from redposture_core.discovery_values import DiskBackedText

    row = {"host": "zabbix.invalid", "port": 443, "auth": {"status": "accepted"}}
    collector = new_collector("zabbix", "https://zabbix.invalid", row, 900)
    pool = Pool([(200, {"result": [{"password": "normal-password-value"}]})])
    body = b'{"jsonrpc":"2.0","method":"host.get","params":{},"id":1}'
    read_source(
        collector,
        pool,
        "https://zabbix.invalid",
        "/api_jsonrpc.php",
        source_class="hosts",
        headers={},
        timeout=1,
        method="POST",
        body=body,
    )
    assert pool.calls[0][0] == "POST"
    assert pool.calls[0][2]["body"] == body
    finish_discovery(row, collector)
    value = "large-secret-value-" + "xyz" * 400000
    disk = DiskBackedText(directory=tmp_path)
    disk.append_text(value)
    disk.finish()
    row["content_discovery"]["findings"] = [
        {"type": "password", "value": disk, "object_path": "source:configuration/path:/password"}
    ]
    try:

        def forbidden(*_args, **_kwargs):
            raise AssertionError("large value was materialized")

        monkeypatch.setattr(DiskBackedText, "__str__", forbidden)
        stream = io.StringIO()
        write_json(stream, {"module": "zabbix", "targets": [row]})
        report = json.loads(stream.getvalue())
        assert report["targets"][0]["content_discovery"]["findings"][0]["value"] == value
        text = io.StringIO()
        write_discovery(text, "zabbix", row, color=False)
        line = text.getvalue().splitlines()[0]
        encoded = line.split(" Value=", 1)[1].split(" Place=", 1)[0]
        assert json.loads(encoded) == value
        assert "\x1b" not in text.getvalue()
    finally:
        disk.close()


def test_expired_deadline_keeps_declared_source_incomplete_without_network():
    import time

    row = {"auth": {"status": "accepted"}}
    collector = new_collector("awx", "https://awx.invalid", row, 0.01)
    collector.deadline = time.monotonic() - 1
    pool = Pool([])
    assert (
        read_source(
            collector, pool, "https://awx.invalid", "/api/objects", source_class="objects", headers={}, timeout=1
        )
        is None
    )
    finish_discovery(row, collector)
    assert not pool.calls
    assert row["content_discovery"]["status"] == "partial"
    source = row["content_discovery"]["sources"][0]
    assert source["id"] == "awx.objects"
    assert source["implemented"] is True and source["requested"] == 0 and source["complete"] is False


def test_source_validation_storage_failure_keeps_prior_findings():
    row = {"auth": {"status": "accepted"}}
    collector = new_collector("awx", "https://awx.invalid", row, 900)
    pool = Pool([(200, {"password": "completed-secret-1234"}), (200, {"count": 0})])
    read_source(collector, pool, "https://awx.invalid", "/first", source_class="first", headers={}, timeout=1)

    def broken_storage(value):
        raise OSError("private disk error text")

    assert (
        read_source(
            collector,
            pool,
            "https://awx.invalid",
            "/second",
            source_class="second",
            headers={},
            timeout=1,
            validate=broken_storage,
        )
        is None
    )
    finish_discovery(row, collector)
    data = row["content_discovery"]
    assert data["status"] == "partial"
    assert any(item["value"] == "completed-secret-1234" for item in data["findings"])
    assert next(item for item in data["sources"] if item["id"] == "awx.second")["complete"] is False
    assert "private disk error text" not in str(data["partial_reasons"])


def test_target_deadline_does_not_replace_configured_request_timeout():
    collector = new_collector("fleetdm", "https://fleet.invalid", {"auth": {"status": "accepted"}}, 900)
    pool = Pool([(200, {"config": {}})])
    pool.timeout = 3.0
    read_source(
        collector,
        pool,
        "https://fleet.invalid",
        "/api/v1/fleet/config",
        source_class="configuration",
        headers={},
        timeout=900,
    )
    assert pool.calls[0][2]["timeout"] == 3.0
    assert pool.calls[0][2]["deadline"] == collector.deadline
