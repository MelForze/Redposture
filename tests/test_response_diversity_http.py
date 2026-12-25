"""Advanced-only offline response interpretation; recorded provenance is adjacent."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for offline product response replays", allow_module_level=True)

from redposture_core.clients.http_api import (  # noqa: E402
    HttpResponse,
    _parse_http_response_bytes_detailed,
    decode_http_content,
)
from redposture_core.clients.rabbitmq_api import RabbitMQClient, RabbitMQResponse  # noqa: E402
from redposture_core.modules.jupyter.actions import _status as jupyter_status  # noqa: E402
from redposture_core.modules.nomad.actions import _config_version  # noqa: E402
from redposture_core.modules.spark.actions import _master as spark_master  # noqa: E402
from redposture_core.modules.token_api import json_value  # noqa: E402
from redposture_core.modules.yarn.actions import _info as yarn_info  # noqa: E402

_FIXTURES = Path(__file__).parent / "fixtures" / "response_resilience" / "http"


def _body(name: str) -> bytes:
    return (_FIXTURES / f"{name}.json").read_bytes()


def _response(body: bytes) -> HttpResponse:
    return HttpResponse(200, body, {"Content-Type": "application/json"})


@pytest.mark.parametrize("name", ["yarn_clusterinfo", "spark_json", "jupyter_status", "jupyter_api", "nomad_version"])
@pytest.mark.parametrize("encoding", ["identity", "gzip"])
@pytest.mark.parametrize("header", ["Content-Encoding", "cOnTeNt-EnCoDiNg"])
def test_recorded_metadata_preserves_exact_values_across_encoding(name: str, encoding: str, header: str) -> None:
    body = _body(name)
    expected = json.loads(body)
    response = _response(body if encoding == "identity" else gzip.compress(body, mtime=0))
    response = replace(response, headers={**response.headers, header: f" {encoding.upper()} "})
    decoded = decode_http_content(response, max_bytes=16_384)
    assert decoded.body == body
    assert json_value(decoded) == expected
    if name == "yarn_clusterinfo":
        assert yarn_info(json_value(decoded)) == expected["clusterInfo"]
        assert expected["clusterInfo"]["resourceManagerVersion"] == "3.3.6"
    elif name == "spark_json":
        assert spark_master(json_value(decoded)) is True
        assert expected["status"] == "ALIVE"
        assert expected["workers"] == []
    elif name == "jupyter_status":
        assert jupyter_status(json_value(decoded)) is True
        assert expected["connections"] == expected["kernels"] == 0
    elif name == "jupyter_api":
        assert expected == {"version": "2.21.1"}
    else:
        assert _config_version(json_value(decoded)) == "2.0.7"


@pytest.mark.parametrize("name", ["yarn_clusterinfo", "spark_json", "jupyter_status", "nomad_version"])
@pytest.mark.parametrize("failure", ["truncated", "transport-error", "bad-json", "bad-utf8"])
def test_incomplete_metadata_never_becomes_a_usable_document(name: str, failure: str) -> None:
    response = _response(_body(name))
    assert json_value(response) == json.loads(response.body)  # positive control
    if failure == "truncated":
        response = replace(response, truncated=True)
    elif failure == "transport-error":
        response = replace(response, error="offline replay interrupted")
    elif failure == "bad-json":
        response = replace(response, body=response.body.rstrip()[:-1])
    else:
        response = replace(response, body=b'{"version":"\xff"}')
    assert json_value(response) is None


@pytest.mark.parametrize("version", ["1.9.7", "2.0.7", "3.99.0-rc.2", "v4.1.0+build.8"])
def test_nomad_version_layouts_are_data_not_release_allowlists(version: str) -> None:
    # Synthetic layout variants around a historically recorded nested Version.
    nested = {"Version": {"Version": version, "Revision": "fixture-only"}}
    flattened = {"Version": version, "VersionPrerelease": ""}
    for value in (nested, flattened):
        parsed = json_value(_response(json.dumps(value).encode()))
        assert _config_version(parsed) == version
    assert _config_version({"Version": {"Version": 7}}) is None


@pytest.mark.parametrize("field", ["resourceManagerVersion", "hadoopVersion"])
def test_yarn_metadata_requires_typed_versions_without_losing_other_fields(field: str) -> None:
    recorded = json.loads(_body("yarn_clusterinfo"))
    assert yarn_info(recorded) == recorded["clusterInfo"]
    changed = json.loads(json.dumps(recorded))
    changed["clusterInfo"][field] = {"version": "3.3.6"}
    assert yarn_info(changed) is None
    assert recorded["clusterInfo"][field] == "3.3.6"


class _OfflineRabbitMQ(RabbitMQClient):
    """No pool or transport exists: one synthetic catalogue document only."""

    def __init__(self, value: Any) -> None:
        self.value = value
        self.calls = 0

    def get(
        self, path: str, params: dict[str, str | int] | None = None, *, accept: str = "application/json"
    ) -> RabbitMQResponse:
        self.calls += 1
        assert path == "/api/queues"
        assert self.calls == 1
        body = json.dumps(self.value, ensure_ascii=False).encode()
        return RabbitMQResponse(200, body=body, data=json.loads(body))


@pytest.mark.parametrize("paginated", [False, True])
@pytest.mark.parametrize("invalid", [None, "not-an-object", {"name": 3}, {"name": "bad", "vhost": []}])
def test_catalogue_keeps_valid_siblings_and_marks_invalid_rows(paginated: bool, invalid: Any) -> None:
    # Synthetic row shapes, deliberately no credentials, messages or queue content.
    first = {"name": "alpha", "vhost": "/", "messages": 0}
    last = {"name": "東京", "vhost": "team", "messages": 2}
    valid = [first, last]

    def payload(rows: list[Any]) -> Any:
        return {"items": rows, "page": 1, "page_count": 1} if paginated else rows

    control = _OfflineRabbitMQ(payload(valid)).collection("/api/queues", limit=10)
    assert control.items == valid
    assert (control.status, control.truncated, control.error_detail) == ("ok", False, None)
    client = _OfflineRabbitMQ(payload([first, invalid, last]))
    result = client.collection("/api/queues", limit=10)
    assert result.items == valid
    assert (result.status, result.truncated, result.http_status) == ("unexpected_response", True, 200)
    assert result.error_detail == "invalid collection row"
    assert client.calls == 1


@pytest.mark.parametrize("name", ["yarn_clusterinfo", "spark_json", "jupyter_status", "jupyter_api"])
@pytest.mark.parametrize("width", [1, 7, 64])
@pytest.mark.parametrize("encoding", ["identity", "gzip"])
def test_recorded_bodies_in_synthetic_chunk_framing(name: str, width: int, encoding: str) -> None:
    # Framing is synthetic: archived .http files already had their chunks removed.
    body = _body(name)
    encoded = gzip.compress(body, mtime=0) if encoding == "gzip" else body
    chunks = [encoded[i : i + width] for i in range(0, len(encoded), width)]
    framed = b"".join(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n" for chunk in chunks)
    raw = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
        + f"cOnTeNt-EnCoDiNg: {encoding}\r\n".encode()
        + b"Content-Type: application/json;charset=UTF-8\r\n\r\n"
        + framed
        + b"0\r\n\r\n"
    )
    status, headers, received, truncated = _parse_http_response_bytes_detailed(raw, response_cap=16_384)
    assert (status, received, truncated) == (200, encoded, False)
    decoded = decode_http_content(HttpResponse(status, received, headers), max_bytes=16_384)
    assert decoded.body == body
    assert json_value(decoded) == json.loads(body)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-32"])
@pytest.mark.parametrize("compressed", [False, True])
def test_json_byte_encoding_controls_preserve_valid_unicode(encoding: str, compressed: bool) -> None:
    # Synthetic JSON encoding controls, independent of any product fingerprint.
    # UTF-16/32 BOMs identify complete JSON documents, not malformed UTF-8 text.
    expected = {"name": "東京", "note": "π 😀", "version": "3.99.0-rc.2"}
    body = json.dumps(expected, ensure_ascii=False).encode(encoding)
    assert json.loads(body) == expected  # reference byte-JSON validity control
    response = _response(body)
    if compressed:
        response = replace(response, body=gzip.compress(body, mtime=0), headers={"Content-Encoding": "gzip"})
    decoded = decode_http_content(response, max_bytes=16_384)
    assert decoded.body == body
    assert json_value(decoded) == expected


@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize(
    ("index", "expected_body", "expected"),
    [(0, b"{}", {}), (1, b'{"repositories":[]}\n', {"repositories": []})],
)
def test_fresh_recorded_registry_body_dto(
    index: int, expected_body: bytes, expected: dict[str, Any], compressed: bool
) -> None:
    # Fresh owned product response; gzip variant is synthetic, not captured wire.
    recorded = _FIXTURES.parent / "recorded"
    manifest = json.loads((recorded / "registry-provenance.json").read_bytes())
    entry = manifest[index]
    body = (recorded / f"registry-{index}.body").read_bytes()
    assert body == expected_body
    assert hashlib.sha256(body).hexdigest() == entry["sha256"]
    assert entry["status"] == 200
    assert entry["request"] == ("GET /v2/" if index == 0 else "GET /v2/_catalog")
    response = HttpResponse(entry["status"], body, entry["headers"])
    if compressed:
        response = replace(
            response,
            body=gzip.compress(body, mtime=0),
            headers={**response.headers, "Content-Encoding": "gzip"},
        )
    decoded = decode_http_content(response, max_bytes=1024)
    assert decoded.status == 200
    assert decoded.body == expected_body
    assert json_value(decoded) == expected


@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize("index", [0, 1])
def test_fresh_recorded_nexus_status_and_catalogue_dto(index: int, compressed: bool) -> None:
    # Recorded ready status is valid HTTP without any JSON document.
    recorded = _FIXTURES.parent / "recorded"
    manifest = json.loads((recorded / "nexus-provenance.json").read_bytes())
    entry = manifest[index]
    body = (recorded / f"nexus-{index}.body").read_bytes()
    assert hashlib.sha256(body).hexdigest() == entry["sha256"]
    assert entry["status"] == 200
    assert entry["request"] == ("GET /service/rest/v1/status" if index == 0 else "GET /service/rest/v1/repositories")
    response = HttpResponse(entry["status"], body, entry["headers"])
    if compressed:
        response = replace(
            response,
            body=gzip.compress(body, mtime=0),
            headers={**response.headers, "Content-Encoding": "gzip"},
        )
    decoded = decode_http_content(response, max_bytes=4096)
    assert decoded.status == 200
    assert decoded.body == body
    if index == 0:
        assert body == b""
        assert json_value(decoded) is None
        return
    rows = [
        ("nuget-hosted", "nuget", "hosted", {}),
        ("nuget.org-proxy", "nuget", "proxy", {"proxy": {"remoteUrl": "https://api.nuget.org/v3/index.json"}}),
        ("nuget-group", "nuget", "group", {}),
        ("maven-releases", "maven2", "hosted", {}),
        ("maven-snapshots", "maven2", "hosted", {}),
        ("maven-central", "maven2", "proxy", {"proxy": {"remoteUrl": "https://repo1.maven.org/maven2/"}}),
        ("maven-public", "maven2", "group", {}),
    ]
    expected = [
        {
            "name": name,
            "format": format_name,
            "type": kind,
            "url": f"http://127.0.0.1:55513/repository/{name}",
            "attributes": attributes,
        }
        for name, format_name, kind, attributes in rows
    ]
    assert json_value(decoded) == expected


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-32"])
def test_direct_json_api_preserves_body_and_http_metadata(encoding: str) -> None:
    expected = {"name": "東京", "note": "π 😀"}
    body = json.dumps(expected, ensure_ascii=False).encode(encoding)
    response = HttpResponse(
        200,
        body,
        {"Content-Type": "application/json", "X-Replay": "synthetic"},
        request_url="http://offline.invalid/start",
        final_url="http://offline.invalid/metadata",
        redirect_history=("http://offline.invalid/start",),
    )
    before = replace(response, headers=dict(response.headers))
    assert response.json() == expected
    assert response == before
    assert response.body is body
    assert response.text == body.decode("utf-8", errors="replace")


@pytest.mark.parametrize(
    ("body", "error"),
    [(b'{"name":"\xff"}', UnicodeDecodeError), (b'{"name":', json.JSONDecodeError)],
)
def test_direct_json_api_rejects_bad_bytes_without_mutating_response(body: bytes, error: type[ValueError]) -> None:
    response = HttpResponse(
        200,
        body,
        {"Content-Type": "application/json"},
        error="existing transport diagnostic",
        truncated=True,
        request_url="http://offline.invalid/metadata",
        final_url="http://offline.invalid/metadata",
    )
    before = replace(response, headers=dict(response.headers))
    with pytest.raises(error):
        response.json()
    assert response == before
    assert response.body is body
    assert response.text == body.decode("utf-8", errors="replace")
