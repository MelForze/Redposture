"""Read Consul config entry lists in the existing selected actor and origin."""

from __future__ import annotations

import codecs
import hashlib
import time
import zlib
from collections.abc import Mapping
from dataclasses import replace
from typing import Any
from urllib.parse import urlunsplit

from ...clients.http_api import HttpResponse, format_http_authority
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_json import DiskJSONDocument
from ...discovery_paths import concat_discovery_text
from ...discovery_values import DiskBackedText
from ...json_stream import JSONPath
from ...storage_discovery import DiscoveryCollector

# Finite documented read-only API kinds; older/Community servers report their
# unsupported kinds explicitly rather than granting or fabricating empty data.
CONFIG_KINDS = (
    "proxy-defaults",
    "service-defaults",
    "service-resolver",
    "service-router",
    "service-splitter",
    "service-intentions",
    "ingress-gateway",
    "terminating-gateway",
    "mesh",
    "api-gateway",
    "bound-api-gateway",
    "http-route",
    "tcp-route",
    "inline-certificate",
    "file-system-certificate",
    "exported-services",
)


def _read_list(
    collector: DiscoveryCollector, pool: Any, url: str, headers: dict[str, str], timeout: float
) -> tuple[HttpResponse, Any, bool, str | None]:
    document = DiskJSONDocument(deadline=collector.deadline)
    status = 0
    response_headers: dict[str, str] = {}
    error_prefix = bytearray()
    error_length = 0
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    encoding = ""
    gzip_decoder: Any = None
    gzip_tail = b""

    def on_response(code: int, values: Mapping[str, str]) -> None:
        nonlocal status, encoding, gzip_decoder
        status = code
        response_headers.update(values)
        encoding = next(
            (str(value).strip().lower() for name, value in values.items() if name.lower() == "content-encoding"),
            "",
        )
        if status == 200:
            if encoding == "gzip":
                gzip_decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif encoding not in {"", "identity"}:
                raise ValueError("unsupported_http_content_encoding:" + encoding)

    def feed_decoded(chunk: bytes) -> None:
        if not chunk:
            return
        if not collector.charge(len(chunk)):
            raise TimeoutError("discover_time")
        try:
            text = decoder.decode(chunk)
        except UnicodeDecodeError as exc:
            if exc.start:
                document.feed(exc.object[: exc.start])
            raise
        document.feed(text.encode("utf-8"))

    def decode_gzip(chunk: bytes) -> None:
        pending = chunk
        drain = bool(pending)
        while pending or drain:
            if not collector.allowed():
                raise TimeoutError("discover_time")
            if gzip_decoder.eof:
                if pending:
                    raise ValueError("trailing_data_after_http_gzip")
                break
            decoded = gzip_decoder.decompress(pending, 65536)
            feed_decoded(decoded)
            if gzip_decoder.unused_data:
                raise ValueError("trailing_data_after_http_gzip")
            pending = gzip_decoder.unconsumed_tail
            drain = len(decoded) == 65536

    def receive(chunk: bytes) -> None:
        nonlocal error_length, gzip_tail
        if not collector.allowed():
            raise TimeoutError("discover_time")
        if status == 200:
            if gzip_decoder is None:
                feed_decoded(chunk)
            else:
                # Separate the final CRC/size trailer from the call
                # that emits JSON. CRC damage must not erase its whole
                # decoded closed prefix when it shares a network chunk.
                pending = gzip_tail + chunk
                gzip_tail = pending[-8:]
                decode_gzip(pending[:-8])
        else:
            if not collector.charge(len(chunk)):
                raise TimeoutError("discover_time")
            error_length += len(chunk)
            error_prefix.extend(chunk[: max(0, 1024 - len(error_prefix))])

    try:
        response = pool.request_stream(
            "GET",
            url,
            headers=headers,
            on_response=on_response,
            on_chunk=receive,
            chunk_size=65536,
            timeout=max(0.001, min(timeout, collector.deadline - time.monotonic())),
            deadline=collector.deadline,
            allow_cross_origin_redirects=False,
            preserve_authorization_on_cross_origin=False,
            follow_redirects_enabled=False,
            stream_response_body=True,
        )
        if response.status != 200:
            if error_length <= 1024:
                response = replace(response, body=bytes(error_prefix))
            return response, None, False, response.error or f"HTTP {response.status}"
        if gzip_decoder is not None:
            decode_gzip(gzip_tail)
            if not gzip_decoder.eof:
                raise ValueError("incomplete_http_gzip")
        if response.error or response.truncated:
            return response, document.completed_array(), False, response.error or "incomplete_response"
        document.feed(decoder.decode(b"", final=True).encode("utf-8"))
        values = document.finish()
        if not isinstance(values, list):
            return response, None, False, "invalid_config_collection"
        return response, values, True, None
    except (OSError, ValueError, UnicodeError, TimeoutError, zlib.error) as exc:
        response = HttpResponse(status, b"", response_headers, error=str(exc))
        return response, document.completed_array(), False, "config_read_error:" + str(exc)
    finally:
        document.close()


def discover_config_entries(
    ctx: Any,
    state: Any,
    collector: DiscoveryCollector,
    *,
    headers: dict[str, str],
    key: str | None,
    object_selector: str | None = None,
) -> bool | None:
    """Never widen an explicit object selection into global configuration reads."""
    collector.declare_sources(*("config_entries." + kind for kind in CONFIG_KINDS))
    if key is not None or object_selector is not None:
        debug = getattr(ctx, "debug_emit", None)
        if callable(debug):
            debug("consul config entries not requested: explicit object scope (" + (object_selector or "kv_key") + ")")
        return None
    assert collector.source_manifest is not None
    manifest = collector.source_manifest
    pool = state.http
    for kind in CONFIG_KINDS:
        if not collector.allowed():
            return None
        source = "consul.config_entries." + kind
        scope = "/v1/config/" + kind
        manifest.request(source, scope=scope)
        complete = False
        denied = unsupported = False
        with collector.source_guard(manifest, source):
            try:
                if pool is None:
                    collector.partial(scope, "HTTP_session_unavailable")
                    continue
                url = urlunsplit(
                    (
                        state.origin_scheme or state.scheme or "http",
                        format_http_authority(state.host or ctx.host, state.port or ctx.port),
                        state.base_path + scope,
                        "",
                        "",
                    )
                )
                response, rows, complete, error = _read_list(
                    collector,
                    pool,
                    url,
                    {"User-Agent": "RedPosture/1.0", "Accept": "application/json", **headers},
                    float(getattr(ctx.args, "timeout", 5.0)),
                )
                terminal = not response.error and not response.truncated
                denied = terminal and response.status in {401, 403}
                unsupported = terminal and response.status in {404, 405, 501}
                if terminal and response.status in {400, 500}:
                    # Native 1.17 returns 500 for newer kinds; a generic server
                    # failure or another kind's error is not product evidence.
                    unsupported = response.body.strip() == ("invalid config entry kind: " + kind).encode()
                filtered = any(
                    name.lower() == "x-consul-results-filtered-by-acls" and str(value).strip().lower() == "true"
                    for name, value in response.headers.items()
                )
                if error:
                    collector.partial(scope, error)
                if filtered:
                    denied = True
                    complete = False
                    collector.partial(scope, "config_entries_filtered_by_ACL")
                invalid = False
                if rows is not None:
                    for row in rows:
                        if not collector.allowed():
                            complete = False
                            break
                        if (
                            not isinstance(row, Mapping)
                            or row.get("Kind") != kind
                            or not isinstance(row.get("Name"), str)
                            or not row["Name"]
                            or len(row["Name"]) > 4096
                            or any(ord(c) < 32 or ord(c) == 127 for c in row["Name"])
                        ):
                            if not invalid:
                                collector.partial(scope, "invalid_config_identity")
                            invalid = True
                            complete = False
                            continue
                        location = scope + "/" + row["Name"]
                        for field in ("Namespace", "Partition"):
                            value = row.get(field)
                            if isinstance(value, str) and value:
                                location += "/" + field.lower() + "/" + value
                        manifest.read(source)
                        if not collector.add(location, row, charge=False):
                            complete = False
                    if complete:
                        collector.mark_accessible_source()
                if response.status == 429:
                    return False
            except OSError as exc:
                collector.partial(scope, "storage_failure:" + str(exc))
                complete = False
            finally:
                manifest.finish(source, complete=complete, denied=denied, unsupported=unsupported)

    return None


_AGENT_DEFINITIONS = (
    ("agent_services", "/v1/agent/services", "ID", "agent_service"),
    ("agent_checks", "/v1/agent/checks", "CheckID", "agent_check"),
)


def _agent_identity(value: Any, collector: DiscoveryCollector) -> tuple[str, int]:
    """Canonical completed UTF8 identity; no materialization or object equality."""
    if not isinstance(value, (str, DiskBackedText)):
        raise ValueError("invalid_agent_identity")
    digest = hashlib.sha256()
    length = 0
    chunks = (
        value.iter_text_chunks(max_chars=4096)
        if isinstance(value, DiskBackedText)
        else (value[offset : offset + 4096] for offset in range(0, len(value), 4096))
    )
    for chunk in chunks:
        if not collector.allowed():
            raise TimeoutError("discover_time")
        if any(ord(char) < 32 or ord(char) == 127 for char in chunk):
            raise ValueError("invalid_agent_identity")
        encoded = chunk.encode("utf-8")
        digest.update(encoded)
        length += len(encoded)
    if not length:
        raise ValueError("invalid_agent_identity")
    return digest.hexdigest(), length


def _read_agent_mapping(
    collector: DiscoveryCollector, pool: Any, url: str, headers: dict[str, str], timeout: float
) -> tuple[HttpResponse, Any, bool, str | None, tuple[str, int] | None]:
    """Retain closed mapping rows on disk; never scan an open child prefix."""
    document = DiskJSONDocument(deadline=collector.deadline)
    status = 0
    response_headers: dict[str, str] = {}
    error_prefix = bytearray()
    error_length = 0
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    encoding = ""
    gzip_decoder: Any = None
    gzip_tail = b""
    active_path: JSONPath | None = None
    active_identity: tuple[str, int] | None = None

    try:
        with DiscoveryFrontier() as identities:
            original_start = document.parser.on_container
            original_end = document.parser.on_container_end
            original_string = document.parser.on_string
            original_primitive = document.parser.on_primitive

            def container(path: JSONPath, kind: str) -> None:
                nonlocal active_path, active_identity
                if not path and kind != "object" or len(path) == 1 and kind != "object":
                    raise ValueError("invalid_agent_collection")
                if len(path) == 1:
                    identity = _agent_identity(path[0], collector)
                    # Claim before the document starts a repeated child, so its
                    # original closed row cannot be overwritten in the store.
                    if not identities.claim(identity[0] + ":" + str(identity[1])):
                        raise ValueError("duplicate_agent_identity")
                    active_path, active_identity = path, identity
                assert original_start is not None
                original_start(path, kind)

            def end_container(path: JSONPath, kind: str) -> None:
                nonlocal active_path, active_identity
                assert original_end is not None
                original_end(path, kind)
                if len(path) == 1:
                    active_path = active_identity = None

            def string(path: JSONPath, part: str, final: bool) -> None:
                if len(path) <= 1:
                    raise ValueError("invalid_agent_collection")
                original_string(path, part, final)

            def primitive(item: tuple[JSONPath, Any]) -> None:
                if len(item[0]) <= 1:
                    raise ValueError("invalid_agent_collection")
                assert original_primitive is not None
                original_primitive(item)

            document.parser.on_container = container
            document.parser.on_container_end = end_container
            document.parser.on_string = string
            document.parser.on_primitive = primitive

            def on_response(code: int, values: Mapping[str, str]) -> None:
                nonlocal status, encoding, gzip_decoder
                status = code
                response_headers.update(values)
                encoding = next(
                    (
                        str(value).strip().lower()
                        for name, value in values.items()
                        if name.lower() == "content-encoding"
                    ),
                    "",
                )
                if status == 200:
                    if encoding == "gzip":
                        gzip_decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    elif encoding not in {"", "identity"}:
                        raise ValueError("unsupported_http_content_encoding:" + encoding)

            def feed_decoded(chunk: bytes) -> None:
                if not chunk:
                    return
                if not collector.charge(len(chunk)):
                    raise TimeoutError("discover_time")
                try:
                    text = decoder.decode(chunk)
                except UnicodeDecodeError as exc:
                    if exc.start:
                        document.feed(exc.object[: exc.start])
                    raise
                document.feed(text.encode("utf-8"))

            def decode_gzip(chunk: bytes) -> None:
                pending = chunk
                drain = bool(pending)
                while pending or drain:
                    if not collector.allowed():
                        raise TimeoutError("discover_time")
                    if gzip_decoder.eof:
                        if pending:
                            raise ValueError("trailing_data_after_http_gzip")
                        break
                    decoded = gzip_decoder.decompress(pending, 65536)
                    feed_decoded(decoded)
                    if gzip_decoder.unused_data:
                        raise ValueError("trailing_data_after_http_gzip")
                    pending = gzip_decoder.unconsumed_tail
                    drain = len(decoded) == 65536

            def receive(chunk: bytes) -> None:
                nonlocal error_length, gzip_tail
                if not collector.allowed():
                    raise TimeoutError("discover_time")
                if status == 200:
                    if gzip_decoder is None:
                        feed_decoded(chunk)
                    else:
                        # Separate the final CRC/size trailer from the call
                        # that emits JSON. CRC damage must not erase its whole
                        # decoded closed prefix when it shares a network chunk.
                        pending = gzip_tail + chunk
                        gzip_tail = pending[-8:]
                        decode_gzip(pending[:-8])
                else:
                    if not collector.charge(len(chunk)):
                        raise TimeoutError("discover_time")
                    error_length += len(chunk)
                    error_prefix.extend(chunk[: max(0, 1024 - len(error_prefix))])

            def prefix() -> tuple[Any, tuple[str, int] | None]:
                # Recovery stops input and may attach its open child. Keep its
                # bounded canonical marker before closing the document, then
                # exclude that child after the disk mapping transfers ownership.
                incomplete = (
                    active_identity if active_path is not None and document.is_open_container(active_path) else None
                )
                values = document.partial_value()
                return (values if isinstance(values, Mapping) else None), incomplete

            try:
                response = pool.request_stream(
                    "GET",
                    url,
                    headers=headers,
                    on_response=on_response,
                    on_chunk=receive,
                    chunk_size=65536,
                    timeout=max(0.001, min(timeout, collector.deadline - time.monotonic())),
                    deadline=collector.deadline,
                    allow_cross_origin_redirects=False,
                    preserve_authorization_on_cross_origin=False,
                    follow_redirects_enabled=False,
                    stream_response_body=True,
                )
                if response.status != 200:
                    if error_length <= 1024:
                        response = replace(response, body=bytes(error_prefix))
                    return response, None, False, response.error or f"HTTP {response.status}", None
                if gzip_decoder is not None:
                    decode_gzip(gzip_tail)
                    if not gzip_decoder.eof:
                        raise ValueError("incomplete_http_gzip")
                if response.error or response.truncated:
                    rows, incomplete = prefix()
                    return response, rows, False, response.error or "incomplete_response", incomplete
                document.feed(decoder.decode(b"", final=True).encode("utf-8"))
                rows = document.finish()
                if not isinstance(rows, Mapping):
                    return response, None, False, "invalid_agent_collection", None
                return response, rows, True, None, None
            except (OSError, ValueError, UnicodeError, TimeoutError, zlib.error) as exc:
                response = HttpResponse(status, b"", response_headers, error=str(exc))
                rows, incomplete = prefix()
                return response, rows, False, "agent_read_error:" + str(exc), incomplete
    finally:
        document.close()


def discover_agent_definitions(
    ctx: Any,
    state: Any,
    collector: DiscoveryCollector,
    *,
    headers: dict[str, str],
    key: str | None,
    object_selector: str | None = None,
) -> None:
    """Read only this selected local agent; never follow registered addresses."""
    collector.declare_sources("agent_services", "agent_checks")
    if key is not None or object_selector is not None:
        return
    for category, scope, identity_field, source_kind in _AGENT_DEFINITIONS:
        if not collector.allowed():
            return
        with collector.source_attempt("consul." + category, scope=scope) as evidence:
            try:
                if state.http is None:
                    collector.partial(scope, "HTTP_session_unavailable")
                    continue
                url = urlunsplit(
                    (
                        state.origin_scheme or state.scheme or "http",
                        format_http_authority(state.host or ctx.host, state.port or ctx.port),
                        state.base_path + scope,
                        "",
                        "",
                    )
                )
                response, rows, complete, error, incomplete = _read_agent_mapping(
                    collector,
                    state.http,
                    url,
                    {"User-Agent": "RedPosture/1.0", "Accept": "application/json", **headers},
                    float(getattr(ctx.args, "timeout", 5.0)),
                )
                terminal = not response.error and not response.truncated
                evidence.status = response.status if terminal else None
                evidence.unsupported = terminal and response.status in {404, 405, 501}
                filtered = any(
                    name.lower() == "x-consul-results-filtered-by-acls" and str(value).strip().lower() == "true"
                    for name, value in response.headers.items()
                )
                if filtered:
                    evidence.status = 403
                    complete = False
                    collector.partial(scope, "agent_definitions_filtered_by_ACL")
                if error:
                    collector.partial(scope, error)
                if rows is not None:
                    for identity, row in rows.items():
                        if not collector.allowed():
                            complete = False
                            break
                        try:
                            marker = _agent_identity(identity, collector)
                            if marker == incomplete:
                                continue
                            if not isinstance(row, Mapping) or marker != _agent_identity(
                                row.get(identity_field), collector
                            ):
                                raise ValueError("invalid_agent_identity")
                        except ValueError:
                            collector.partial(scope, "invalid_agent_identity")
                            complete = False
                            continue
                        location: dict[str, Any] = {"source_kind": source_kind, "object": scope, "id": identity}
                        for field in ("Namespace", "Partition"):
                            value = row.get(field)
                            if isinstance(value, (str, DiskBackedText)):
                                location[field.lower()] = value
                        evidence.count += 1
                        if not collector.add(
                            concat_discovery_text(scope, "/", identity), row, charge=False, location=location
                        ):
                            complete = False
                if complete:
                    evidence.accept(0)
                if response.status == 429:
                    return
            except (OSError, TimeoutError) as exc:
                collector.partial(scope, "storage_or_read_failure:" + str(exc))
