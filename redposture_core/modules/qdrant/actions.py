"""qdrant audit actions and compatibility helpers."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import uuid
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import count, islice
from typing import Any

from ...clients.http_api import (
    HttpApiClient,
    HttpClientConfig,
    build_http_target_url,
    http_response_origin,
    http_response_requires_https,
    http_scheme_candidates,
    resolve_http_scheme,
)
from ...clients.http_redirects import is_redirect_policy_error
from ...clients.http_session import HttpSessionPool
from ...console import Console
from ...detection_io import DetectCall, DetectDelay, HttpRead, run_sync
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_paths import Text, concat_discovery_text
from ...discovery_sources import SourceRead
from ...discovery_spool import SpoolingStrings
from ...discovery_values import DiskBackedText
from ...http_headers import HttpAuthHeaderContext, http_auth_header_context
from ...json_stream import JSONPath, JSONScalarStream
from ...rendering import (
    BooleanColorRule,
    CountColorRule,
    RegexColorRule,
    format_count_value,
    render_colored_marker_line,
    render_tagged_detail_line,
)
from ...scheduler import NestedSchedulerCancelled
from ...servers import server_listen_port
from ...stage_runtime import (
    StageTelemetryBuilder,
    format_retry_decision,
    merge_stage_records,
)
from ...storage_discovery import DiscoveryCollector
from ...utils import (
    DEFAULT_MAX_NETWORK_HOSTS,
    collect_scan_ports,
    collect_scan_targets,
    utc_now_iso,
)

_QDRANT_TAG = "QDRANT"
_QDRANT_DEFAULT_PORT = 6333
_QDRANT_SSRF_PRIORITY = "replica"
_QDRANT_SSRF_LISTENER_BIND = "0.0.0.0"
_QDRANT_SSRF_RESPONSE_FILE_ENV = "REDPOSTURE_QDRANT_SSRF_RESPONSE_FILE"
_QDRANT_SSRF_RESPONSE_MAX_BYTES = 64 * 1024 * 1024
_QDRANT_GHSA_F632_VM87_2M2F_RANGE_MIN = (1, 9, 3)
_QDRANT_GHSA_F632_VM87_2M2F_RANGE_MAX_EXCL = (1, 15, 6)
_CONNECTION_TIMEOUT_PREFIX = "connection timeout"
_CONNECTION_REFUSED_PREFIX = "connection refused"
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_QDRANT_DEEP_STATUSES = {"open_no_auth", "open_auth", "unknown_auth"}


@dataclass
class QdrantLifecycleState:
    detect_record: dict[str, Any] | None = None
    action_headers: dict[str, str] | None = None
    action_source: str | None = None
    deep_record: dict[str, Any] | None = None
    http: HttpSessionPool | None = None
    scheme: str | None = None
    host: str | None = None
    port: int | None = None
    origin_resolved: bool = False
    active_discovery_collector: DiscoveryCollector | None = None
    active_discovery_record: dict[str, Any] | None = None
    discover_enabled: bool = False
    discover_started_at: float | None = None
    discover_deadline: float | None = None
    discovery_cancelled: Callable[[], bool] | None = None
    reader_nonce: str = field(default_factory=lambda: uuid.uuid4().hex)
    response_receipts: dict[str, Any] = field(default_factory=dict)
    readonly_discovery: bool = False
    catalogue_discovery_error: str | None = None
    catalogue_discovery_bytes: int = 0
    closed: bool = False

    def close(self) -> None:
        self.closed = True
        self.response_receipts.clear()
        self.discovery_cancelled = None
        self.active_discovery_collector = None
        self.active_discovery_record = None
        if self.http is not None:
            self.http.close()
            self.http = None


_THREAD_LOCAL_TRANSPORT = threading.local()
_DETECT_RESPONSE_CAP = 256 * 1024


def qdrant_lifecycle_state_factory(ctx: Any) -> QdrantLifecycleState:
    target_scheme = str(getattr(getattr(ctx, "target", None), "scheme", "") or "").lower()
    return QdrantLifecycleState(
        http=HttpSessionPool(
            timeout=float(getattr(ctx.args, "timeout", 1.0)),
            insecure=True,
            proxy=getattr(ctx.args, "_proxy_config", None),
        ),
        scheme=target_scheme if target_scheme in {"http", "https"} else None,
        host=str(getattr(ctx, "host", "") or "") or None,
        port=int(ctx.port) if getattr(ctx, "port", None) is not None else None,
    )


def _activate_qdrant_transport(state: QdrantLifecycleState) -> None:
    _THREAD_LOCAL_TRANSPORT.state = state


def _configure_qdrant_discovery(ctx: Any) -> None:
    state = ctx.lifecycle_state
    if not isinstance(state, QdrantLifecycleState) or not bool(getattr(ctx.args, "discover", False)):
        return
    state.discover_enabled = True
    if state.discover_started_at is None:
        from ...discovery_options import DEFAULT_DISCOVER_TIME

        started = getattr(ctx, "discovery_started_at", None)
        state.discover_started_at = time.monotonic() if started is None else float(started)
        state.discover_deadline = state.discover_started_at + float(
            getattr(ctx.args, "discover_time", None) or DEFAULT_DISCOVER_TIME
        )
    state.discovery_cancelled = getattr(ctx, "cancelled", None)


def _clip(text: str, width: int = 80) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


def _friendly_error_text(value: str) -> str:
    from ...utils import friendly_error_text

    return friendly_error_text(value)


def _friendly_error_from_exception(exc: BaseException) -> str:
    from ...utils import friendly_error_from_exception

    return friendly_error_from_exception(exc)


def _is_connection_timeout_fail_record(record: dict[str, Any]) -> bool:
    if str(record.get("status") or "") != "fail":
        return False
    error_text = str(record.get("error") or "").strip().lower()
    return bool(error_text) and (
        error_text.startswith(_CONNECTION_TIMEOUT_PREFIX) or error_text.startswith(_CONNECTION_REFUSED_PREFIX)
    )


def _normalize_inline_text(value: str) -> str:
    return " ".join(str(value or "").split())


def _json_compact(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return _normalize_inline_text(str(value))


def _http_json_request(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    response_size_cap: int | None = None,
    response_meter: Callable[[int], bool] | None = None,
) -> tuple[int, Any, str | None]:
    return run_sync(
        _http_json_request_steps(
            host,
            port,
            method,
            path,
            timeout,
            headers=headers,
            payload=payload,
            response_size_cap=response_size_cap,
            response_meter=response_meter,
        )
    )


def _http_json_request_steps(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    response_size_cap: int | None = None,
    response_meter: Callable[[int], bool] | None = None,
) -> Any:
    body_bytes: bytes | None = None
    req_headers = {
        "User-Agent": "RedPosture/1.0",
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)
    if payload is not None:
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    state = getattr(_THREAD_LOCAL_TRANSPORT, "state", None)
    if isinstance(state, QdrantLifecycleState) and state.closed and state.discover_enabled:
        return 0, None, "Qdrant discovery session is closed"
    cap = _DETECT_RESPONSE_CAP if path.partition("?")[0] in {"/", "/collections"} else 10 * 1024 * 1024
    if response_size_cap is not None:
        cap = min(cap, max(0, int(response_size_cap)))
    if isinstance(state, QdrantLifecycleState) and state.http is not None:
        bound_discovery_request = state.discover_enabled and (
            path == "/collections" or path.startswith("/collections/") or bool(headers)
        )
        request_host = state.host or str(host)
        request_port = state.port or int(port)
        schemes = (
            (str(state.scheme or ("https" if request_port in {443, 6334} else "http")),)
            if method.upper() not in {"GET", "HEAD"}
            else http_scheme_candidates(state.scheme, request_port, tls_ports=frozenset({443, 6334}))
        )
        response = None
        for scheme in schemes:
            url = build_http_target_url(
                request_host,
                request_port,
                path,
                default_scheme=str(scheme),
                override_bound_scheme=True,
            )
            http_options: dict[str, Any] = {
                "headers": req_headers,
                "body": body_bytes,
                "timeout": timeout,
                "response_size_cap": cap,
            }
            if bound_discovery_request:
                http_options["allow_cross_origin_redirects"] = False
            response = yield HttpRead(state.http, method, url, http_options)
            if bound_discovery_request and is_redirect_policy_error(response):
                return 0, None, str(response.error)
            discovery_size_boundary = (
                state.discover_enabled
                and method.upper() == "GET"
                and (path == "/collections" or path.startswith("/collections/") and path.count("/") == 2)
                and response.status == 200
                and response.truncated
                and response.error == "decompressed HTTP response exceeds limit"
            )
            if (response.error is None or discovery_size_boundary) and not (
                scheme == "http"
                and http_response_requires_https(
                    response.status, getattr(response, "body", getattr(response, "text", ""))
                )
            ):
                observed_origin = http_response_origin(
                    response,
                    fallback_scheme=str(scheme),
                    fallback_host=request_host,
                    fallback_port=request_port,
                )
                if state.discover_enabled:
                    requested = urllib.parse.urlsplit(url)
                    requested_origin = (
                        requested.scheme,
                        requested.hostname,
                        requested.port or (443 if requested.scheme == "https" else 80),
                    )
                    public_tls_upgrade = (
                        path in {"/", "/service/info"}
                        and not headers
                        and requested_origin[0] == "http"
                        and observed_origin[0] == "https"
                        and observed_origin[1] == requested_origin[1]
                    )
                    if observed_origin != requested_origin and not public_tls_upgrade:
                        state.response_receipts.clear()
                        return 0, None, "cross-origin Qdrant discovery response cannot select a credential endpoint"
                state.scheme, state.host, state.port = observed_origin
                state.origin_resolved = True
                break
        assert response is not None
    else:
        scheme = yield DetectCall(resolve_http_scheme, (host, port, timeout), {"probe_path": "/collections"})
        url = build_http_target_url(host, port, path, default_scheme=scheme)
        response = yield DetectCall(
            HttpApiClient(HttpClientConfig(timeout=timeout, response_size_cap=cap, insecure=True)).request,
            (method, url),
            {"headers": req_headers, "body": body_bytes, "timeout": timeout},
        )
    if isinstance(state, QdrantLifecycleState) and state.discover_enabled:
        from .response_reader import ResponseReceipt, remember

        remember(state, method, path, url, req_headers, response)
        receipt = state.response_receipts.get("info")
        if isinstance(receipt, ResponseReceipt) and receipt.path == path and method.upper() == "GET":
            return response.status, receipt, None
    if bool(getattr(response, "truncated", False)):
        return 0, None, "byte_budget" if response_size_cap is not None else "HTTP response exceeds limit"
    if response.error:
        return 0, None, _friendly_error_text(response.error)
    status = int(response.status)
    raw = response.body
    if response_meter is not None and not response_meter(len(raw)):
        return 0, None, "byte_budget"

    if not raw:
        return status, None, None
    text = raw.decode("utf-8", errors="replace")
    try:
        return status, json.loads(text), None
    except json.JSONDecodeError:
        return status, text, None


def _qdrant_headers(api_key: str | None) -> dict[str, str] | None:
    token = str(api_key or "").strip()
    if not token:
        return None
    return {"api-key": token}


def _qdrant_extract_version(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    raw_version = payload.get("version")
    if isinstance(raw_version, str) and raw_version.strip():
        return raw_version.strip()
    result = payload.get("result")
    if isinstance(result, dict):
        raw_version = result.get("version")
        if isinstance(raw_version, str) and raw_version.strip():
            return raw_version.strip()
    return None


def _parse_semver_triplet(value: str | None) -> tuple[int, int, int] | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", raw)
    if not match:
        return None
    try:
        return int(match.group(1)), int(match.group(2)), int(match.group(3))
    except (TypeError, ValueError):
        return None


def _semver_in_half_open_range(
    version: tuple[int, int, int] | None,
    *,
    min_incl: tuple[int, int, int],
    max_excl: tuple[int, int, int],
) -> bool | None:
    if version is None:
        return None
    return min_incl <= version < max_excl


def _qdrant_is_root_payload(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    title = str(payload.get("title") or "").strip().lower()
    if "qdrant" in title:
        return True
    return False


def _qdrant_error_text(payload: Any, *, fallback_status: int | None = None) -> str | None:
    if isinstance(payload, dict):
        status_value = payload.get("status")
        if isinstance(status_value, dict):
            err = status_value.get("error")
            if isinstance(err, str) and err.strip():
                return _normalize_inline_text(err)
        for key in ("error", "message", "detail"):
            raw = payload.get(key)
            if isinstance(raw, str) and raw.strip():
                return _normalize_inline_text(raw)
        try:
            rendered = _json_compact(payload)
        except Exception:
            rendered = None
        if rendered:
            return rendered
    if isinstance(payload, list):
        return _json_compact(payload)
    if isinstance(payload, str):
        text = _normalize_inline_text(payload)
        return text or None
    if fallback_status is not None and fallback_status > 0:
        return f"status={fallback_status}"
    return None


def _qdrant_collections_from_payload(payload: Any) -> list[str] | None:
    if not isinstance(payload, Mapping):
        return None
    if "status" in payload and payload["status"] != "ok":
        return None
    result = payload.get("result")
    if not isinstance(result, Mapping):
        return None
    items = result.get("collections")
    if not isinstance(items, list):
        return None
    from ...discovery_containers import DiskContainer
    from ...discovery_spool import SpoolingStrings

    if isinstance(payload, DiskContainer):
        names_disk = SpoolingStrings()
        try:
            with DiscoveryFrontier() as seen_disk:
                for item in items:
                    if not isinstance(item, Mapping):
                        return None
                    name = item.get("name")
                    if not isinstance(name, str) or not name:
                        return None
                    if seen_disk.claim(name):
                        names_disk.append(name)
            names_disk.finish()
            return names_disk
        except BaseException:
            names_disk.finish()
            raise
    names: list[str] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            return None
        raw_name = item.get("name")
        if not isinstance(raw_name, str) or not raw_name:
            return None
        name = raw_name
        if name in seen:
            continue
        seen.add(name)
        names.append(name)
    return names


def _qdrant_names_view(names: list[str] | None) -> list[str]:
    from ...discovery_spool import SpoolingStrings

    return names if isinstance(names, SpoolingStrings) else list(names or [])


def _qdrant_same_names(first: list[str], second: list[str]) -> bool:
    if len(first) != len(second):
        return False
    with DiscoveryFrontier() as known:
        for name in first:
            known.claim(name)
        return all(not known.claim(name) for name in second)


def _qdrant_full_catalogue(ctx: Any, headers: dict[str, str] | None, *, selected: bool) -> Any:
    """A capped response is a continuation witness, never an auth verdict."""
    state = ctx.lifecycle_state
    if not isinstance(state, QdrantLifecycleState) or not state.discover_enabled:
        return None
    from .response_reader import decode_response, take

    receipt = take(state, "/collections", headers)
    if receipt is None:
        return None
    state.readonly_discovery = True
    if selected:
        # The user's collection selector must not cause a new full catalogue
        # GET merely to unlock its read-only information/scroll requests.
        state.catalogue_discovery_error = "oversized catalogue not expanded for selected collection"
        return receipt.response.status, None, state.catalogue_discovery_error, True
    status, reply, error = decode_response(state, receipt, headers, float(getattr(ctx.args, "timeout", 5)))
    state.catalogue_discovery_bytes = reply.bytes_read
    state.catalogue_discovery_error = error
    return status, reply.value, error, True


def _qdrant_complete_anonymous_catalogue(ctx: Any, record: dict[str, Any], *, selected: bool) -> bool:
    completed = _qdrant_full_catalogue(ctx, None, selected=selected)
    if completed is None:
        return False
    status, payload, error, _owned = completed
    names = _qdrant_collections_from_payload(payload)
    if names is None:
        return False
    state = ctx.lifecycle_state
    custom = bool(http_auth_header_context().custom_header_names)
    complete = status == 200 and error is None
    record.update(
        collections=names,
        collections_count=len(names) if complete else None,
        collections_list_error=error,
        collections_source="custom_headers" if custom else "anonymous",
        status="open_no_auth" if complete and not custom else "unknown_auth",
    )
    if complete:
        record.update(anonymous_access=None if custom else True, auth_required=None if custom else False)
    state.action_headers = None
    state.action_source = "custom_headers" if custom else "anonymous"
    return True


def _qdrant_key_rejected(status: int, payload: Any, error: str | None) -> bool:
    return (
        error is None
        and status in {401, 403}
        and str(_qdrant_error_text(payload) or "").casefold() == "invalid api key or jwt"
    )


def _qdrant_key_unknown_reason(status: int, detail: str | None) -> str:
    return f"API-key proof unavailable; observed /collections status={status}; " + (
        detail or "no complete independently protected collection response"
    )


def _qdrant_looks_like_response(payload: Any) -> bool:
    if _qdrant_is_root_payload(payload):
        return True
    if isinstance(payload, dict):
        status_value = payload.get("status")
        if isinstance(status_value, dict):
            return re.search(r"\bqdrant\b", str(status_value.get("error") or ""), re.I) is not None
    return False


def _qdrant_compatible_response(payload: Any) -> bool:
    """Generic envelopes trigger correlation but cannot confirm the vendor."""
    if isinstance(payload, dict):
        if _qdrant_is_root_payload(payload):
            return True
        result = payload.get("result")
        status_value = payload.get("status")
        if isinstance(result, dict) and isinstance(result.get("collections"), list) and status_value == "ok":
            collections = result["collections"]
            if all(
                isinstance(item, dict)
                and isinstance(item.get("name"), str)
                and bool(str(item.get("name") or "").strip())
                for item in collections
            ):
                return True
        if isinstance(status_value, dict) and "error" in status_value:
            error_text = str(status_value.get("error") or "").lower()
            return "time" in payload or "usage" in payload or "qdrant" in error_text or "api key" in error_text
    return False


def _qdrant_get_root_info(
    host: str, port: int, timeout: float, *, headers: dict[str, str] | None = None
) -> tuple[int, Any, str | None]:
    return run_sync(_qdrant_get_root_info_steps(host, port, timeout, headers=headers))


def _qdrant_get_root_info_steps(host: str, port: int, timeout: float, *, headers: dict[str, str] | None = None) -> Any:
    status, payload, error = yield DetectCall(
        _http_json_request, (host, port, "GET", "/", timeout), {"headers": headers}
    )
    if error is None and status not in {0, 404}:
        return status, payload, None
    # Fallback for some deployments/proxies: `/service/info`.
    status2, payload2, error2 = yield DetectCall(
        _http_json_request, (host, port, "GET", "/service/info", timeout), {"headers": headers}
    )
    if error2 is None or error is not None:
        return status2, payload2, error2
    return status, payload, error


def _qdrant_get_collections(
    host: str, port: int, timeout: float, *, headers: dict[str, str] | None = None
) -> tuple[int, Any, str | None]:
    return run_sync(_qdrant_get_collections_steps(host, port, timeout, headers=headers))


def _qdrant_get_collections_steps(
    host: str, port: int, timeout: float, *, headers: dict[str, str] | None = None
) -> Any:
    return (yield DetectCall(_http_json_request, (host, port, "GET", "/collections", timeout), {"headers": headers}))


def _qdrant_get_collection_info(
    host: str,
    port: int,
    timeout: float,
    collection_name: str,
    *,
    headers: dict[str, str] | None = None,
    response_size_cap: int | None = None,
    response_meter: Callable[[int], bool] | None = None,
) -> tuple[int, Any, str | None]:
    encoded_name = urllib.parse.quote(collection_name, safe="")
    state = getattr(_THREAD_LOCAL_TRANSPORT, "state", None)
    if isinstance(state, QdrantLifecycleState) and state.discover_enabled:
        # Scanning/spooling a full info object can outlive server keep-alive.
        # Close this response rather than replaying the following scroll POST.
        headers = {**dict(headers or {}), "Connection": "close"}
    budget_options: dict[str, Any] = {}
    if response_size_cap is not None:
        budget_options["response_size_cap"] = response_size_cap
    if response_meter is not None:
        budget_options["response_meter"] = response_meter
    result = _http_json_request(
        host,
        port,
        "GET",
        f"/collections/{encoded_name}",
        timeout,
        headers=headers,
        **budget_options,
    )
    if isinstance(state, QdrantLifecycleState) and state.discover_enabled:
        from .response_reader import ResponseReceipt, decode_response, take

        if isinstance(result[1], ResponseReceipt):
            receipt = take(state, f"/collections/{encoded_name}", headers)
            if receipt is not result[1]:
                raise ValueError("Qdrant info receipt was replaced")
            collector = state.active_discovery_collector
            return decode_response(
                state,
                receipt,
                headers,
                timeout,
                meter=response_meter,
                on_complete_info=(lambda value: _qdrant_scan_cached_collection_info(collector, collection_name, value))
                if collector is not None
                else None,
            )
    return result


def _qdrant_scroll_payloads(
    host: str,
    port: int,
    timeout: float,
    collection_name: str,
    *,
    headers: dict[str, str] | None,
    collector: DiscoveryCollector | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    with DiscoveryFrontier() if collector is not None else nullcontext(None) as frontier:
        if collector is None:
            return _qdrant_scroll_payloads_inner(
                host, port, timeout, collection_name, headers=headers, collector=None, frontier=frontier
            )
        with collector.source_attempt(
            "qdrant.point_payloads", scope="complete_selected_collection_scrolls"
        ) as evidence:
            points, partial = _qdrant_scroll_payloads_inner(
                host,
                port,
                timeout,
                collection_name,
                headers=headers,
                collector=collector,
                frontier=frontier,
                source_evidence=evidence,
            )
            if not partial:
                evidence.accept(count=0)
            return points, partial


class _QdrantSinglePointStream:
    """Inspect one oversized scroll point without retaining its JSON body."""

    def __init__(self, collector: DiscoveryCollector, collection: str, page_number: int) -> None:
        self.collector = collector
        self.collection = collection
        self.page_number = page_number
        self.point_id: str | int | None = None
        self.next_offset: str | int | None = None
        self.offset_seen = False
        self.points_seen = False
        self.point_seen = False
        self.payload_seen = False
        self._active_path: JSONPath | None = None
        self._parts: list[str] = []
        self._part_length = 0
        self._disk: DiskBackedText | None = None
        self.parser = JSONScalarStream(
            self._string, on_primitive=self._primitive, on_container=self._container, deadline=collector.deadline
        )

    def _container(self, path: JSONPath, kind: str) -> None:
        if path == ("result", "points"):
            if kind != "array":
                raise ValueError("invalid Qdrant points")
            self.points_seen = True
        elif len(path) == 3 and path[:2] == ("result", "points"):
            if path[2] != 0 or kind != "object":
                raise ValueError("unexpected Qdrant point")
            self.point_seen = True
        elif path == ("result", "points", 0, "payload"):
            if kind != "object":
                raise ValueError("invalid Qdrant payload")
            self.payload_seen = True

    def _primitive(self, entry: tuple[JSONPath, Any]) -> None:
        path, value = entry
        if path == ("result", "next_page_offset"):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
                raise ValueError("invalid Qdrant offset")
            self.next_offset = value
            self.offset_seen = True
        elif path == ("result", "points", 0, "id"):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError("invalid Qdrant point ID")
            self.point_id = value
        else:
            self._inspect(path, value)

    def _string(self, path: JSONPath, fragment: str, final: bool) -> None:
        if self._active_path is None:
            self._active_path = path
        if path != self._active_path:
            raise ValueError("overlapping Qdrant scalars")
        self._part_length += len(fragment)
        if self._disk is None and self._part_length > 64 * 1024:
            self._disk = DiskBackedText()
            for part in self._parts:
                self._disk.append_text(part)
            self._parts.clear()
        if self._disk is not None:
            self._disk.append_text(fragment)
        else:
            self._parts.append(fragment)
        if not final:
            return
        value: str | DiskBackedText
        if self._disk is None:
            value = "".join(self._parts)
        else:
            self._disk.finish()
            value = self._disk
        self._active_path = None
        self._parts.clear()
        self._part_length = 0
        self._disk = None
        if path == ("result", "next_page_offset"):
            if not isinstance(value, str):
                value.close()
                raise ValueError("oversized Qdrant offset")
            self.next_offset = value
            self.offset_seen = True
        elif path == ("result", "points", 0, "id"):
            if not isinstance(value, str):
                value.close()
                raise ValueError("oversized Qdrant point ID")
            self.point_id = value
        else:
            self._inspect(path, value)

    def _inspect(self, path: JSONPath, value: Any) -> None:
        if path[:4] != ("result", "points", 0, "payload") or len(path) < 5:
            if isinstance(value, DiskBackedText):
                value.close()
            return
        key = next((part for part in reversed(path[4:]) if isinstance(part, (str, DiskBackedText))), str(path[-1]))
        field_parts: list[Text] = []
        for part in path[4:]:
            if field_parts:
                field_parts.append(".")
            field_parts.append(str(part) if isinstance(part, int) else part)
        source = concat_discovery_text(f"collection.{self.collection}.page.{self.page_number}.point.0.", *field_parts)
        if isinstance(value, DiskBackedText):
            prefix = next(value.iter_text_chunks(max_chars=64), "").lstrip()
            if prefix.startswith(("{", "[")):
                self.collector.partial(source, "nested_json_string_unscanned")
                value.close()
                return
        prior_findings = len(self.collector.findings)
        self.collector.add(source, {key: value}, charge=False)
        if isinstance(value, DiskBackedText) and len(self.collector.findings) == prior_findings:
            value.close()

    def close(self) -> None:
        self.parser.close()
        if self._disk is not None:
            self._disk.close()


def _qdrant_stream_oversized_point(
    host: str,
    port: int,
    timeout: float,
    encoded_collection: str,
    request_body: dict[str, Any],
    headers: dict[str, str] | None,
    collector: DiscoveryCollector,
    page_number: int,
    *,
    on_status: Callable[[int], None] | None = None,
) -> tuple[dict[str, Any] | None, str | int | None, str | None]:
    state = getattr(_THREAD_LOCAL_TRANSPORT, "state", None)
    if not isinstance(state, QdrantLifecycleState) or state.http is None:
        return None, None, "response_truncated"
    scheme = state.scheme or ("https" if port in {443, 6334} else "http")
    url = build_http_target_url(
        state.host or host,
        state.port or port,
        f"/collections/{encoded_collection}/points/scroll",
        default_scheme=scheme,
        override_bound_scheme=True,
    )
    decoder = _QdrantSinglePointStream(collector, urllib.parse.unquote(encoded_collection), page_number)

    received_status = 0

    def on_response(status: int, _headers: Any) -> None:
        nonlocal received_status
        received_status = status
        if on_status is not None:
            on_status(status)

    def on_chunk(chunk: bytes) -> None:
        if not collector.charge(len(chunk)):
            raise TimeoutError("discover_time")
        if received_status == 200:
            decoder.parser.feed(chunk)

    try:
        response = state.http.request_stream(
            "POST",
            url,
            headers={
                "User-Agent": "RedPosture/1.0",
                "Accept": "application/json",
                "Content-Type": "application/json",
                **(headers or {}),
            },
            body=json.dumps(request_body, ensure_ascii=False).encode(),
            on_chunk=on_chunk,
            on_response=on_response,
            chunk_size=max(1, min(collector.remaining, 64 * 1024)),
            timeout=timeout,
            deadline=collector.deadline,
        )
        if response.error or response.truncated or response.status != 200:
            return None, None, str(response.error or f"status={response.status}")
        if received_status != 200:
            return None, None, "response_headers_unverified"
        decoder.parser.finish()
        if not decoder.points_seen or not decoder.offset_seen:
            return None, None, "invalid_scroll_response"
        if not decoder.point_seen:
            return None, decoder.next_offset, None
        if decoder.point_id is None or not decoder.payload_seen:
            return None, None, "invalid_scroll_point"
        return {"id": decoder.point_id, "payload": None}, decoder.next_offset, None
    except (ValueError, UnicodeError, TimeoutError) as exc:
        return None, None, str(exc) or "invalid_scroll_response"
    finally:
        decoder.close()


def _qdrant_scroll_payloads_inner(
    host: str,
    port: int,
    timeout: float,
    collection_name: str,
    *,
    headers: dict[str, str] | None,
    collector: DiscoveryCollector | None,
    frontier: DiscoveryFrontier | None,
    source_evidence: SourceRead | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Read payloads without mutation, streaming discovery within its budget."""
    encoded = urllib.parse.quote(collection_name, safe="")
    points: list[dict[str, Any]] = []
    offset: Any = None
    seen_offsets: set[str] = set()
    byte_count = 0
    partial = False
    page_size = 100
    page_number = 0
    for _page in count():
        if collector is None and _page >= 10:
            break
        request_options: dict[str, Any] = {}
        request_timeout = timeout
        if collector is not None:
            # Keep ordinary JSON scroll pages small; a single large payload is
            # handled by the streaming point reader below.
            response_cap = collector.cap(1024 * 1024)
            if not response_cap:
                return points, True
            request_timeout = min(timeout, max(0.001, collector.deadline - time.monotonic()))
            request_options = {"response_size_cap": response_cap, "response_meter": collector.charge}
        request_body: dict[str, Any] = {"limit": page_size, "with_payload": True, "with_vector": False}
        if offset is not None:
            request_body["offset"] = offset
        status, body, error = _http_json_request(
            host,
            port,
            "POST",
            f"/collections/{encoded}/points/scroll",
            request_timeout,
            headers=headers,
            payload=request_body,
            **request_options,
        )
        if source_evidence is not None:
            source_evidence.status = status
        if collector is not None and error == "byte_budget" and page_size > 1 and collector.allowed():
            page_size = max(1, page_size // 2)
            continue
        if collector is not None and error == "byte_budget" and page_size == 1 and collector.allowed():
            streamed_point, next_offset, stream_error = _qdrant_stream_oversized_point(
                host,
                port,
                request_timeout,
                encoded,
                request_body,
                headers,
                collector,
                page_number + 1,
                on_status=lambda status: (
                    setattr(source_evidence, "status", status) if source_evidence is not None else None
                ),
            )
            if stream_error:
                collector.partial(f"collection.{collection_name}", stream_error)
                return points, True
            collector.mark_accessible_source()
            if source_evidence is not None:
                source_evidence.count = 1
            if streamed_point is not None:
                if len(points) < 1000:
                    points.append(streamed_point)
                page_number += 1
            if next_offset is None:
                return points, partial
            marker = _json_compact(next_offset)
            if frontier is not None and not frontier.claim("offset:" + marker):
                collector.partial(f"collection.{collection_name}", "repeated_offset")
                return points, True
            offset = next_offset
            continue
        result = body.get("result") if isinstance(body, dict) else None
        page_points = result.get("points") if isinstance(result, dict) else None
        if error or status != 200 or not isinstance(page_points, list):
            if collector is not None:
                collector.partial(f"collection.{collection_name}", error or f"status={status}")
            return points, True
        if collector is not None:
            collector.mark_accessible_source()
        remaining = 1000 - len(points) if collector is None else len(page_points)
        selected: list[dict[str, Any]] = []
        for point in page_points:
            if not isinstance(point, dict):
                partial = True
                if collector is not None:
                    collector.partial(f"collection.{collection_name}", "invalid_point")
            elif len(selected) < remaining:
                selected.append({"id": point.get("id"), "payload": point.get("payload")})
            else:
                partial = True
        if collector is None:
            byte_count += len(json.dumps(selected, ensure_ascii=False, default=str).encode())
            if byte_count > 8 * 1024 * 1024:
                return points, True
        else:
            if not collector.add(f"collection.{collection_name}.page.{page_number + 1}", selected, charge=False):
                return points, True
            if source_evidence is not None and (selected or not page_points):
                # One selected collection has completed content, even if a
                # later scroll page is cancelled. Final completeness is separate.
                source_evidence.count = 1
        if collector is not None:
            points.extend({"id": point["id"], "payload": None} for point in selected[: max(0, 1000 - len(points))])
        else:
            points.extend(selected)
        page_number += 1
        offset = result.get("next_page_offset") if isinstance(result, dict) else None
        if offset is None:
            return points, partial
        if collector is None and len(points) >= 1000:
            return points, True
        marker = _json_compact(offset)
        repeated = not frontier.claim("offset:" + marker) if frontier is not None else marker in seen_offsets
        if repeated:
            if collector is not None:
                collector.partial(f"collection.{collection_name}", "repeated_offset")
            return points, True
        if frontier is None:
            seen_offsets.add(marker)
    return points, True


def _qdrant_edit_probe_empty_patch(
    host: str,
    port: int,
    timeout: float,
    collection_name: str,
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    encoded_name = urllib.parse.quote(collection_name, safe="")
    status, payload, error = _http_json_request(
        host,
        port,
        "PATCH",
        f"/collections/{encoded_name}",
        timeout,
        headers=headers,
        payload={},
    )
    result: dict[str, Any] = {
        "collection": collection_name,
        "method": "PATCH",
        "payload": "{}",
        "status": status,
        "error": None,
        "ok": False,
        "reachable": False,
        "validation_only": False,
        "response_raw": None,
    }
    if error:
        result["error"] = error
        return result

    result["response_raw"] = _json_compact(payload) if payload is not None else None
    if status in {200, 202}:
        result["ok"] = True
        result["reachable"] = True
        return result
    if status in {400, 409, 422}:
        # Endpoint is reachable and processed the request, but empty payload was rejected (expected for no-op probe).
        result["reachable"] = True
        result["validation_only"] = True
        result["error"] = _qdrant_error_text(payload, fallback_status=status) or f"status={status}"
        return result
    result["error"] = _qdrant_error_text(payload, fallback_status=status) or f"status={status}"
    return result


def _qdrant_logger_endpoint_probe(
    host: str,
    port: int,
    timeout: float,
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    # Intentionally invalid payload type for `enabled` -> authorization/endpoint reachability probe
    # without applying a real logger configuration or writing files.
    probe_payload = {
        "on_disk": {
            "enabled": "redposture-probe-invalid-type",
            "log_file": "redposture_probe.log",
        }
    }
    status, payload, error = _http_json_request(
        host,
        port,
        "POST",
        "/logger",
        timeout,
        headers=headers,
        payload=probe_payload,
    )
    result: dict[str, Any] = {
        "status": status,
        "reachable": False,
        "ok": False,
        "validation_only": False,
        "blocked": False,
        "error": None,
        "response_raw": None,
        "probe_mode": "invalid_payload_noop",
    }
    if error:
        result["error"] = error
        return result

    if payload is not None:
        result["response_raw"] = _json_compact(payload)

    if status in {200, 202}:
        result["reachable"] = True
        result["ok"] = True
        return result
    if status in {400, 409, 422}:
        result["reachable"] = True
        result["validation_only"] = True
        result["error"] = _qdrant_error_text(payload, fallback_status=status) or f"status={status}"
        return result
    if status in {401, 403}:
        result["blocked"] = True
        result["error"] = _qdrant_error_text(payload, fallback_status=status) or f"status={status}"
        return result

    result["error"] = _qdrant_error_text(payload, fallback_status=status) or f"status={status}"
    return result


def _qdrant_assess_ghsa_f632_vm87_2m2f(
    *,
    version: str | None,
    logger_probe: dict[str, Any] | None,
) -> dict[str, Any]:
    parsed_version = _parse_semver_triplet(version)
    version_affected = _semver_in_half_open_range(
        parsed_version,
        min_incl=_QDRANT_GHSA_F632_VM87_2M2F_RANGE_MIN,
        max_excl=_QDRANT_GHSA_F632_VM87_2M2F_RANGE_MAX_EXCL,
    )
    logger_reachable = None
    logger_blocked = None
    logger_status: int | None = None
    logger_error: str | None = None
    if isinstance(logger_probe, dict):
        logger_reachable = bool(logger_probe.get("reachable"))
        logger_blocked = bool(logger_probe.get("blocked"))
        raw_status = logger_probe.get("status")
        if isinstance(raw_status, int):
            logger_status = raw_status
        logger_error = str(logger_probe.get("error") or "").strip() or None

    assessment = "unknown"
    marker = "[!]"
    if version_affected is False:
        assessment = "not_affected_version"
        marker = "[*]"
    elif version_affected is True:
        if logger_reachable is True:
            assessment = "potentially_vulnerable"
            marker = "[+]"
        elif logger_blocked is True:
            assessment = "logger_endpoint_blocked"
            marker = "[-]"
        else:
            assessment = "affected_version_probe_inconclusive"
            marker = "[!]"
    else:
        if logger_reachable is True:
            assessment = "logger_reachable_version_unknown"
            marker = "[!]"

    return {
        "id": "GHSA-f632-vm87-2m2f",
        "cve": "CVE-2026-25628",
        "endpoint": "/logger",
        "affected_range": ">=1.9.3,<1.15.6",
        "version": version,
        "parsed_version": ".".join(str(x) for x in parsed_version) if parsed_version else None,
        "version_affected": version_affected,
        "logger_reachable": logger_reachable,
        "logger_blocked": logger_blocked,
        "logger_status": logger_status,
        "logger_error": logger_error,
        "assessment": assessment,
        "marker": marker,
    }


def _qdrant_ssrf_snapshot_recover_probe(
    host: str,
    port: int,
    timeout: float,
    collection_name: str,
    target_url: str,
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    encoded_name = urllib.parse.quote(collection_name, safe="")
    status, payload, error = _http_json_request(
        host,
        port,
        "PUT",
        f"/collections/{encoded_name}/snapshots/recover?wait=true",
        timeout,
        headers=headers,
        payload={
            "location": target_url,
            "priority": _QDRANT_SSRF_PRIORITY,
        },
    )
    result: dict[str, Any] = {
        "target_url": target_url,
        "collection": collection_name,
        "status": status,
        "ok": False,
        "error": None,
        "response_raw": None,
    }
    if error:
        result["error"] = error
        return result

    if payload is not None:
        result["response_raw"] = _json_compact(payload)

    if status in {200, 202}:
        result["ok"] = True
        return result

    result["error"] = _qdrant_error_text(payload, fallback_status=status) or f"status={status}"
    return result


def _normalize_ssrf_path(path_str: str | None) -> tuple[str, str] | None:
    raw = (path_str or "").strip()
    if not raw:
        return None
    parsed_query = ""
    parsed_path = raw
    if "://" in raw:
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError:
            return None
        parsed_path = parsed.path or "/"
        parsed_query = parsed.query
    else:
        if "?" in raw:
            parsed_path, parsed_query = raw.split("?", 1)
        else:
            parsed_path, parsed_query = raw, ""
    parsed_path = parsed_path.strip() or "/"
    if not parsed_path.startswith("/"):
        parsed_path = f"/{parsed_path}"
    return parsed_path, parsed_query


def _normalize_ssrf_urls(targets_str: str | None, ports_str: str | None, path_str: str | None = None) -> list[str]:
    if not targets_str:
        return []
    raw_targets = [t.strip() for t in str(targets_str).split(",") if t.strip()]
    if not raw_targets:
        return []
    parsed_ports: list[int] = []
    if ports_str:
        parsed_ports = collect_scan_ports(ports_str)
        if not parsed_ports:
            return []
    path_override = _normalize_ssrf_path(path_str)
    if path_str and path_override is None:
        return []

    results: list[str] = []
    seen: set[str] = set()
    for target in raw_targets:
        candidate_urls: list[str] = []
        if "://" not in target and "/" in target:
            try:
                expanded_hosts = collect_scan_targets(target, max_network_hosts=DEFAULT_MAX_NETWORK_HOSTS)
            except (OSError, ValueError):
                try:
                    ipaddress.ip_network(target, strict=False)
                except ValueError:
                    pass
                else:
                    continue
                expanded_hosts = []
            if expanded_hosts:
                for host in expanded_hosts:
                    if ":" in host and not host.startswith("["):
                        candidate_urls.append(f"http://[{host}]")
                    else:
                        candidate_urls.append(f"http://{host}")
        if not candidate_urls:
            candidate_urls = [target if "://" in target else f"http://{target}"]

        for candidate in candidate_urls:
            try:
                parsed = urllib.parse.urlsplit(candidate)
            except ValueError:
                continue
            scheme = parsed.scheme.lower() or "http"
            if scheme not in {"http", "https"}:
                scheme = "http"
            host = parsed.hostname or ""
            if not host:
                continue
            path = parsed.path or "/"
            query = parsed.query
            if path_override is not None:
                path, query = path_override
            if parsed_ports:
                ports_for_target = parsed_ports
            elif parsed.port is not None:
                ports_for_target = [parsed.port]
            else:
                ports_for_target = [443 if scheme == "https" else 80]

            for port_int in ports_for_target:
                netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
                netloc += f":{port_int}"
                normalized = urllib.parse.urlunsplit((scheme, netloc, path, query, ""))
                if normalized in seen:
                    continue
                seen.add(normalized)
                results.append(normalized)
    return results


class _QdrantSsrfCaptureServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class _QdrantSsrfCaptureHandler(BaseHTTPRequestHandler):
    server_version = "RedPostureSSRFCapture/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return

    def _capture_and_reply(self) -> None:
        body_len = 0
        body_preview = ""
        body_truncated = False
        try:
            raw_len = str(self.headers.get("Content-Length") or "0").strip()
            body_len = int(raw_len) if raw_len.isdigit() else 0
        except (TypeError, ValueError):
            body_len = 0
        if body_len > 0:
            preview_bytes = self.rfile.read(min(body_len, 512))
            body_preview = preview_bytes.decode("utf-8", errors="replace")
            remaining = max(0, body_len - len(preview_bytes))
            if remaining:
                body_truncated = True
                _ = self.rfile.read(remaining)

        request_line = str(getattr(self, "requestline", "") or "").strip()
        if not request_line:
            method_text = str(self.command or "GET")
            path_text = str(self.path or "/")
            version_text = str(getattr(self, "request_version", "HTTP/1.1") or "HTTP/1.1")
            request_line = f"{method_text} {path_text} {version_text}"
        header_lines = [f"{str(k)}: {str(v)}" for k, v in self.headers.items()]
        raw_request_lines = [request_line, *header_lines, ""]
        if body_preview:
            raw_request_lines.append(body_preview)
            if body_truncated:
                raw_request_lines.append("[[truncated]]")
        raw_request_text = "\n".join(raw_request_lines)

        hit = {
            "timestamp": utc_now_iso(),
            "port": server_listen_port(self.server),
            "client_host": str(self.client_address[0]),
            "client_port": int(self.client_address[1]),
            "method": str(self.command or "-"),
            "path": str(self.path or "/"),
            "host": str(self.headers.get("Host") or ""),
            "user_agent": str(self.headers.get("User-Agent") or ""),
            "content_type": str(self.headers.get("Content-Type") or ""),
            "content_length": body_len,
            "body_preview": _normalize_inline_text(body_preview) if body_preview else "",
            "request_line": request_line,
            "headers": header_lines,
            "raw_request": raw_request_text,
        }
        lock = getattr(self.server, "capture_lock", None)
        hits = getattr(self.server, "capture_hits", None)
        if hits is not None and isinstance(hits, list) and lock is not None and hasattr(lock, "__enter__"):
            with lock:
                hits.append(hit)
        elif isinstance(hits, list):
            hits.append(hit)

        body = getattr(self.server, "capture_response_body", b"redposture-ssrf-capture-ok\n")
        if not isinstance(body, bytes):
            body = b"redposture-ssrf-capture-ok\n"
        content_type = str(
            getattr(self.server, "capture_response_content_type", "text/plain; charset=utf-8")
            or "application/octet-stream"
        )
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        self._capture_and_reply()

    def do_POST(self) -> None:  # noqa: N802
        self._capture_and_reply()

    def do_PUT(self) -> None:  # noqa: N802
        self._capture_and_reply()

    def do_HEAD(self) -> None:  # noqa: N802
        self._capture_and_reply()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._capture_and_reply()


def _start_qdrant_ssrf_capture_listener(port: int) -> dict[str, Any]:
    port_value = int(port)
    response_file = str(os.environ.get(_QDRANT_SSRF_RESPONSE_FILE_ENV) or "").strip()
    result: dict[str, Any] = {
        "attempted": True,
        "bind": _QDRANT_SSRF_LISTENER_BIND,
        "port": port_value,
        "started": False,
        "thread": None,
        "server": None,
        "hits": [],
        "lock": threading.Lock(),
        "response_file_configured": bool(response_file),
        "error": None,
    }
    response_body = b"redposture-ssrf-capture-ok\n"
    response_content_type = "text/plain; charset=utf-8"
    if response_file:
        try:
            response_size = os.path.getsize(response_file)
            if response_size <= 0:
                raise ValueError("response file is empty")
            if response_size > _QDRANT_SSRF_RESPONSE_MAX_BYTES:
                raise ValueError(f"response file exceeds {_QDRANT_SSRF_RESPONSE_MAX_BYTES} byte limit")
            with open(response_file, "rb") as handle:
                response_body = handle.read(_QDRANT_SSRF_RESPONSE_MAX_BYTES + 1)
            if len(response_body) != response_size:
                raise ValueError("response file changed while being read")
            response_content_type = "application/octet-stream"
        except (OSError, ValueError) as exc:
            result["error"] = f"failed to load SSRF listener response file: {exc}"
            return result
    try:
        server = _QdrantSsrfCaptureServer((_QDRANT_SSRF_LISTENER_BIND, port_value), _QdrantSsrfCaptureHandler)
        server.capture_hits = result["hits"]  # type: ignore[attr-defined]
        server.capture_lock = result["lock"]  # type: ignore[attr-defined]
        server.capture_response_body = response_body  # type: ignore[attr-defined]
        server.capture_response_content_type = response_content_type  # type: ignore[attr-defined]
    except OSError as exc:
        result["error"] = str(exc)
        return result

    thread = threading.Thread(target=server.serve_forever, daemon=True, name=f"qdrant-ssrf-capture-{port_value}")
    thread.start()
    result["port"] = server_listen_port(server)
    result["started"] = True
    result["thread"] = thread
    result["server"] = server
    return result


def _stop_qdrant_ssrf_capture_listener(listener: dict[str, Any]) -> None:
    server = listener.get("server")
    if server is None:
        return
    try:
        server.shutdown()
    except Exception:
        pass
    try:
        server.server_close()
    except Exception:
        pass
    thread = listener.get("thread")
    if isinstance(thread, threading.Thread):
        thread.join(timeout=1.0)


def _qdrant_ssrf_capture_hits(listener: dict[str, Any]) -> list[dict[str, Any]]:
    hits = listener.get("hits")
    if not isinstance(hits, list):
        return []
    lock = listener.get("lock")
    if lock is not None and hasattr(lock, "__enter__"):
        with lock:
            return [dict(item) for item in hits if isinstance(item, dict)]
    return [dict(item) for item in hits if isinstance(item, dict)]


def _empty_qdrant_record(
    host: str,
    port: int,
    *,
    show_collections: bool,
    dump_requested: bool,
    dump_limit: int | None,
    collection_name: str | None,
    ssrf_urls: list[str] | None,
) -> dict[str, Any]:
    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "is_qdrant": False,
        "status": "fail",
        "auth_required": None,
        "anonymous_access": None,
        "version": None,
        "api_key_provided": False,
        "api_key_access": None,
        "collections_count": None,
        "collections_source": None,
        "show_collections": show_collections,
        "dump": dump_requested,
        "dump_limit": dump_limit,
        "collection_name": collection_name,
        "collections": None,
        "collections_list_error": None,
        "collection_dump_items": None,
        "collection_dump_error": None,
        "edit_probe": None,
        "logger_probe": None,
        "ghsa_f632_vm87_2m2f": None,
        "ssrf_requested": bool(ssrf_urls),
        "ssrf_collection": collection_name,
        "ssrf_results": None,
        "ssrf_error": None,
        "ssrf_listener_started": None,
        "ssrf_hit_count": None,
        "ssrf_hits": None,
        "elapsed_ms": None,
        "error": "connection failed",
    }


def _audit_qdrant_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    api_key: str | None,
    show_collections: bool,
    dump_requested: bool,
    collection_name: str | None,
    ssrf_urls: list[str] | None,
    dump_limit: int | None = None,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    auth_headers = _qdrant_headers(api_key)
    anonymous_header_context = http_auth_header_context()
    credential_header_context = http_auth_header_context(auth_headers)
    custom_auth = bool(anonymous_header_context.custom_header_names)
    ssrf_targets = list(ssrf_urls or [])

    for attempt in range(attempts):
        started = time.monotonic()
        try:
            record = _empty_qdrant_record(
                host,
                port,
                show_collections=show_collections,
                dump_requested=dump_requested,
                dump_limit=dump_limit,
                collection_name=collection_name,
                ssrf_urls=ssrf_targets,
            )
            record["api_key_provided"] = bool(auth_headers)

            root_status, root_payload, root_error = _qdrant_get_root_info(host, port, timeout, headers=None)
            root_auth_status = 0
            root_auth_payload: Any = None
            root_auth_error: str | None = None
            if auth_headers and (root_error or root_status in {401, 403, 404}):
                root_auth_status, root_auth_payload, root_auth_error = _qdrant_get_root_info(
                    host, port, timeout, headers=auth_headers
                )

            version = _qdrant_extract_version(root_payload)
            if not version:
                version = _qdrant_extract_version(root_auth_payload)
            record["version"] = version

            anon_col_status, anon_col_payload, anon_col_error = _qdrant_get_collections(
                host, port, timeout, headers=None
            )
            record["collections_list_error"] = anon_col_error

            anon_names = _qdrant_collections_from_payload(anon_col_payload) if anon_col_error is None else None
            anon_collections_ok = anon_col_status == 200 and isinstance(anon_names, list)
            access_status = anon_col_status
            access_read_ok = anon_collections_ok

            is_qdrant = False
            if _qdrant_is_root_payload(root_payload) or _qdrant_is_root_payload(root_auth_payload):
                is_qdrant = True
            elif _qdrant_looks_like_response(anon_col_payload):
                is_qdrant = True
            elif _qdrant_looks_like_response(root_payload) or _qdrant_looks_like_response(root_auth_payload):
                is_qdrant = True
            if not is_qdrant and (
                _qdrant_compatible_response(root_payload) or _qdrant_compatible_response(anon_col_payload)
            ):
                info_status, info_payload, info_error = _http_json_request(
                    host, port, "GET", "/service/info", timeout, headers=None, response_size_cap=_DETECT_RESPONSE_CAP
                )
                is_qdrant = info_error is None and info_status == 200 and _qdrant_looks_like_response(info_payload)

            if not is_qdrant:
                if anon_col_error:
                    last_error = anon_col_error
                    raise OSError(anon_col_error)
                if root_error and not (root_auth_error is None and root_auth_status > 0):
                    last_error = root_error
                    raise OSError(root_error)
                record["error"] = "service is not qdrant"
                record["elapsed_ms"] = int((time.monotonic() - started) * 1000)
                return record

            record["is_qdrant"] = True

            anonymous_access: bool | None = None
            auth_required: bool | None = None
            collections: list[str] | None = None
            collections_source: str | None = None
            api_key_access: bool | None = None
            credential_state: str | None = None
            action_headers: dict[str, str] | None = None
            action_source: str | None = None

            if anon_col_error is not None:
                record["collections_list_error"] = anon_col_error
            elif anon_collections_ok:
                anonymous_access = None if custom_auth else True
                auth_required = None if custom_auth else False
                collections = list(anon_names or [])
                collections_source = "custom_headers" if custom_auth else "anonymous"
                action_headers = None
                action_source = "custom_headers" if custom_auth else "anonymous"
                record["collections_list_error"] = None
            elif anon_col_status in {401, 403}:
                anonymous_access = None if custom_auth else False
                auth_required = None if custom_auth else True
                record["collections_list_error"] = _qdrant_error_text(anon_col_payload, fallback_status=anon_col_status)
                if auth_headers:
                    auth_col_status, auth_col_payload, auth_col_error = _qdrant_get_collections(
                        host, port, timeout, headers=auth_headers
                    )
                    access_status = auth_col_status
                    access_read_ok = (
                        auth_col_error is None
                        and auth_col_status == 200
                        and isinstance(_qdrant_collections_from_payload(auth_col_payload), list)
                    )
                    if auth_col_error:
                        api_key_access = None
                        record["collections_list_error"] = auth_col_error
                    else:
                        auth_names = _qdrant_collections_from_payload(auth_col_payload)
                        if auth_col_status == 200 and isinstance(auth_names, list):
                            api_key_access = True if anonymous_access is False else None
                            credential_state = "valid" if anonymous_access is False else "unverified"
                            collections = list(auth_names)
                            collections_source = "custom_headers" if custom_auth else "api_key"
                            action_headers = auth_headers
                            action_source = "custom_headers" if custom_auth else "api_key"
                            record["collections_list_error"] = None
                        elif auth_col_status in {401, 403}:
                            api_key_access = False if credential_header_context.matches_intended_credentials else None
                            record["collections_list_error"] = _qdrant_error_text(
                                auth_col_payload, fallback_status=auth_col_status
                            )
                            if (
                                _qdrant_key_rejected(auth_col_status, auth_col_payload, auth_col_error)
                                and credential_header_context.matches_intended_credentials
                            ):
                                credential_state = "invalid"
                        else:
                            api_key_access = None
                            record["collections_list_error"] = _qdrant_error_text(
                                auth_col_payload, fallback_status=auth_col_status
                            )
            else:
                # Unexpected but reachable response; we can still try with API key for details.
                record["collections_list_error"] = _qdrant_error_text(anon_col_payload, fallback_status=anon_col_status)
                if auth_headers:
                    auth_col_status, auth_col_payload, auth_col_error = _qdrant_get_collections(
                        host, port, timeout, headers=auth_headers
                    )
                    access_status = auth_col_status
                    access_read_ok = (
                        auth_col_error is None
                        and auth_col_status == 200
                        and isinstance(_qdrant_collections_from_payload(auth_col_payload), list)
                    )
                    if auth_col_error:
                        api_key_access = None
                        record["collections_list_error"] = auth_col_error
                    else:
                        auth_names = _qdrant_collections_from_payload(auth_col_payload)
                        if auth_col_status == 200 and isinstance(auth_names, list):
                            api_key_access = None
                            credential_state = "unverified"
                            collections = list(auth_names)
                            collections_source = "custom_headers" if custom_auth else "api_key"
                            action_headers = auth_headers
                            action_source = "custom_headers" if custom_auth else "api_key"
                            if anonymous_access is None:
                                auth_required = None
                            record["collections_list_error"] = None
                        elif auth_col_status in {401, 403}:
                            api_key_access = False if credential_header_context.matches_intended_credentials else None
                            record["collections_list_error"] = _qdrant_error_text(
                                auth_col_payload, fallback_status=auth_col_status
                            )
                            if (
                                _qdrant_key_rejected(auth_col_status, auth_col_payload, auth_col_error)
                                and credential_header_context.matches_intended_credentials
                            ):
                                credential_state = "invalid"
                        else:
                            api_key_access = None
                            record["collections_list_error"] = _qdrant_error_text(
                                auth_col_payload, fallback_status=auth_col_status
                            )

            record["anonymous_access"] = anonymous_access
            record["auth_required"] = auth_required
            record.update(
                _qdrant_header_evidence(
                    credential_header_context if auth_headers else anonymous_header_context,
                    status=access_status,
                    read_ok=access_read_ok,
                    supplied=bool(auth_headers),
                    verification_complete=credential_state in {"valid", "invalid"},
                )
            )
            record["api_key_access"] = api_key_access
            record["credential_state"] = (credential_state or "unverified") if auth_headers else None
            record["provided_credentials_ok"] = (
                True if credential_state == "valid" else False if credential_state == "invalid" else None
            )
            if auth_headers and record["provided_credentials_ok"] is None:
                reason = _qdrant_key_unknown_reason(access_status, record.get("collections_list_error"))
                prior_reason = record.get("credential_verification_reason")
                record["credential_verification_reason"] = f"{prior_reason}; {reason}" if prior_reason else reason
            record["collections"] = collections
            record["collections_source"] = collections_source
            record["collections_count"] = len(collections) if isinstance(collections, list) else None

            if anonymous_access is True:
                record["status"] = "open_no_auth"
            elif auth_required is True and api_key_access is True:
                record["status"] = "open_auth"
            elif auth_required is True:
                record["status"] = "auth_required"
            elif _qdrant_looks_like_response(anon_col_payload) or _qdrant_looks_like_response(root_payload):
                record["status"] = "unknown_auth"
            else:
                record["status"] = "unknown_auth"

            if dump_requested:
                dump_items: list[dict[str, Any]] = []
                record["collection_dump_items"] = dump_items
                if collection_name:
                    dump_targets = [collection_name]
                else:
                    dump_targets = list(collections or [])
                    if dump_limit is not None:
                        dump_targets = dump_targets[:dump_limit]

                if not dump_targets:
                    if record["status"] == "auth_required":
                        record["collection_dump_error"] = "authentication required for collection dump"
                    else:
                        record["collection_dump_error"] = "no collections available for dump"
                else:
                    for dump_name in dump_targets:
                        item: dict[str, Any] = {
                            "name": dump_name,
                            "ok": False,
                            "status": None,
                            "error": None,
                            "info_raw": None,
                        }
                        info_status, info_payload, info_error = _qdrant_get_collection_info(
                            host,
                            port,
                            timeout,
                            dump_name,
                            headers=action_headers,
                        )
                        item["status"] = info_status
                        if info_error:
                            item["error"] = info_error
                        elif info_status == 200:
                            item["ok"] = True
                            item["info_raw"] = _json_compact(info_payload)
                        else:
                            item["error"] = (
                                _qdrant_error_text(info_payload, fallback_status=info_status) or f"status={info_status}"
                            )
                        dump_items.append(item)

            edit_probe_target = collection_name
            if not edit_probe_target and isinstance(collections, list) and collections:
                edit_probe_target = collections[0]
            if edit_probe_target:
                edit_probe = _qdrant_edit_probe_empty_patch(
                    host,
                    port,
                    timeout,
                    edit_probe_target,
                    headers=action_headers,
                )
                edit_probe["source"] = action_source or ("anonymous" if action_headers is None else "api_key")
                record["edit_probe"] = edit_probe

            logger_probe_headers = action_headers if action_headers is not None else auth_headers
            logger_probe = _qdrant_logger_endpoint_probe(
                host,
                port,
                timeout,
                headers=logger_probe_headers,
            )
            logger_probe["source"] = action_source or ("anonymous" if logger_probe_headers is None else "api_key")
            record["logger_probe"] = logger_probe
            record["ghsa_f632_vm87_2m2f"] = _qdrant_assess_ghsa_f632_vm87_2m2f(
                version=record.get("version"),
                logger_probe=logger_probe,
            )

            if ssrf_targets:
                record["ssrf_collection"] = collection_name
                if not collection_name:
                    record["ssrf_error"] = "--collection is required for qdrant snapshot-restore SSRF probe"
                else:
                    ssrf_results: list[dict[str, Any]] = []
                    for target_url in ssrf_targets:
                        ssrf_results.append(
                            _qdrant_ssrf_snapshot_recover_probe(
                                host,
                                port,
                                timeout,
                                collection_name,
                                target_url,
                                headers=action_headers,
                            )
                        )
                    record["ssrf_results"] = ssrf_results

            # Prefer a more explicit top-level error only for true failures.
            record["error"] = None
            record["elapsed_ms"] = int((time.monotonic() - started) * 1000)
            return record
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            last_error = _friendly_error_from_exception(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))

    record = _empty_qdrant_record(
        host,
        port,
        show_collections=show_collections,
        dump_requested=dump_requested,
        dump_limit=dump_limit,
        collection_name=collection_name,
        ssrf_urls=ssrf_targets,
    )
    record["api_key_provided"] = bool(auth_headers)
    record["error"] = last_error or "connection failed"
    return record


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{_QDRANT_TAG:<8}\t{host}\t{port}\t"


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    auth_required_value = record.get("auth_required")
    auth_required_text = (
        "True" if auth_required_value is True else "False" if auth_required_value is False else "unknown"
    )
    if output_format == "json":
        return json.dumps(
            {
                "timestamp": record.get("timestamp"),
                "type": "detect",
                "service": "qdrant",
                "host": record.get("host"),
                "port": record.get("port"),
                "detected": bool(record.get("is_qdrant")),
                "version": record.get("version"),
                "auth_required": auth_required_value,
                "anonymous_access": record.get("anonymous_access"),
            },
            ensure_ascii=False,
        )

    prefix = _nxc_prefix(record)
    version_text = str(record.get("version") or "-")
    return f"{prefix} [*] Qdrant API (auth required:{auth_required_text}) (version:{version_text})"


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)

    status = str(record.get("status") or "fail")
    prefix = _nxc_prefix(record)
    err = _clip(str(record.get("error") or "-"), 96)
    collections_count = record.get("collections_count")
    collections_text = format_count_value(collections_count)
    verdict = record.get("provided_credentials_ok")
    if record.get("is_qdrant") is not False and (
        record.get("api_key_provided") is True or verdict is True or verdict is False or status == "open_auth"
    ):
        if verdict is True:
            return f"{prefix} [+] API key accepted (collections:{collections_text})"
        if verdict is False:
            return f"{prefix} [-] API key rejected"
        reason = "custom HTTP authentication headers" if record.get("http_auth_context") else "verification unavailable"
        if record.get("anonymous_access") is True and not record.get("http_auth_context"):
            reason = "public endpoint"
        return f"{prefix} [*] API key unverified (reason:{reason})"
    if status == "open_no_auth":
        return ""
    if status == "auth_required":
        return ""
    if status == "unknown_auth":
        if record.get("http_auth_context"):
            if record.get("provided_credentials_ok") is False:
                return f"{prefix} [-] API key rejected"
            return (
                f"{prefix} [*] API key unverified (reason:custom HTTP authentication headers)"
                if record.get("api_key_provided")
                else ""
            )
        line = f"{prefix} [!] auth status unknown"
        detail = str(record.get("collections_list_error") or "").strip()
        if detail:
            return f"{line} err={_clip(detail, 96)}"
        return line

    line = f"{prefix} [!] connection failed"
    if err != "-":
        return f"{line} err={err}"
    return line


def _format_detail_records(record: dict[str, Any], output_format: str, *, debug: bool = False) -> list[str]:
    if output_format == "txt" and record.get("_qdrant_views_streamed"):
        return []
    show_collections = bool(record.get("show_collections"))
    collection_selector = str(record.get("collection_name") or "").strip()
    collections = record.get("collections")
    collection_dump_items = record.get("collection_dump_items")
    dump_requested = bool(record.get("dump")) and (
        collection_dump_items is not None or record.get("collection_dump_error") is not None
    )
    edit_probe = record.get("edit_probe")
    logger_probe = record.get("logger_probe")
    ghsa_check = record.get("ghsa_f632_vm87_2m2f")
    ssrf_requested = bool(record.get("ssrf_requested"))
    ssrf_results = record.get("ssrf_results")
    edit_probe_visible = bool(edit_probe) and (debug or output_format == "json")
    potential_rce = isinstance(ghsa_check, dict) and ghsa_check.get("assessment") == "potentially_vulnerable"
    ghsa_visible = isinstance(ghsa_check, dict) and (debug or output_format == "json" or potential_rce)
    if not any([show_collections, dump_requested, edit_probe_visible, ghsa_visible, ssrf_requested]):
        return []

    prefix = _nxc_prefix(record)
    lines: list[str] = []

    if output_format == "json":
        if show_collections:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "collections_list",
                        "service": "qdrant",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "source": record.get("collections_source"),
                        "collection_count": record.get("collections_count"),
                        "collections": collections if isinstance(collections, list) else [],
                        "error": record.get("collections_list_error"),
                    },
                    ensure_ascii=False,
                )
            )
        if dump_requested:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "collections_dump",
                        "service": "qdrant",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "selector": collection_selector or None,
                        "items": collection_dump_items if isinstance(collection_dump_items, list) else [],
                        "error": record.get("collection_dump_error"),
                    },
                    ensure_ascii=False,
                )
            )
        if isinstance(edit_probe, dict):
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "edit_probe",
                        "service": "qdrant",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        **edit_probe,
                    },
                    ensure_ascii=False,
                )
            )
        if isinstance(ghsa_check, dict):
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "vuln_check",
                        "service": "qdrant",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "advisory": ghsa_check,
                        "logger_probe": logger_probe if isinstance(logger_probe, dict) else None,
                    },
                    ensure_ascii=False,
                )
            )
        if ssrf_requested:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "ssrf_snapshot_recover",
                        "service": "qdrant",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "collection": record.get("ssrf_collection"),
                        "results": ssrf_results if isinstance(ssrf_results, list) else [],
                        "error": record.get("ssrf_error"),
                    },
                    ensure_ascii=False,
                )
            )
        return lines

    dump_items = collection_dump_items if isinstance(collection_dump_items, list) else []
    emitted_dump_items: set[int] = set()
    dump_items_by_name: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for index, item in enumerate(dump_items):
        if isinstance(item, dict):
            dump_items_by_name.setdefault(str(item.get("name") or ""), []).append((index, item))

    def append_collection_dump(item: dict[str, Any]) -> None:
        name = str(item.get("name") or "-")
        status = item.get("status")
        status_text = f" status={status}" if status is not None else ""
        if bool(item.get("ok")):
            lines.append(f"{prefix} [*] Collection (name:{name})")
            info_raw = str(item.get("info_raw") or "").strip()
            if info_raw:
                lines.append(f"{prefix} info={info_raw}")
        else:
            err = _clip(str(item.get("error") or "unknown"), 120)
            lines.append(f"{prefix} [-] collection dump failed name={name}{status_text} err={err}")

    if show_collections:
        source = str(record.get("collections_source") or "-")
        count = record.get("collections_count")
        count_text = format_count_value(count)
        suffix = f" (source:{source})" if source and source != "-" else ""
        lines.append(f"{prefix} [*] Collections (count:{count_text}){suffix}")
        if dump_requested and dump_items:
            selector_suffix = f" (name:{collection_selector})" if collection_selector else ""
            lines.append(f"{prefix} [*] Collections Dump{selector_suffix}")
        if isinstance(collections, SpoolingStrings):
            # Auth/detect phase output is a bounded summary. The data hook or
            # cancellation materializer owns the full streamed catalogue.
            pass
        elif isinstance(collections, list):
            if not collections:
                lines.append(f"{prefix} <no collections>")
            for name in collections:
                lines.append(f"{prefix} {name}")
                if dump_requested:
                    for index, item in dump_items_by_name.get(str(name), []):
                        if index not in emitted_dump_items:
                            append_collection_dump(item)
                            emitted_dump_items.add(index)
        else:
            err = str(record.get("collections_list_error") or "").strip()
            if err:
                lines.append(f"{prefix} [-] collections unavailable err={_clip(err, 120)}")
            else:
                lines.append(f"{prefix} [-] collections unavailable")

    if potential_rce:
        lines.append(f"{prefix} [!] RCE:potential (CVE-2026-25628; affected version; /logger reachable)")

    if debug and isinstance(ghsa_check, dict):
        marker = str(ghsa_check.get("marker") or "[*]")
        assessment = str(ghsa_check.get("assessment") or "unknown")
        version_affected = ghsa_check.get("version_affected")
        if version_affected is True:
            version_affected_text = "true"
        elif version_affected is False:
            version_affected_text = "false"
        else:
            version_affected_text = "unknown"
        logger_reachable = ghsa_check.get("logger_reachable")
        if logger_reachable is True:
            logger_post_text = "true"
        elif logger_reachable is False:
            logger_post_text = "false"
        else:
            logger_post_text = "unknown"
        line = (
            f"{prefix} {marker} GHSA-f632-vm87-2m2f (/logger) "
            f"(version_affected:{version_affected_text}) (logger_post:{logger_post_text}) "
            f"(status:{assessment})"
        )
        logger_status = ghsa_check.get("logger_status")
        if isinstance(logger_status, int) and logger_status > 0:
            line += f" (logger_status:{logger_status})"
        lines.append(line)
        logger_error = str(ghsa_check.get("logger_error") or "").strip()
        if debug and logger_error:
            lines.append(f"{prefix} [*] ghsa logger probe err={_clip(logger_error, 180)}")
        if debug and isinstance(logger_probe, dict):
            response_raw = str(logger_probe.get("response_raw") or "").strip()
            if response_raw:
                lines.append(f"{prefix} [*] ghsa logger probe response={response_raw}")

    if dump_requested:
        selector_suffix = f" (name:{collection_selector})" if collection_selector else ""
        if not (show_collections and dump_items):
            lines.append(f"{prefix} [*] Collections Dump{selector_suffix}")
        dump_error = str(record.get("collection_dump_error") or "").strip()
        if dump_error:
            lines.append(f"{prefix} [-] dump unavailable err={_clip(dump_error, 120)}")
        if not dump_items and not dump_error:
            lines.append(f"{prefix} <collection not found>" if collection_selector else f"{prefix} <no collections>")
        for index, item in enumerate(dump_items):
            if index not in emitted_dump_items and isinstance(item, dict):
                append_collection_dump(item)

    if debug and isinstance(edit_probe, dict):
        probe_collection = str(edit_probe.get("collection") or "-")
        source = str(edit_probe.get("source") or "-")
        status = edit_probe.get("status")
        status_text = f" status={status}" if status is not None else ""
        if bool(edit_probe.get("ok")):
            lines.append(
                f"{prefix} [+] update probe accepted (collection:{probe_collection}) (source:{source})"
                f"{status_text} (payload:{{}})"
            )
        elif bool(edit_probe.get("validation_only")):
            err = _clip(str(edit_probe.get("error") or "validation error"), 120)
            lines.append(
                f"{prefix} [+] update probe reached endpoint (collection:{probe_collection}) (source:{source})"
                f"{status_text} (payload:{{}}) validation={err}"
            )
        else:
            err = _clip(str(edit_probe.get("error") or "probe failed"), 120)
            if status in {401, 403}:
                lines.append(
                    f"{prefix} [-] update probe blocked (collection:{probe_collection}) (source:{source})"
                    f"{status_text} err={err}"
                )
            else:
                lines.append(
                    f"{prefix} [!] update probe failed (collection:{probe_collection}) (source:{source})"
                    f"{status_text} err={err}"
                )

    if ssrf_requested:
        ssrf_collection = str(record.get("ssrf_collection") or "").strip() or "-"
        lines.append(f"{prefix} [*] Snapshot-recover SSRF (collection:{ssrf_collection})")
        ssrf_error = str(record.get("ssrf_error") or "").strip()
        if ssrf_error:
            lines.append(f"{prefix} [-] ssrf probe unavailable err={_clip(ssrf_error, 120)}")
        elif isinstance(ssrf_results, list):
            if not ssrf_results:
                lines.append(f"{prefix} <no ssrf targets>")
            for item in ssrf_results:
                if not isinstance(item, dict):
                    continue
                target = _clip(str(item.get("target_url") or "-"), 120)
                status = item.get("status")
                status_text = f" status={status}" if status is not None else ""
                if bool(item.get("ok")):
                    lines.append(f"{prefix} [+] target={target}{status_text}")
                    response_raw = str(item.get("response_raw") or "").strip()
                    if response_raw:
                        lines.append(f"{prefix} response={response_raw}")
                else:
                    err = str(item.get("error") or "probe failed").strip() or "probe failed"
                    lines.append(f"{prefix} [-] target={target}{status_text} err={err}")
                    response_raw = str(item.get("response_raw") or "").strip()
                    if response_raw:
                        lines.append(f"{prefix} response={response_raw}")
        else:
            lines.append(f"{prefix} [-] ssrf probe unavailable")

    return lines


def _render_colored_qdrant_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag=_QDRANT_TAG,
        include_auth_required=False,
        booleans=(
            BooleanColorRule(
                "auth required", true_color="bright_green", false_color="true_red", unknown_color="orange"
            ),
        ),
        regexes=(
            RegexColorRule(r"(?i)\(idor:true\)", "true_red"),
            RegexColorRule(r"API key accepted", "true_red"),
            RegexColorRule(r"RCE:potential", "orange"),
            RegexColorRule(r"API key unverified", "orange"),
            RegexColorRule(r"API key rejected", "white"),
            RegexColorRule(r"\(reason:([^)]*)\)", "orange", 1),
        ),
        counts=(
            CountColorRule("collections", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("count", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
    ):
        return True
    if line.startswith(_QDRANT_TAG) and "\t" in line:
        return render_tagged_detail_line(console, line, tag=_QDRANT_TAG, default_color="orange")
    return False


def _call_audit_qdrant_host_with_stage_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    api_key: str | None,
    show_collections: bool,
    dump_requested: bool,
    collection_name: str | None,
    ssrf_urls: list[str] | None,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
    dump_limit: int | None = None,
    ssrf_capture: dict[str, Any] | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    dump_kwargs = {"dump_limit": dump_limit if run_deep_checks else None} if dump_limit is not None else {}
    record = _audit_qdrant_host(
        host,
        port,
        timeout,
        retries,
        api_key=api_key,
        show_collections=show_collections if run_deep_checks else False,
        dump_requested=dump_requested if run_deep_checks else False,
        collection_name=collection_name if run_deep_checks else None,
        ssrf_urls=ssrf_urls if run_deep_checks else None,
        **dump_kwargs,
    )

    result: dict[str, Any] = dict(record)
    if run_deep_checks and ssrf_urls and ssrf_capture is not None:
        hits = _qdrant_ssrf_capture_hits(ssrf_capture)
        result["ssrf_listener_started"] = bool(ssrf_capture.get("started"))
        result["ssrf_hit_count"] = len(hits)
        result["ssrf_hits"] = hits
    attempts = max(1, retries + 1)
    status = str(result.get("status") or "fail")
    is_qdrant = bool(result.get("is_qdrant"))
    elapsed_ms = int((time.monotonic() - started) * 1000)
    telemetry = StageTelemetryBuilder(host=host, port=port, attempts=attempts, debug=debug, debug_emit=debug_emit)
    if attempts > 1 and status == "fail":
        telemetry.debug(format_retry_decision(_STAGE_DETECT_PROTOCOL, 1, attempts, _retry_delay(0), "error"))

    detect_result = "ok" if is_qdrant else ("error" if status == "fail" else "skip")
    detect_error = str(result.get("error") or "") if detect_result == "error" else None
    telemetry.stage(_STAGE_DETECT_PROTOCOL, detect_result, detect_error, 0)

    auth_result = "ok" if is_qdrant and status in _QDRANT_DEEP_STATUSES.union({"auth_required"}) else detect_result
    auth_error = detect_error if auth_result == "error" else None
    if is_qdrant and result.get("auth_inference_error"):
        auth_result, auth_error = "partial", str(result["auth_inference_error"])
    if is_qdrant and result.get("credential_verification_reason") and result.get("provided_credentials_ok") is None:
        auth_result, auth_error = "partial", str(result["credential_verification_reason"])
        telemetry.debug("API key verification unavailable reason=" + auth_error)
    telemetry.stage(_STAGE_AUTH_INFERENCE, auth_result, auth_error, 0)

    if run_deep_checks and status in _QDRANT_DEEP_STATUSES:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "ok", None, 0)
        data_result = "error" if status == "fail" and result.get("error") else "ok"
        telemetry.stage(
            _STAGE_DATA,
            data_result,
            str(result.get("error") or "") if data_result == "error" else None,
            elapsed_ms,
        )
    else:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "skip", "deep checks disabled", 0)
        telemetry.stage(_STAGE_DATA, "skip", "deep checks disabled", 0)

    stage_durations_ms = {
        str(item.get("stage_name") or ""): int(item.get("duration_ms") or 0) for item in telemetry.stages
    }
    telemetry.debug(
        f"stage_timing_summary status={status} attempts=1/{attempts} "
        f"detect_ms={stage_durations_ms.get(_STAGE_DETECT_PROTOCOL, 0)} "
        f"auth_ms={stage_durations_ms.get(_STAGE_AUTH_INFERENCE, 0)} "
        f"capabilities_ms={stage_durations_ms.get(_STAGE_ACCESS_CAPABILITIES, 0)} "
        f"data_ms={stage_durations_ms.get(_STAGE_DATA, 0)} total_ms={elapsed_ms}"
    )
    result = telemetry.attach(result, status=status, total_ms=elapsed_ms)
    return result


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    return merge_stage_records(detect_record, deep_record)


def _qdrant_header_evidence(
    context: HttpAuthHeaderContext,
    *,
    status: int,
    read_ok: bool,
    supplied: bool,
    verification_complete: bool = False,
    debug_emit: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    if not context.custom_header_names:
        return {}
    reason = (
        "submitted API key is replaced or confounded by custom HTTP authentication headers: "
        if supplied and not context.matches_intended_credentials
        else "anonymous control carries custom HTTP authentication headers: "
    ) + ", ".join(context.custom_header_names)
    event = "http_auth_context source=custom_headers reason=" + reason
    if debug_emit is not None:
        debug_emit(event)
    return {
        "http_auth_context": {
            "source": "custom_headers",
            "header_names": list(context.custom_header_names),
            "replaced_header_names": list(context.replaced_header_names),
            "request_access": "allowed" if read_ok else "denied" if status in {401, 403} else "unknown",
            "reason": reason,
        },
        "auth_inference_error": reason,
        "debug_events": [event],
        "debug_events_streamed": debug_emit is not None,
        **({"credential_verification_reason": reason} if supplied and not verification_complete else {}),
    }


def detect_qdrant(ctx: Any, options: dict[str, Any]) -> dict[str, Any]:
    return run_sync(_detect_qdrant_steps(ctx, options))


def _detect_qdrant_steps(ctx: Any, options: dict[str, Any]) -> Any:
    state = ctx.lifecycle_state
    if not isinstance(state, QdrantLifecycleState):
        raise TypeError("qdrant lifecycle state is unavailable")
    _activate_qdrant_transport(state)
    _configure_qdrant_discovery(ctx)
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    last_error: str | None = None
    record = _empty_qdrant_record(
        str(ctx.host),
        int(ctx.port),
        show_collections=bool(options["show_collections"]),
        dump_requested=bool(options["dump_requested"]),
        dump_limit=options["dump_limit"],
        collection_name=options["collection_name"],
        ssrf_urls=list(options["ssrf_urls"]),
    )
    for attempt in range(attempts):
        root_status, root_payload, root_error = yield DetectCall(
            _qdrant_get_root_info,
            (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
            {"headers": None},
        )
        col_status, col_payload, col_error = yield DetectCall(
            _qdrant_get_collections,
            (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
            {"headers": None},
        )
        names = _qdrant_collections_from_payload(col_payload) if col_error is None else None
        is_qdrant = (
            root_error is None
            and root_status == 200
            and _qdrant_looks_like_response(root_payload)
            or col_error is None
            and col_status > 0
            and _qdrant_looks_like_response(col_payload)
        )
        compatible_signal = (
            root_error is None
            and _qdrant_compatible_response(root_payload)
            or col_error is None
            and _qdrant_compatible_response(col_payload)
        )
        if not is_qdrant and compatible_signal:
            info_status, info_payload, info_error = yield DetectCall(
                _http_json_request,
                (str(ctx.host), int(ctx.port), "GET", "/service/info", float(getattr(ctx.args, "timeout", 5.0))),
                {"headers": None, "response_size_cap": _DETECT_RESPONSE_CAP},
            )
            is_qdrant = info_error is None and info_status == 200 and _qdrant_looks_like_response(info_payload)
        if is_qdrant:
            anonymous_ok = col_status == 200 and isinstance(names, list)
            header_context = http_auth_header_context()
            custom_auth = bool(header_context.custom_header_names)
            source = "custom_headers" if custom_auth else "anonymous"
            record.update(
                {
                    "timestamp": utc_now_iso(),
                    "is_qdrant": True,
                    "status": (
                        "open_no_auth"
                        if anonymous_ok and not custom_auth
                        else "auth_required"
                        if col_status in {401, 403} and not custom_auth
                        else "unknown_auth"
                    ),
                    "auth_required": None
                    if custom_auth
                    else False
                    if anonymous_ok
                    else True
                    if col_status in {401, 403}
                    else None,
                    "anonymous_access": None
                    if custom_auth
                    else True
                    if anonymous_ok
                    else False
                    if col_status in {401, 403}
                    else None,
                    "version": _qdrant_extract_version(root_payload),
                    "collections": _qdrant_names_view(names) if anonymous_ok else None,
                    "collections_count": len(names or []) if anonymous_ok else None,
                    "collections_source": source if anonymous_ok else None,
                    "collections_list_error": (
                        None
                        if anonymous_ok
                        else col_error or _qdrant_error_text(col_payload, fallback_status=col_status)
                    ),
                    "error": None,
                    **_qdrant_header_evidence(
                        header_context,
                        status=col_status,
                        read_ok=anonymous_ok,
                        supplied=False,
                        debug_emit=getattr(ctx, "debug_emit", None),
                    ),
                }
            )
            state.action_headers = None
            state.action_source = source if anonymous_ok else None
            break
        last_error = col_error or root_error
        if last_error is None:
            record["error"] = (
                "Qdrant-compatible API; product identity unverified" if compatible_signal else "service is not qdrant"
            )
            if compatible_signal:
                record["operational_failure"] = True
                record["detection_status"] = "unverified"
            break
        if attempt >= attempts - 1:
            record["error"] = last_error
            break
        (yield DetectDelay(_retry_delay(attempt)))
    state.detect_record = dict(record)
    return record


def authenticate_qdrant(ctx: Any, detect_record: Any, _options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, QdrantLifecycleState):
        raise TypeError("qdrant lifecycle state is unavailable")
    _activate_qdrant_transport(state)
    _configure_qdrant_discovery(ctx)
    record = dict(detect_record.to_dict() if hasattr(detect_record, "to_dict") else detect_record)
    api_key = str(ctx.credential.token or "").strip()
    if not api_key:
        return record
    headers = _qdrant_headers(api_key)
    header_context = http_auth_header_context(headers)
    custom_auth = bool(header_context.custom_header_names)
    source = "custom_headers" if custom_auth else "api_key"
    status, payload, error = _qdrant_get_collections(
        str(ctx.host),
        int(ctx.port),
        float(getattr(ctx.args, "timeout", 5.0)),
        headers=headers,
    )
    owned_continuation = _qdrant_full_catalogue(ctx, headers, selected=bool(_options.get("collection_name")))
    partial_names: list[str] | None = None
    if owned_continuation is not None:
        status, payload, error, _owned = owned_continuation
        if error is not None:
            partial_names = _qdrant_collections_from_payload(payload)
        # A previously oversized public catalogue must not become proof of a
        # supplied key. Resolve that independent control only on this new
        # continuation or when the supplied key cannot open the old gate.
        _qdrant_complete_anonymous_catalogue(ctx, record, selected=bool(_options.get("collection_name")))
    elif error is not None or status in {401, 403}:
        _qdrant_complete_anonymous_catalogue(ctx, record, selected=bool(_options.get("collection_name")))
    names = _qdrant_collections_from_payload(payload) if error is None else None
    ok = status == 200 and isinstance(names, list)
    rejected = _qdrant_key_rejected(status, payload, error) and header_context.matches_intended_credentials
    record.update(
        {
            "timestamp": utc_now_iso(),
            "api_key_provided": True,
            "api_key_access": (
                True
                if ok and record.get("anonymous_access") is False
                else False
                if status in {401, 403} and header_context.matches_intended_credentials
                else None
            ),
            # A public collection list is no evidence that the supplied key
            # was checked. A shaped response after anonymous denial is.
            "provided_credentials_ok": (
                True if ok and record.get("anonymous_access") is False else False if rejected else None
            ),
            "credential_state": "valid"
            if ok and record.get("anonymous_access") is False
            else "invalid"
            if rejected
            else "unverified",
            **_qdrant_header_evidence(
                header_context,
                status=status,
                read_ok=ok,
                supplied=True,
                verification_complete=rejected or ok and record.get("anonymous_access") is False,
                debug_emit=getattr(ctx, "debug_emit", None),
            ),
        }
    )
    if record["provided_credentials_ok"] is None:
        detail = (
            error or _qdrant_error_text(payload, fallback_status=status)
            if not ok
            else (
                "public catalogue does not verify API key"
                if record.get("anonymous_access") is True
                else "anonymous collection access was not proven denied"
            )
        )
        reason = _qdrant_key_unknown_reason(status, detail)
        prior_reason = record.get("credential_verification_reason")
        record["credential_verification_reason"] = f"{prior_reason}; {reason}" if prior_reason else reason
        debug = getattr(ctx, "debug_emit", None)
        if callable(debug):
            debug("API key verification unavailable reason=" + record["credential_verification_reason"])
    if ok:
        state.action_headers = headers
        state.action_source = source
        record.update(
            {
                "status": "unknown_auth"
                if custom_auth
                else "open_auth"
                if record.get("provided_credentials_ok") is True
                else "open_no_auth"
                if record.get("anonymous_access") is True
                else "unknown_auth",
                "collections": _qdrant_names_view(names),
                "collections_count": len(names or []),
                "collections_source": source
                if custom_auth
                else "anonymous"
                if record.get("anonymous_access") is True
                and isinstance(record.get("collections"), list)
                and all(isinstance(name, str) for name in record["collections"])
                and _qdrant_same_names(record["collections"], names or [])
                else "api_key",
                "collections_list_error": None,
                "error": None,
            }
        )
    elif record.get("anonymous_access") is not True:
        record.update(
            {
                "status": "unknown_auth" if custom_auth else "auth_required",
                "collections_list_error": error or _qdrant_error_text(payload, fallback_status=status),
            }
        )
        if (
            owned_continuation is not None
            and status == 200
            and (partial_names is not None or bool(_options.get("collection_name")))
        ):
            record.update(
                status="unknown_auth", collections=partial_names, collections_count=None, collections_source=source
            )
            state.action_headers = headers
            state.action_source = source
    return record


def _qdrant_scan_cached_collection_info(
    collector: DiscoveryCollector, collection_name: str, payload: Any
) -> str | None:
    """Scan a retained successful response, without another request or byte charge."""
    if (
        not isinstance(payload, Mapping)
        or ("status" in payload and payload["status"] != "ok")
        or not isinstance(payload.get("result"), Mapping)
    ):
        return "invalid_collection_info"
    result = payload["result"]
    config = result.get("config")
    optimizer_status = result.get("optimizer_status")
    if (
        result.get("status") not in ("green", "yellow", "grey", "red")
        or type(result.get("segments_count")) is not int
        or result["segments_count"] < 0
        or not isinstance(result.get("payload_schema"), Mapping)
        or not isinstance(config, Mapping)
        or any(not isinstance(config.get(key), Mapping) for key in ("params", "hnsw_config", "optimizer_config"))
        or not (
            optimizer_status == "ok"
            or isinstance(optimizer_status, Mapping)
            and isinstance(optimizer_status.get("error"), (str, DiskBackedText))
        )
    ):
        return "invalid_collection_info"
    complete = collector.add(
        f"collection.{collection_name}.info",
        result,
        charge=False,
        prefer_specific=True,
        location={
            "source_kind": "collection_configuration",
            "object": "/collections/" + urllib.parse.quote(collection_name, safe=""),
            "collection": collection_name,
        },
    )
    return None if complete else "collection_info_scan_incomplete"


def collect_qdrant_data(ctx: Any, source_record: Any, options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    try:
        return _collect_qdrant_data_inner(ctx, source_record, options)
    except NestedSchedulerCancelled as exc:
        if not isinstance(state, QdrantLifecycleState):
            raise
        collector = state.active_discovery_collector
        record = state.active_discovery_record
        if collector is None or record is None or collector.source_manifest is None:
            raise
        completed_content = bool(collector.findings) or any(
            row["id"] in {"qdrant.collection_info", "qdrant.point_payloads"} and row["read"] > 0
            for row in collector.source_manifest.result()
        )
        if not completed_content:
            raise
        reason = str(exc) or "Qdrant discovery cancelled"
        record.update(cancelled=True, error=reason, payload_discovery_partial=True)
        record.setdefault("payload_discovery_errors", []).append({"error": reason})
        collector.partial("discovery", "cancelled")
        record["content_discovery"] = collector.result()
        state.deep_record = record
        return record
    finally:
        if isinstance(state, QdrantLifecycleState):
            state.active_discovery_collector = None
            state.active_discovery_record = None


def _collect_qdrant_data_inner(ctx: Any, source_record: Any, options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, QdrantLifecycleState):
        raise TypeError("qdrant lifecycle state is unavailable")
    _activate_qdrant_transport(state)
    _configure_qdrant_discovery(ctx)
    if state.deep_record is not None:
        return state.deep_record
    record = dict(source_record.to_dict() if hasattr(source_record, "to_dict") else source_record)
    if record.get("collections") is None and state.action_headers is None:
        _qdrant_complete_anonymous_catalogue(ctx, record, selected=bool(options.get("collection_name")))
    headers = state.action_headers
    action_source = state.action_source or ("anonymous" if headers is None else "api_key")
    collections = record.get("collections")
    collection_name = options["collection_name"]
    timeout = float(getattr(ctx.args, "timeout", 5.0))
    host, port = str(ctx.host), int(ctx.port)
    from .completed_discovery import build_collector

    discovery_collector = build_collector(ctx, record, state) if bool(getattr(ctx.args, "discover", False)) else None
    state.active_discovery_collector = discovery_collector
    state.active_discovery_record = record

    if discovery_collector is not None:
        if state.discover_deadline is not None:
            discovery_collector.deadline = min(discovery_collector.deadline, state.discover_deadline)
        discovery_collector.declare_sources("collection_catalog", "collection_info", "point_payloads")
        for offset in range(0, state.catalogue_discovery_bytes, 65_536):
            if not discovery_collector.charge(min(65_536, state.catalogue_discovery_bytes - offset)):
                break
        if not collection_name:
            with discovery_collector.source_attempt(
                "qdrant.collection_catalog", scope="selected_identity_cached_validated_collection_names"
            ) as evidence:
                if isinstance(collections, list) and not record.get("collections_list_error"):
                    evidence.accept()
                if state.catalogue_discovery_error:
                    discovery_collector.partial("collection_catalog", state.catalogue_discovery_error)

    if bool(options["dump_requested"]):
        from ...discovery_spool import SpoolingRecords

        dump_targets = [collection_name] if collection_name else (collections or [])
        target_count = len(dump_targets)
        if options["dump_limit"] is not None:
            target_count = min(target_count, int(options["dump_limit"]))
        record["collection_dump_items"] = SpoolingRecords() if discovery_collector is not None else []
        if not target_count:
            record["collection_dump_error"] = (
                "authentication required for collection dump"
                if str(record.get("status") or "") == "auth_required"
                else "no collections available for dump"
            )
        for name in islice(dump_targets, target_count):
            info_options: dict[str, Any] = {}
            info_timeout = timeout
            if discovery_collector is not None:
                response_cap = discovery_collector.cap()
                if not response_cap:
                    break
                info_timeout = min(timeout, max(0.001, discovery_collector.deadline - time.monotonic()))
                info_options = {
                    "response_size_cap": response_cap,
                    "response_meter": discovery_collector.charge,
                }
            with (
                discovery_collector.source_attempt("qdrant.collection_info", scope="selected_collection_metadata")
                if discovery_collector is not None
                else nullcontext() as evidence
            ):
                status, payload, error = _qdrant_get_collection_info(
                    host, port, info_timeout, str(name), headers=headers, **info_options
                )
                from .response_reader import DiscoveryResponse, compact

                streamed = payload if isinstance(payload, DiscoveryResponse) else None
                if streamed is not None:
                    payload = streamed.value
                info_scan_error = None
                record["collection_dump_items"].append(
                    {
                        "name": str(name),
                        "ok": error is None and status == 200,
                        "status": status,
                        "error": error
                        or (None if status == 200 else _qdrant_error_text(payload, fallback_status=status)),
                        "info_raw": compact(payload)
                        if streamed is not None and error is None and status == 200
                        else _json_compact(payload)
                        if error is None and status == 200
                        else None,
                    }
                )
                if evidence is not None:
                    evidence.status = status
                    if status == 200 and (error is None or streamed is not None):
                        assert discovery_collector is not None
                        info_scan_error = (
                            streamed.scan_error
                            if streamed is not None and streamed.scanned
                            else _qdrant_scan_cached_collection_info(discovery_collector, str(name), payload)
                        )
                        if info_scan_error is None and error is None:
                            evidence.accept()
            if bool(getattr(ctx.args, "discover", False)):
                if error is not None or status != 200 or info_scan_error is not None:
                    record["payload_discovery_partial"] = True
                    record.setdefault("payload_discovery_errors", []).append(
                        {
                            "collection": str(name),
                            "error": error or info_scan_error or _qdrant_error_text(payload, fallback_status=status),
                        }
                    )
                    if discovery_collector is not None:
                        discovery_collector.partial(
                            f"collection.{name}",
                            error
                            or info_scan_error
                            or _qdrant_error_text(payload, fallback_status=status)
                            or "collection info unavailable",
                        )
                try:
                    points, partial = _qdrant_scroll_payloads(
                        host, port, timeout, str(name), headers=headers, collector=discovery_collector
                    )
                except NestedSchedulerCancelled as exc:
                    if discovery_collector is None or discovery_collector.source_manifest is None:
                        raise
                    completed_content = any(
                        source["id"] in {"qdrant.collection_info", "qdrant.point_payloads"} and source["read"] > 0
                        for source in discovery_collector.source_manifest.result()
                    )
                    if not completed_content:
                        raise
                    reason = str(exc) or "collection point discovery cancelled"
                    record["cancelled"] = True
                    record["error"] = reason
                    record["payload_discovery_partial"] = True
                    record.setdefault("payload_discovery_errors", []).append({"collection": str(name), "error": reason})
                    discovery_collector.partial(f"collection.{name}", "cancelled")
                    record["content_discovery"] = discovery_collector.result()
                    state.deep_record = record
                    return record
                record["payload_discovery_partial"] = bool(record.get("payload_discovery_partial") or partial)
                if "payload_discovery_items" not in record:
                    record["payload_discovery_items"] = SpoolingRecords() if discovery_collector is not None else []
                record["payload_discovery_items"].append({"collection": str(name), "points": points})
                if discovery_collector is not None and not discovery_collector.allowed():
                    break
        if discovery_collector is not None:
            if not target_count and isinstance(collections, list):
                discovery_collector.mark_accessible_source()
            record["content_discovery"] = discovery_collector.result()

    edit_target = collection_name or (str(collections[0]) if isinstance(collections, list) and collections else None)
    if state.readonly_discovery:
        state.deep_record = record
        return record
    if edit_target:
        edit_probe = _qdrant_edit_probe_empty_patch(host, port, timeout, edit_target, headers=headers)
        edit_probe["source"] = action_source
        record["edit_probe"] = edit_probe
    logger_headers = headers or _qdrant_headers(ctx.credential.token)
    logger_probe = _qdrant_logger_endpoint_probe(host, port, timeout, headers=logger_headers)
    logger_probe["source"] = action_source
    record["logger_probe"] = logger_probe
    record["ghsa_f632_vm87_2m2f"] = _qdrant_assess_ghsa_f632_vm87_2m2f(
        version=record.get("version"),
        logger_probe=logger_probe,
    )
    if options["ssrf_urls"]:
        if not collection_name:
            record["ssrf_error"] = "--collection is required for qdrant snapshot-restore SSRF probe"
        else:
            record["ssrf_results"] = [
                _qdrant_ssrf_snapshot_recover_probe(
                    host,
                    port,
                    timeout,
                    collection_name,
                    target_url,
                    headers=headers,
                )
                for target_url in options["ssrf_urls"]
            ]
    capture = getattr(ctx.args, "ssrf_capture", None)
    if options["ssrf_urls"] and capture is not None:
        hits = _qdrant_ssrf_capture_hits(capture)
        record["ssrf_listener_started"] = bool(capture.get("started"))
        record["ssrf_hit_count"] = len(hits)
        record["ssrf_hits"] = hits
    record["elapsed_ms"] = record.get("elapsed_ms") or 0
    state.deep_record = record
    return record


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_qdrant_host_with_stage_debug


_ASYNC_DETECT_STEPS = {
    _http_json_request: _http_json_request_steps,
    _qdrant_get_collections: _qdrant_get_collections_steps,
    _qdrant_get_root_info: _qdrant_get_root_info_steps,
    detect_qdrant: _detect_qdrant_steps,
}
