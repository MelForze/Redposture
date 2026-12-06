"""Kafka broker audit stage."""

from __future__ import annotations

import inspect
import io
import json
import re
import tempfile
import threading
import time
from collections.abc import Callable, Generator, Mapping
from contextlib import nullcontext
from dataclasses import dataclass, field
from typing import Any

from ...clients import kafka as _kafka_client
from ...clients.kafka import (
    KAFKA_AUTH_ERROR_CODES,
    KafkaLeaderPool,
    KafkaSession,
    KafkaTlsConfig,
    _build_credential_runs,
    _build_metadata_request_body,
    _build_request_header,
    _clip,
    _encode_kafka_bytes,
    _encode_kafka_nullable_string,
    _encode_kafka_string,
    _fetch_metadata,
    _friendly_error_from_exception,
    _friendly_error_text,
    _is_connection_refused_fail_record,
    _is_connection_timeout_error,
    _is_probable_auth_error,
    _is_sasl_probe_candidate,
    _is_suppressed_fail_record,
    _kafka_error_name,
    _KafkaReader,
    _parse_apiversions_response,
    _parse_fetch_response,
    _parse_list_offsets_response,
    _parse_metadata_response,
    _probe_apiversions,
    _recv_exact,
    _recv_kafka_frame,
    _retry_delay,
    _send_kafka_request,
    open_kafka_socket,
)
from ...console import Console
from ...detection_io import DetectCall as _DetectCall
from ...detection_io import run_sync as _run_detect_sync
from ...discovery_bytes import SpoolBytes
from ...discovery_options import DEFAULT_DISCOVER_TIME
from ...discovery_values import DiskBackedText
from ...rendering import (
    CountColorRule,
    LiteralColorRule,
    RegexColorRule,
    format_count_value,
    render_colored_marker_line,
    render_tagged_detail_line,
)
from ...show_limits import (
    limit_metadata,
    limit_sequence,
)
from ...stage_runtime import (
    StageTelemetryBuilder,
    merge_stage_records,
)
from ...storage_discovery import DiscoveryCollector
from ...utils import (
    format_credential_attempts_suffix,
    utc_now_iso,
)
from .topic_lifecycle import probe_topic_lifecycle

_KAFKA_DEFAULT_CREDENTIALS = _kafka_client._KAFKA_DEFAULT_CREDENTIALS

__all__ = [
    "_KAFKA_DEFAULT_CREDENTIALS",
    "_KafkaReader",
    "_authenticate_and_fetch_metadata",
    "_build_credential_runs",
    "_build_metadata_request_body",
    "_build_request_header",
    "_clip",
    "_encode_kafka_bytes",
    "_encode_kafka_nullable_string",
    "_encode_kafka_string",
    "_fetch_metadata",
    "_friendly_error_from_exception",
    "_friendly_error_text",
    "_is_connection_refused_fail_record",
    "_is_connection_timeout_error",
    "_is_probable_auth_error",
    "_is_sasl_probe_candidate",
    "_is_suppressed_fail_record",
    "_kafka_error_name",
    "_parse_apiversions_response",
    "_parse_fetch_response",
    "_parse_list_offsets_response",
    "_parse_metadata_response",
    "_probe_apiversions",
    "_read_dump_topics",
    "_read_topic_messages",
    "_recv_exact",
    "_recv_kafka_frame",
    "_sasl_authenticate_plain",
    "_sasl_handshake_plain",
    "_send_kafka_request",
    "_retry_delay",
]

KAFKA_CLIENT_ID = "redposture"
KAFKA_API_VERSIONS = 18
KAFKA_METADATA = 3
KAFKA_FETCH = 1
KAFKA_LIST_OFFSETS = 2
KAFKA_SASL_HANDSHAKE = 17
KAFKA_SASL_AUTHENTICATE = 36
_CONNECTION_REFUSED_PREFIX = "connection refused"
_CONNECTION_TIMEOUT_PREFIX = "connection timeout"
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_KAFKA_DEEP_STATUSES = {"open_no_auth", "valid_credentials", "invalid_credentials_anonymous"}

# Capture the original client functions before the local override-aware wrappers
# below shadow these names (kept via the module to avoid an import/def name clash).
_CLIENT_AUTHENTICATE_AND_FETCH_METADATA = _kafka_client._authenticate_and_fetch_metadata
_CLIENT_READ_DUMP_TOPICS = _kafka_client._read_dump_topics
_CLIENT_READ_TOPIC_MESSAGES = _kafka_client._read_topic_messages
_CLIENT_SASL_AUTHENTICATE_PLAIN = _kafka_client._sasl_authenticate_plain
_CLIENT_SASL_HANDSHAKE_PLAIN = _kafka_client._sasl_handshake_plain
_KAFKA_OVERRIDE_LOCK = threading.RLock()


@dataclass
class KafkaLifecycleState:
    """Per-target protocol facts shared by detect, auth and action hooks."""

    is_kafka: bool = False
    transport_mode: str | None = None
    anonymous_metadata: dict[str, Any] | None = None
    auth_required: bool | None = None
    sasl_first: bool = False
    requested_use_tls: bool | None = None
    tls_config: KafkaTlsConfig = field(default_factory=lambda: KafkaTlsConfig(insecure=True))
    credential_metadata: dict[tuple[str | None, str | None, str], dict[str, Any]] = field(default_factory=dict)
    anonymous_session: KafkaSession | None = None
    anonymous_configuration_session: KafkaSession | None = None
    anonymous_configuration_endpoint: tuple[str, int] | None = None
    authenticated_session: KafkaSession | None = None
    authenticated_session_key: tuple[str | None, str | None, str] | None = None
    leader_pool: KafkaLeaderPool = field(default_factory=KafkaLeaderPool)
    connections_opened: int = 0
    sessions_reused: int = 0
    transport_retries: int = 0
    protocol_requests: int = 0
    ui_http: Any = None
    ui_base: str | None = None
    ui_auth_type: str | None = None
    ui_login_path: str = "/login"
    ui_vendor: str | None = None
    ui_cookie: str = field(default="", repr=False)
    ui_csrf: str = field(default="", repr=False)
    ui_sessions: dict[tuple[str, str, str], tuple[str, str]] = field(default_factory=dict, repr=False)
    ui_executions: dict[tuple[str, str, str], dict[str, Any]] = field(default_factory=dict, repr=False)
    ui_active_session_key: tuple[str, str, str] | None = field(default=None, repr=False)
    ui_session_lock: Any = field(default_factory=threading.RLock, repr=False, compare=False)
    ui_closed: bool = field(default=False, repr=False)
    ui_execution: dict[str, Any] | None = None
    ui_anonymous_clusters: list[dict[str, Any]] | None = None

    def stats(self) -> dict[str, int]:
        leader = self.leader_pool.stats()
        return {
            "connections": self.connections_opened + leader["connections"],
            "reused": self.sessions_reused + leader["reused"],
            "requests": self.protocol_requests,
            "retries": self.transport_retries,
        }

    def close(self) -> None:
        with self.ui_session_lock:
            self.ui_closed = True
            self.ui_sessions.clear()
            self.ui_executions.clear()
            self.ui_active_session_key = None
            self.ui_execution = None
            self.ui_cookie = ""
            self.ui_csrf = ""
        if self.ui_http is not None:
            self.ui_http.close()
            self.ui_http = None
        sessions = (self.anonymous_session, self.authenticated_session)
        self.anonymous_session = None
        self.anonymous_configuration_session = None
        self.anonymous_configuration_endpoint = None
        self.authenticated_session = None
        self.authenticated_session_key = None
        for session in sessions:
            if session is not None:
                session.close()
        self.leader_pool.close()


def _open_kafka_transport(
    host: str,
    port: int,
    timeout: float,
    *,
    use_tls: bool | None,
    tls_config: KafkaTlsConfig | None,
):
    kwargs: dict[str, Any] = {"use_tls": use_tls}
    if tls_config is not None:
        kwargs["tls_config"] = tls_config
    return open_kafka_socket(host, port, timeout, **kwargs)


def _with_kafka_client_overrides(callback, *args, **kwargs):
    overrides = {
        "_send_kafka_request": _send_kafka_request,
        "_probe_apiversions": _probe_apiversions,
        "_fetch_metadata": _fetch_metadata,
        "_parse_list_offsets_response": _parse_list_offsets_response,
        "_parse_fetch_response": _parse_fetch_response,
        "_sasl_handshake_plain": _sasl_handshake_plain,
        "_sasl_authenticate_plain": _sasl_authenticate_plain,
        "_read_topic_messages": _read_topic_messages,
    }
    # Production uses the client functions unchanged. Avoid mutating module
    # globals on every request; apart from needless CPU work that was a race
    # when multiple Kafka targets ran concurrently. The compatibility path is
    # retained solely for tests/extensions which replace a local helper.
    if all(_KAFKA_PRODUCTION_OVERRIDES.get(name) is value for name, value in overrides.items()):
        return callback(*args, **kwargs)
    with _KAFKA_OVERRIDE_LOCK:
        saved = {name: getattr(_kafka_client, name) for name in overrides}
        try:
            for name, value in overrides.items():
                setattr(_kafka_client, name, value)
            return callback(*args, **kwargs)
        finally:
            for name, value in saved.items():
                setattr(_kafka_client, name, value)


def _sasl_handshake_plain(sock, correlation_id: int):
    return _with_kafka_client_overrides(_CLIENT_SASL_HANDSHAKE_PLAIN, sock, correlation_id)


def _sasl_authenticate_plain(sock, correlation_id: int, username: str, password: str):
    return _with_kafka_client_overrides(_CLIENT_SASL_AUTHENTICATE_PLAIN, sock, correlation_id, username, password)


def _authenticate_and_fetch_metadata(
    host: str,
    port: int,
    timeout: float,
    username: str,
    password: str,
    *,
    use_tls: bool | None = None,
    tls_config: KafkaTlsConfig | None = None,
    known_kafka: bool = False,
    sasl_first: bool = False,
):
    kwargs: dict[str, Any] = {"use_tls": use_tls}
    if tls_config is not None:
        kwargs["tls_config"] = tls_config
    if known_kafka:
        kwargs["known_kafka"] = True
    if sasl_first:
        kwargs["sasl_first"] = True
    return _with_kafka_client_overrides(
        _CLIENT_AUTHENTICATE_AND_FETCH_METADATA,
        host,
        port,
        timeout,
        username,
        password,
        **kwargs,
    )


def _read_topic_messages(
    host: str,
    port: int,
    timeout: float,
    topic: str,
    max_messages: int | None,
    username: str | None = None,
    password: str | None = None,
    *,
    use_tls: bool | None = None,
    tls_config: KafkaTlsConfig | None = None,
    known_kafka: bool = False,
    bootstrap_metadata: dict[str, Any] | None = None,
    sasl_first: bool = False,
    existing_session: KafkaSession | None = None,
    leader_pool: KafkaLeaderPool | None = None,
):
    kwargs: dict[str, Any] = {
        "username": username,
        "password": password,
        "use_tls": use_tls,
    }
    if tls_config is not None:
        kwargs["tls_config"] = tls_config
    if known_kafka:
        kwargs["known_kafka"] = True
    if bootstrap_metadata is not None:
        kwargs["bootstrap_metadata"] = bootstrap_metadata
    if sasl_first:
        kwargs["sasl_first"] = True
    callback = _CLIENT_READ_TOPIC_MESSAGES
    parameters = inspect.signature(callback).parameters
    if existing_session is not None and "existing_session" in parameters:
        kwargs["existing_session"] = existing_session
    if leader_pool is not None and "leader_pool" in parameters:
        kwargs["leader_pool"] = leader_pool
    return _with_kafka_client_overrides(
        callback,
        host,
        port,
        timeout,
        topic,
        max_messages,
        **kwargs,
    )


def _read_dump_topics(
    *,
    host: str,
    port: int,
    timeout: float,
    topics: list[str],
    max_messages: int | None,
    username: str | None,
    password: str | None,
    use_tls: bool | None = None,
    tls_config: KafkaTlsConfig | None = None,
    known_kafka: bool = False,
    bootstrap_metadata: dict[str, Any] | None = None,
    sasl_first: bool = False,
    existing_session: KafkaSession | None = None,
    leader_pool: KafkaLeaderPool | None = None,
    deadline: float | None = None,
    max_bytes: int | None = None,
    on_message: Callable[[str, int, int, Any], None] | None = None,
):
    kwargs: dict[str, Any] = {
        "host": host,
        "port": port,
        "timeout": timeout,
        "topics": topics,
        "max_messages": max_messages,
        "username": username,
        "password": password,
        "use_tls": use_tls,
    }
    if tls_config is not None:
        kwargs["tls_config"] = tls_config
    if known_kafka:
        kwargs["known_kafka"] = True
    if bootstrap_metadata is not None:
        kwargs["bootstrap_metadata"] = bootstrap_metadata
    if sasl_first:
        kwargs["sasl_first"] = True
    callback = _CLIENT_READ_DUMP_TOPICS
    parameters = inspect.signature(callback).parameters
    if existing_session is not None and "existing_session" in parameters:
        kwargs["existing_session"] = existing_session
    if leader_pool is not None and "leader_pool" in parameters:
        kwargs["leader_pool"] = leader_pool
    if deadline is not None and "deadline" in parameters:
        kwargs["deadline"] = deadline
    if max_bytes is not None and "max_bytes" in parameters:
        kwargs["max_bytes"] = max_bytes
    if on_message is not None and "on_message" in parameters:
        kwargs["on_message"] = on_message
    return _with_kafka_client_overrides(
        callback,
        **kwargs,
    )


_KAFKA_PRODUCTION_OVERRIDES = {
    "_send_kafka_request": _send_kafka_request,
    "_probe_apiversions": _probe_apiversions,
    "_fetch_metadata": _fetch_metadata,
    "_parse_list_offsets_response": _parse_list_offsets_response,
    "_parse_fetch_response": _parse_fetch_response,
    "_sasl_handshake_plain": _sasl_handshake_plain,
    "_sasl_authenticate_plain": _sasl_authenticate_plain,
    "_read_topic_messages": _read_topic_messages,
}
_KAFKA_PRODUCTION_AUTH_FETCH = _authenticate_and_fetch_metadata


def _build_dump_coverage(
    topics: list[str],
    results: Mapping[str, list[str] | None],
    errors: Mapping[str, str],
    overall_error: str | None,
) -> dict[str, Any]:
    """Describe every requested topic without collapsing mixed outcomes."""

    requested = list(dict.fromkeys(str(topic).strip() for topic in topics if str(topic).strip()))
    topic_entries: list[dict[str, Any]] = []
    status_counts = {"success": 0, "partial": 0, "failed": 0, "not_attempted": 0}
    for topic in requested:
        read_error = str(errors.get(topic) or "").strip() or None
        has_result = topic in results and results.get(topic) is not None
        messages = results.get(topic) if has_result else None
        if read_error and has_result:
            status = "partial"
        elif read_error:
            status = "failed"
        elif has_result:
            status = "success"
        else:
            status = "not_attempted"
        status_counts[status] += 1
        topic_entries.append(
            {
                "topic": topic,
                "status": status,
                "message_count": len(messages or []),
                "error": read_error,
            }
        )

    clean_overall_error = str(overall_error or "").strip() or None
    complete = clean_overall_error is None and all(entry["status"] == "success" for entry in topic_entries)
    usable_count = status_counts["success"] + status_counts["partial"]
    if complete:
        status = "complete"
    elif usable_count:
        status = "partial"
    else:
        status = "failed"
    return {
        "status": status,
        "complete": complete,
        "requested_count": len(requested),
        "successful_count": status_counts["success"],
        "partial_count": status_counts["partial"],
        "failed_count": status_counts["failed"],
        "not_attempted_count": status_counts["not_attempted"],
        "topics": topic_entries,
        "error": clean_overall_error,
    }


def _probe_kafka_acl_state(
    *,
    host: str,
    port: int,
    timeout: float,
    topic_names: list[str] | None,
    query_topic_name: str,
    show_topics: bool,
    dump: bool,
    provided_credentials_ok: bool | None,
    auth_required: bool | None,
    username: str | None,
    password: str | None,
    transport_mode: str,
    show_topics_limit: int | None,
    probe_write: bool,
    debug_emit: Callable[[str], None] | None,
    known_kafka: bool = False,
    tls_config: KafkaTlsConfig | None = None,
    existing_session: KafkaSession | None = None,
    metadata: dict[str, Any] | None = None,
    leader_pool: KafkaLeaderPool | None = None,
) -> tuple[dict[str, dict[str, bool | None]], dict[str, bool | None]]:
    """Collect topic and cluster ACL markers for either Kafka auth path."""

    topic_permissions: dict[str, dict[str, bool | None]] = {}
    cluster_permissions: dict[str, bool | None] = {"create": None, "delete": None}
    any_probe_target = bool(topic_names) or bool(query_topic_name)
    any_probe_action = bool(show_topics or query_topic_name or dump or probe_write)
    session_probable = provided_credentials_ok or auth_required is False
    if not (any_probe_target and any_probe_action and session_probable):
        return topic_permissions, cluster_permissions

    if query_topic_name:
        probe_targets = [query_topic_name] if query_topic_name in (topic_names or ()) else []
    else:
        probe_targets = (
            sorted(topic_names or ())[:show_topics_limit]
            if isinstance(show_topics_limit, int)
            else sorted(topic_names or ())
        )
    if not probe_targets:
        return topic_permissions, cluster_permissions

    acl_kwargs: dict[str, Any] = {
        "username": username if provided_credentials_ok else None,
        "password": password if provided_credentials_ok else None,
        "use_tls": (transport_mode == "tls") or None,
        "probe_write": bool(probe_write),
        "probe_cluster": True,
        "debug_emit": debug_emit,
    }
    if known_kafka:
        acl_kwargs["known_kafka"] = True
    if tls_config is not None:
        acl_kwargs["tls_config"] = tls_config
    accepted_parameters: Mapping[str, inspect.Parameter]
    try:
        accepted_parameters = inspect.signature(_kafka_client._probe_kafka_acls).parameters
    except (TypeError, ValueError):
        accepted_parameters = {}
    if existing_session is not None and "existing_session" in accepted_parameters:
        acl_kwargs["existing_session"] = existing_session
    if metadata is not None and "metadata" in accepted_parameters:
        acl_kwargs["metadata"] = metadata
    if leader_pool is not None and "leader_pool" in accepted_parameters:
        acl_kwargs["leader_pool"] = leader_pool
    acl_state = _kafka_client._probe_kafka_acls(
        host,
        port,
        timeout,
        probe_targets,
        **acl_kwargs,
    )
    return (
        acl_state.get("topics", {}) or {},
        acl_state.get("cluster", cluster_permissions) or cluster_permissions,
    )


def _audit_kafka_via_sasl_fallback(
    host: str,
    port: int,
    timeout: float,
    username: str | None,
    password: str | None,
    show_topics: bool,
    query_topic: str | None,
    dump: bool,
    max_messages: int,
    show_topics_limit: int | None = None,
    *,
    credential_source: str = "provided",
    use_tls: bool | None = None,
    tls_config: KafkaTlsConfig | None = None,
    probe_write: bool = False,
    debug_emit: Callable[[str], None] | None = None,
) -> dict[str, Any] | None:
    provided_credentials = username is not None and password is not None
    started = time.monotonic()

    try:
        sock, transport_mode = _open_kafka_transport(
            host,
            port,
            timeout,
            use_tls=use_tls,
            tls_config=tls_config,
        )
        with sock:
            correlation = 1
            hs_ok, correlation, hs_error = _sasl_handshake_plain(sock, correlation)
            if not hs_ok:
                return None

            auth_required = True
            provided_credentials_ok: bool | None = None
            metadata: dict[str, Any] | None = None
            topic_map: dict[str, int] | None = None
            error_parts: list[str] = []

            if username is not None and password is not None:
                auth_ok, correlation, auth_error = _sasl_authenticate_plain(sock, correlation, username, password)
                provided_credentials_ok = auth_ok
                if auth_ok:
                    metadata, metadata_error = _fetch_metadata(sock, correlation, topics=None)
                    if metadata is not None:
                        topic_map = dict(metadata.get("topic_map") or {})
                    elif metadata_error:
                        error_parts.append(metadata_error)
                elif auth_error:
                    error_parts.append(auth_error)
            elif hs_error:
                error_parts.append(hs_error)

            topic_names = sorted(topic_map.keys()) if isinstance(topic_map, dict) else None
            topic_count = len(topic_names) if isinstance(topic_names, list) else None

            query_topic_name = (query_topic or "").strip()
            query_topic_value: str | None = None
            if query_topic_name:
                if isinstance(topic_map, dict):
                    if query_topic_name in topic_map:
                        query_topic_value = f"{query_topic_name} (partitions:{int(topic_map[query_topic_name])})"
                    else:
                        query_topic_value = f"{query_topic_name}:<not found>"
                elif provided_credentials_ok:
                    query_topic_value = f"{query_topic_name}:<not available>"
                else:
                    query_topic_value = f"{query_topic_name}:<authentication required>"

            dump_topics: list[str] = []
            dump_results: dict[str, list[str]] = {}
            dump_errors: dict[str, str] = {}
            dump_error: str | None = None
            if dump:
                if isinstance(topic_map, dict):
                    if query_topic_name:
                        if query_topic_name in topic_map:
                            dump_topics = [query_topic_name]
                        else:
                            dump_error = "topic not found"
                    else:
                        dump_topics = sorted(topic_map.keys())
                elif provided_credentials_ok:
                    dump_error = "topic metadata unavailable"
                else:
                    dump_error = "authentication required"

                if dump_topics:
                    dump_results, dump_errors = _read_dump_topics(
                        host=host,
                        port=port,
                        timeout=timeout,
                        topics=dump_topics,
                        max_messages=max_messages,
                        username=username if provided_credentials_ok else None,
                        password=password if provided_credentials_ok else None,
                        use_tls=(transport_mode == "tls") or None,
                        tls_config=tls_config,
                    )

            topic_messages: list[str] | None = None
            topic_read_error: str | None = None
            if dump and query_topic_name:
                topic_messages = dump_results.get(query_topic_name)
                topic_read_error = dump_errors.get(query_topic_name) or dump_error
            dump_coverage = _build_dump_coverage(dump_topics, dump_results, dump_errors, dump_error) if dump else None
            dump_partial = bool(dump_coverage and not dump_coverage["complete"])

            # Kafka E2E fix: classify successful auth as `weak_default_creds`
            # when the winning pair matches _KAFKA_DEFAULT_CREDENTIALS — parity
            # with postgres/mongodb. Also expose `defcreds_enabled` reflecting
            # the actual attempt and a single-entry `credential_attempts` list
            # so downstream renderers/exporters see the metadata for kafka the
            # same way they see it for other modules.
            is_default_pair = bool(provided_credentials_ok and credential_source == "default")
            if provided_credentials_ok:
                status = "weak_default_creds" if is_default_pair else "valid_credentials"
            else:
                status = "auth_required"
            error = "; ".join(item for item in error_parts if str(item).strip()) or None

            credential_attempts: list[dict[str, Any]] = []
            if provided_credentials:
                credential_attempts.append(
                    {
                        "username": username,
                        "password": password,
                        "default": bool(is_default_pair),
                        "ok": bool(provided_credentials_ok),
                        "error": error if not provided_credentials_ok else None,
                    }
                )

            topic_permissions, cluster_permissions = _probe_kafka_acl_state(
                host=host,
                port=port,
                timeout=timeout,
                topic_names=topic_names,
                query_topic_name=query_topic_name,
                show_topics=show_topics,
                dump=dump,
                provided_credentials_ok=provided_credentials_ok,
                auth_required=auth_required,
                username=username,
                password=password,
                transport_mode=transport_mode,
                show_topics_limit=show_topics_limit,
                probe_write=probe_write,
                debug_emit=debug_emit,
                tls_config=tls_config,
                metadata=metadata,
            )

            return {
                "timestamp": utc_now_iso(),
                "host": host,
                "port": port,
                "is_kafka": True,
                "status": status,
                "auth_required": auth_required,
                "provided_credentials": provided_credentials,
                "provided_username": username,
                "provided_password": password if provided_credentials else None,
                "provided_credentials_ok": provided_credentials_ok,
                "defcreds_enabled": bool(is_default_pair),
                "credential_attempts": credential_attempts,
                "effective_username": username if provided_credentials_ok else None,
                "show_topics": show_topics,
                **({"probe_write": True} if probe_write else {}),
                "show_topics_limit": show_topics_limit,
                "query_topic": query_topic_name or None,
                "topic_count": topic_count,
                "topics": topic_names,
                "topic_permissions": topic_permissions or None,
                "cluster_permissions": cluster_permissions
                if any(value is not None for value in cluster_permissions.values())
                else None,
                "query_topic_value": query_topic_value,
                "dump": bool(dump),
                "max_messages": max_messages if dump else None,
                "dump_topics": dump_topics if dump else None,
                "dump_results": dump_results if dump else None,
                "dump_errors": dump_errors if dump else None,
                "dump_error": dump_error,
                "dump_coverage": dump_coverage,
                "dump_partial": dump_partial,
                "partial": dump_partial,
                "topic_messages": topic_messages,
                "topic_read_error": topic_read_error,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "error": error,
                "transport_mode": transport_mode,
                "auth_flow": "sasl_fallback",
            }
    except _kafka_client._TlsProbeError:
        if use_tls is True:
            return None
        return _audit_kafka_via_sasl_fallback(
            host,
            port,
            timeout,
            username,
            password,
            show_topics,
            query_topic,
            dump,
            max_messages,
            show_topics_limit=show_topics_limit,
            credential_source=credential_source,
            use_tls=True,
            tls_config=tls_config,
            probe_write=probe_write,
            debug_emit=debug_emit,
        )
    except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
        from ...detect_failures import note_detection_failure

        note_detection_failure(exc, operation="kafka_sasl_fallback")
        return None


def _should_retry_kafka_tls(exc: BaseException) -> bool:
    """Return whether a plaintext exchange plausibly hit a TLS-only listener."""

    if isinstance(exc, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)):
        return True
    text = str(exc or "").lower()
    return any(
        marker in text
        for marker in (
            "connection reset",
            "broken pipe",
            "connection aborted",
            "unexpected eof",
            "connection closed",
        )
    )


def _audit_kafka_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    show_topics: bool,
    query_topic: str | None,
    dump: bool,
    max_messages: int,
    show_topics_limit: int | None = None,
    probe_write: bool = False,
    debug_emit: Callable[[str], None] | None = None,
    lifecycle_state: KafkaLifecycleState | None = None,
    credential_source: str = "provided",
    use_tls: bool | None = None,
    tls_config: KafkaTlsConfig | None = None,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    provided_credentials = username is not None and password is not None
    last_error: str | None = None

    for attempt in range(attempts):
        started = time.monotonic()
        # Transport-attempt loop: for non-9093 ports we try plaintext first
        # and, if `_recv_kafka_frame` sees a TLS record prelude, close the
        # socket and re-enter with `use_tls=True`. For 9093 (SASL_SSL), the
        # `open_kafka_socket` helper picks TLS on the first pass, so this
        # loop still runs but the "initial" attempt already opens TLS.
        transport_use_tls: bool | None = use_tls
        for _transport_attempt in ("initial", "tls_fallback"):
            try:
                sock, transport_mode = _open_kafka_transport(
                    host,
                    port,
                    timeout,
                    use_tls=transport_use_tls,
                    tls_config=tls_config,
                )
                if lifecycle_state is not None:
                    lifecycle_state.transport_mode = transport_mode
                with sock:
                    correlation = 1
                    api_probe = _probe_apiversions(sock, correlation)
                    is_kafka, api_error_code, api_error = api_probe
                    correlation += 1
                    if lifecycle_state is not None:
                        lifecycle_state.is_kafka = bool(is_kafka)
                    if not is_kafka:
                        if _is_sasl_probe_candidate(api_error):
                            fallback_record = _audit_kafka_via_sasl_fallback(
                                host=host,
                                port=port,
                                timeout=timeout,
                                username=username,
                                password=password,
                                show_topics=show_topics,
                                show_topics_limit=show_topics_limit,
                                query_topic=query_topic,
                                dump=dump,
                                max_messages=max_messages,
                                credential_source=credential_source,
                                use_tls=(transport_mode == "tls") or None,
                                tls_config=tls_config,
                                probe_write=probe_write,
                                debug_emit=debug_emit,
                            )
                            if fallback_record is not None:
                                return fallback_record
                        return {
                            "timestamp": utc_now_iso(),
                            "host": host,
                            "port": port,
                            "is_kafka": False,
                            "status": "fail",
                            "auth_required": None,
                            "provided_credentials": provided_credentials,
                            "provided_username": username,
                            "provided_password": password if provided_credentials else None,
                            "provided_credentials_ok": None,
                            "show_topics": show_topics,
                            **({"probe_write": True} if probe_write else {}),
                            "show_topics_limit": show_topics_limit,
                            "query_topic": query_topic,
                            "dump": bool(dump),
                            "max_messages": max_messages if dump else None,
                            "topic_count": None,
                            "topics": None,
                            "query_topic_value": None,
                            "dump_topics": None,
                            "dump_results": None,
                            "dump_errors": None,
                            "dump_error": None,
                            "topic_messages": None,
                            "topic_read_error": None,
                            "elapsed_ms": int((time.monotonic() - started) * 1000),
                            "error": api_error
                            or (
                                f"ApiVersions failed ({_kafka_error_name(int(api_error_code))})"
                                if api_error_code is not None
                                else "service is not kafka"
                            ),
                            "transport_mode": transport_mode,
                        }

                    metadata, metadata_error = _fetch_metadata(sock, correlation, topics=None)
                    negotiated_versions = dict(getattr(api_probe, "versions", {}) or {})
                    if metadata is not None and negotiated_versions:
                        metadata["api_versions"] = negotiated_versions
                    if lifecycle_state is not None and metadata is not None:
                        lifecycle_state.anonymous_metadata = dict(metadata)

                auth_required: bool | None = None
                topic_map: dict[str, int] | None = None
                error_parts: list[str] = []

                if metadata is not None:
                    auth_required = bool(metadata.get("auth_required"))
                    if not auth_required:
                        topic_map = dict(metadata.get("topic_map") or {})
                    else:
                        error_codes = metadata.get("error_codes")
                        if isinstance(error_codes, list) and error_codes:
                            names = sorted(
                                {
                                    _kafka_error_name(int(code))
                                    for code in error_codes
                                    if int(code) in KAFKA_AUTH_ERROR_CODES
                                }
                            )
                            if names:
                                error_parts.append(f"auth errors: {','.join(names)}")
                else:
                    if _is_probable_auth_error(metadata_error):
                        auth_required = True
                    else:
                        auth_required = None
                    if metadata_error:
                        error_parts.append(metadata_error)
                if lifecycle_state is not None:
                    lifecycle_state.auth_required = auth_required

                provided_credentials_ok: bool | None = None
                if username is not None and password is not None:
                    auth_ok, auth_metadata, auth_error, _auth_transport = _authenticate_and_fetch_metadata(
                        host,
                        port,
                        timeout,
                        username,
                        password,
                        use_tls=(transport_mode == "tls") or None,
                        tls_config=tls_config,
                    )
                    provided_credentials_ok = auth_ok
                    if auth_ok and auth_metadata is not None:
                        if auth_required is not False:
                            auth_required = True
                        if topic_map is None:
                            topic_map = dict(auth_metadata.get("topic_map") or {})
                        error_parts = []
                    elif auth_error:
                        error_parts.append(auth_error)
                        if auth_required is None:
                            auth_required = True

                topic_names = sorted(topic_map.keys()) if isinstance(topic_map, dict) else None
                topic_count = len(topic_names) if isinstance(topic_names, list) else None

                query_topic_name = (query_topic or "").strip()
                query_topic_value: str | None = None
                if query_topic_name:
                    if isinstance(topic_map, dict):
                        if query_topic_name in topic_map:
                            query_topic_value = f"{query_topic_name} (partitions:{int(topic_map[query_topic_name])})"
                        else:
                            query_topic_value = f"{query_topic_name}:<not found>"
                    elif auth_required is True and not bool(provided_credentials_ok):
                        query_topic_value = f"{query_topic_name}:<authentication required>"
                    else:
                        query_topic_value = f"{query_topic_name}:<not available>"

                dump_topics: list[str] = []
                dump_results: dict[str, list[str]] = {}
                dump_errors: dict[str, str] = {}
                dump_error: str | None = None
                if dump:
                    if isinstance(topic_map, dict):
                        if query_topic_name:
                            if query_topic_name in topic_map:
                                dump_topics = [query_topic_name]
                            else:
                                dump_error = "topic not found"
                        else:
                            dump_topics = sorted(topic_map.keys())
                    elif auth_required is True and not bool(provided_credentials_ok):
                        dump_error = "authentication required"
                    else:
                        dump_error = "topic metadata unavailable"

                    if dump_topics:
                        dump_results, dump_errors = _read_dump_topics(
                            host=host,
                            port=port,
                            timeout=timeout,
                            topics=dump_topics,
                            max_messages=max_messages,
                            username=username if bool(provided_credentials_ok) else None,
                            password=password if bool(provided_credentials_ok) else None,
                            use_tls=(transport_mode == "tls") or None,
                            tls_config=tls_config,
                        )

                topic_messages: list[str] | None = None
                topic_read_error: str | None = None
                if dump and query_topic_name:
                    topic_messages = dump_results.get(query_topic_name)
                    topic_read_error = dump_errors.get(query_topic_name) or dump_error
                dump_coverage = (
                    _build_dump_coverage(dump_topics, dump_results, dump_errors, dump_error) if dump else None
                )
                dump_partial = bool(dump_coverage and not dump_coverage["complete"])

                # Kafka E2E fix (SASL fallback path): mirror the classification
                # logic from the main SASL path so the record shape is uniform.
                is_default_pair = bool(provided_credentials_ok and credential_source == "default")
                if auth_required is False:
                    if provided_credentials and provided_credentials_ok is False:
                        status = "invalid_credentials_anonymous"
                    elif provided_credentials_ok:
                        status = "weak_default_creds" if is_default_pair else "valid_credentials"
                    else:
                        status = "open_no_auth"
                elif provided_credentials_ok:
                    status = "weak_default_creds" if is_default_pair else "valid_credentials"
                elif auth_required is True:
                    status = "auth_required"
                else:
                    status = "unknown_auth"

                error = "; ".join(item for item in error_parts if str(item).strip()) or None

                credential_attempts: list[dict[str, Any]] = []
                if provided_credentials:
                    credential_attempts.append(
                        {
                            "username": username,
                            "password": password,
                            "default": bool(is_default_pair),
                            "ok": bool(provided_credentials_ok),
                            "error": error if not provided_credentials_ok else None,
                        }
                    )

                topic_permissions, cluster_permissions = _probe_kafka_acl_state(
                    host=host,
                    port=port,
                    timeout=timeout,
                    topic_names=topic_names,
                    query_topic_name=query_topic_name,
                    show_topics=show_topics,
                    dump=dump,
                    provided_credentials_ok=provided_credentials_ok,
                    auth_required=auth_required,
                    username=username,
                    password=password,
                    transport_mode=transport_mode,
                    show_topics_limit=show_topics_limit,
                    probe_write=probe_write,
                    debug_emit=debug_emit,
                    tls_config=tls_config,
                    metadata=metadata,
                )

                return {
                    "timestamp": utc_now_iso(),
                    "host": host,
                    "port": port,
                    "is_kafka": True,
                    "status": status,
                    "auth_required": auth_required,
                    "provided_credentials": provided_credentials,
                    "provided_username": username,
                    "provided_password": password if provided_credentials else None,
                    "provided_credentials_ok": provided_credentials_ok,
                    "defcreds_enabled": bool(is_default_pair),
                    "credential_attempts": credential_attempts,
                    "effective_username": username if provided_credentials_ok else None,
                    "show_topics": show_topics,
                    **({"probe_write": True} if probe_write else {}),
                    "show_topics_limit": show_topics_limit,
                    "query_topic": query_topic_name or None,
                    "dump": bool(dump),
                    "max_messages": max_messages if dump else None,
                    "topic_count": topic_count,
                    "topics": topic_names,
                    "topic_permissions": topic_permissions or None,
                    "cluster_permissions": cluster_permissions
                    if any(v is not None for v in cluster_permissions.values())
                    else None,
                    "query_topic_value": query_topic_value,
                    "dump_topics": dump_topics if dump else None,
                    "dump_results": dump_results if dump else None,
                    "dump_errors": dump_errors if dump else None,
                    "dump_error": dump_error,
                    "dump_coverage": dump_coverage,
                    "dump_partial": dump_partial,
                    "partial": dump_partial,
                    "topic_messages": topic_messages,
                    "topic_read_error": topic_read_error,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": error,
                    "transport_mode": transport_mode,
                }
            except _kafka_client._TlsProbeError:
                # Plaintext connect got a TLS record — close and retry with
                # TLS on the second transport_attempt. If we're already on
                # `tls_fallback`, treat as a hard failure and fall through
                # to the outer retry loop.
                if use_tls is not False and transport_use_tls is not True:
                    transport_use_tls = True
                    continue
                last_error = "plaintext read returned TLS record prelude"
                break
            except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
                from ...detect_failures import note_detection_failure

                note_detection_failure(exc, operation="kafka_legacy_detect")
                last_error = _friendly_error_from_exception(exc)
                if _is_sasl_probe_candidate(last_error):
                    fallback_record = _audit_kafka_via_sasl_fallback(
                        host=host,
                        port=port,
                        timeout=timeout,
                        username=username,
                        password=password,
                        show_topics=show_topics,
                        show_topics_limit=show_topics_limit,
                        query_topic=query_topic,
                        dump=dump,
                        max_messages=max_messages,
                        credential_source=credential_source,
                        use_tls=transport_use_tls is True,
                        tls_config=tls_config,
                        probe_write=probe_write,
                        debug_emit=debug_emit,
                    )
                    if fallback_record is not None:
                        return fallback_record
                if use_tls is None and transport_use_tls is not True and _should_retry_kafka_tls(exc):
                    transport_use_tls = True
                    continue
                break  # break transport-loop; fall through to attempts retry
        if attempt >= attempts - 1:
            break
        time.sleep(_retry_delay(attempt))

    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "is_kafka": False,
        "status": "fail",
        "auth_required": None,
        "provided_credentials": provided_credentials,
        "provided_username": username,
        "provided_password": password if provided_credentials else None,
        "provided_credentials_ok": None,
        "show_topics": show_topics,
        **({"probe_write": True} if probe_write else {}),
        "show_topics_limit": show_topics_limit,
        "query_topic": (query_topic or "").strip() or None,
        "dump": bool(dump),
        "max_messages": max_messages if dump else None,
        "topic_count": None,
        "topics": None,
        "query_topic_value": None,
        "dump_topics": None,
        "dump_results": None,
        "dump_errors": None,
        "dump_error": None,
        "topic_messages": None,
        "topic_read_error": None,
        "elapsed_ms": None,
        "error": last_error or "connection failed",
        "transport_mode": None,
    }


_KAFKA_PRODUCTION_AUDIT_HOST = _audit_kafka_host


def _kafka_lifecycle_key(ctx: Any) -> tuple[str | None, str | None, str]:
    credential = ctx.credential
    return credential.username, credential.password, str(credential.source or "provided")


def _kafka_lifecycle_detection_record(ctx: Any, state: KafkaLifecycleState) -> dict[str, Any]:
    return _run_detect_sync(_kafka_lifecycle_detection_record_detect_steps(ctx, state))


def _kafka_lifecycle_detection_record_detect_steps(ctx: Any, state: KafkaLifecycleState):
    """Detect Kafka while retaining the exact anonymous protocol session."""
    host = str(ctx.host)
    port = int(ctx.port)
    timeout = float(getattr(ctx.args, "timeout", 5.0))
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    started = time.monotonic()
    last_error: str | None = None

    def _record(*, detected: bool, status: str, auth_required: bool | None, error: str | None) -> dict[str, Any]:
        metadata = state.anonymous_metadata
        topic_map = dict(metadata.get("topic_map") or {}) if isinstance(metadata, dict) else None
        topics = sorted(topic_map) if topic_map is not None and auth_required is False else None
        return {
            "timestamp": utc_now_iso(),
            "host": host,
            "port": port,
            "is_kafka": detected,
            "status": status,
            "auth_required": auth_required,
            "provided_credentials": False,
            "provided_username": None,
            "provided_password": None,
            "provided_credentials_ok": None,
            "defcreds_enabled": False,
            "credential_attempts": [],
            "effective_username": None,
            "show_topics": False,
            "show_topics_limit": None,
            "query_topic": None,
            "dump": False,
            "max_messages": None,
            "topic_count": len(topics) if topics is not None else None,
            "topics": topics,
            "topic_permissions": None,
            "cluster_permissions": None,
            "query_topic_value": None,
            "dump_topics": None,
            "dump_results": None,
            "dump_errors": None,
            "dump_error": None,
            "dump_coverage": None,
            "dump_partial": False,
            "partial": False,
            "topic_messages": None,
            "topic_read_error": None,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "error": error,
            "transport_mode": state.transport_mode,
        }

    def _sasl_required_record(*, use_tls: bool | None) -> Generator[_DetectCall, Any, dict[str, Any] | None]:
        """Confirm a listener that closes ApiVersions until SASL handshake."""
        candidate: KafkaSession | None = None
        try:
            candidate = yield _DetectCall(
                KafkaSession.open, (host, port, timeout), {"use_tls": use_tls, "tls_config": state.tls_config}
            )
            state.connections_opened += 1
            state.transport_mode = candidate.transport_mode
            state.protocol_requests += 1
            ok, correlation, _error = yield _DetectCall(
                _sasl_handshake_plain, (candidate.sock, candidate.correlation_id), {}
            )
            candidate.correlation_id = correlation
            if not ok:
                return None
            state.is_kafka = True
            state.auth_required = True
            state.sasl_first = True
            record = _record(detected=True, status="auth_required", auth_required=True, error=None)
            record["auth_flow"] = "sasl_fallback"
            return record
        except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
            from ...detect_failures import note_detection_failure

            note_detection_failure(exc, operation="kafka_sasl_required_probe")
            return None
        finally:
            if candidate is not None:
                candidate.close()

    for attempt in range(attempts):
        transport_use_tls = state.requested_use_tls
        for _transport_attempt in range(2):
            session: KafkaSession | None = None
            try:
                session = yield _DetectCall(
                    KafkaSession.open,
                    (host, port, timeout),
                    {"use_tls": transport_use_tls, "tls_config": state.tls_config},
                )
                state.connections_opened += 1
                state.transport_mode = session.transport_mode
                state.protocol_requests += 1
                api_probe = yield _DetectCall(session.detect, (), {})
                if not api_probe.ok:
                    session.close()
                    api_error = api_probe.error or ""
                    if _is_sasl_probe_candidate(api_error):
                        sasl_record = yield from _sasl_required_record(use_tls=state.transport_mode == "tls")
                        if sasl_record is not None:
                            return sasl_record
                    state.is_kafka = False
                    error = api_error or (
                        f"ApiVersions failed ({_kafka_error_name(int(api_probe.error_code))})"
                        if api_probe.error_code is not None
                        else "service is not kafka"
                    )
                    return _record(detected=False, status="fail", auth_required=None, error=error)
                # ApiVersions advertises handshake support on both plaintext
                # and SASL listeners; it does not by itself prove auth. Ask
                # for mechanisms before Metadata can close a SASL connection.
                sasl_required: bool | None = None
                state.anonymous_configuration_session = None
                state.anonymous_configuration_endpoint = None
                if 17 in api_probe.versions and hasattr(session, "probe_sasl"):
                    state.protocol_requests += 1
                    try:
                        sasl_required = yield _DetectCall(session.probe_sasl, (), {})
                    except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
                        from ...detect_failures import note_detection_failure

                        note_detection_failure(exc, operation="kafka_sasl_probe")
                        # A compatible gateway may advertise the API but close
                        # on handshake. Restore the original Metadata path on
                        # a fresh session; never discard the ApiVersions proof.
                        session.close()
                        try:
                            session = yield _DetectCall(
                                KafkaSession.open,
                                (host, port, timeout),
                                {"use_tls": state.transport_mode == "tls", "tls_config": state.tls_config},
                            )
                        except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
                            note_detection_failure(exc, operation="kafka_metadata_reconnect")
                            state.is_kafka = True
                            state.auth_required = None
                            return _record(
                                detected=True,
                                status="unknown_auth",
                                auth_required=None,
                                error=_friendly_error_from_exception(exc),
                            )
                        state.connections_opened += 1
                        session.api_versions = dict(api_probe.versions)
                        sasl_required = None
                    if sasl_required is True:
                        state.is_kafka = True
                        state.auth_required = True
                        state.sasl_first = True
                        session.close()
                        record = _record(detected=True, status="auth_required", auth_required=True, error=None)
                        record["auth_flow"] = "sasl_handshake"
                        return record
                state.protocol_requests += 1
                metadata, metadata_error = yield _DetectCall(session.fetch_metadata, (), {"topics": None})
                state.is_kafka = True
                state.anonymous_metadata = dict(metadata) if metadata is not None else None
                if metadata is not None:
                    auth_required: bool | None = bool(metadata.get("auth_required"))
                elif _is_probable_auth_error(metadata_error):
                    auth_required = True
                else:
                    auth_required = None
                state.auth_required = auth_required
                if state.anonymous_session is not None:
                    state.anonymous_session.close()
                state.anonymous_session = session
                if sasl_required is False and metadata is not None and auth_required is True and not session.closed:
                    state.anonymous_configuration_session = session
                    state.anonymous_configuration_endpoint = (host, port)
                status = (
                    "open_no_auth" if auth_required is False else "auth_required" if auth_required else "unknown_auth"
                )
                return _record(detected=True, status=status, auth_required=auth_required, error=metadata_error)
            except _kafka_client._TlsProbeError:
                if session is not None:
                    session.close()
                if state.requested_use_tls is not False and transport_use_tls is not True:
                    transport_use_tls = True
                    continue
                last_error = "plaintext read returned TLS record prelude"
                break
            except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
                from ...detect_failures import note_detection_failure

                note_detection_failure(exc, operation="kafka_native_detect")
                if session is not None:
                    session.close()
                last_error = _friendly_error_from_exception(exc)
                if _is_sasl_probe_candidate(last_error):
                    sasl_record = yield from _sasl_required_record(use_tls=state.transport_mode == "tls")
                    if sasl_record is not None:
                        return sasl_record
                if state.requested_use_tls is None and transport_use_tls is not True and _should_retry_kafka_tls(exc):
                    transport_use_tls = True
                    continue
                break
        if attempt < attempts - 1:
            state.transport_retries += 1
            yield _DetectCall(time.sleep, (_retry_delay(attempt),), {})
    state.is_kafka = False
    return _record(detected=False, status="fail", auth_required=None, error=last_error or "connection failed")


def detect_kafka(ctx: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    return _run_detect_sync(_detect_kafka_detect_steps(ctx, options))


def _detect_kafka_detect_steps(ctx: Any, options: Mapping[str, Any]):
    """Run Kafka classification once with an anonymous protocol exchange."""
    state = ctx.lifecycle_state
    if not isinstance(state, KafkaLifecycleState):
        raise TypeError("kafka lifecycle state is unavailable")
    production_helpers = all(
        (
            _KAFKA_PRODUCTION_OVERRIDES.get(name) is value
            for name, value in {
                "_send_kafka_request": _send_kafka_request,
                "_probe_apiversions": _probe_apiversions,
                "_fetch_metadata": _fetch_metadata,
                "_parse_list_offsets_response": _parse_list_offsets_response,
                "_parse_fetch_response": _parse_fetch_response,
                "_sasl_handshake_plain": _sasl_handshake_plain,
                "_sasl_authenticate_plain": _sasl_authenticate_plain,
                "_read_topic_messages": _read_topic_messages,
            }.items()
        )
    )
    if _audit_kafka_host is _KAFKA_PRODUCTION_AUDIT_HOST and production_helpers:
        record = yield _DetectCall(_kafka_lifecycle_detection_record, (ctx, state), {})
    else:
        from ...detect_failures import mark_detection_failure_incomplete

        mark_detection_failure_incomplete("custom_kafka_host_stage")
        record = yield _DetectCall(
            _audit_kafka_host,
            (
                str(ctx.host),
                int(ctx.port),
                float(getattr(ctx.args, "timeout", 5.0)),
                int(getattr(ctx.args, "retries", 0) or 0),
                None,
                None,
                False,
                None,
                False,
                int(options["max_messages"] or 10),
            ),
            {
                "show_topics_limit": None,
                "probe_write": False,
                "debug_emit": ctx.debug_emit if bool(getattr(ctx.args, "debug", False)) else None,
                "lifecycle_state": state,
                "use_tls": state.requested_use_tls,
                "tls_config": state.tls_config,
            },
        )
    state.is_kafka = bool(record.get("is_kafka"))
    state.auth_required = record.get("auth_required") if isinstance(record.get("auth_required"), bool) else None
    transport = record.get("transport_mode")
    if isinstance(transport, str) and transport:
        state.transport_mode = transport
    state.sasl_first = str(record.get("auth_flow") or "") == "sasl_fallback"
    return record


def authenticate_kafka(ctx: Any, detect_record: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    """Try one SASL credential without repeating Kafka classification."""

    state = ctx.lifecycle_state
    if not isinstance(state, KafkaLifecycleState):
        raise TypeError("kafka lifecycle state is unavailable")
    payload = dict(detect_record.to_dict() if hasattr(detect_record, "to_dict") else detect_record)
    credential = ctx.credential
    if credential.username is None and credential.password is None:
        return payload

    username = credential.username or ""
    password = credential.password or ""
    retained_session: KafkaSession | None = None
    synchronized_metadata_denial = False
    if _authenticate_and_fetch_metadata is _KAFKA_PRODUCTION_AUTH_FETCH:
        attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
        error = None
        metadata = None
        transport_mode = state.transport_mode or "plaintext"
        ok: bool | None = None
        for attempt in range(attempts):
            candidate: KafkaSession | None = None
            try:
                candidate = KafkaSession.open(
                    str(ctx.host),
                    int(ctx.port),
                    float(getattr(ctx.args, "timeout", 5.0)),
                    username=username,
                    password=password,
                    use_tls=(state.transport_mode == "tls") or None,
                    tls_config=state.tls_config,
                )
                state.connections_opened += 1
                transport_mode = candidate.transport_mode
                state.protocol_requests += 1
                ok, error = candidate.bootstrap(known_kafka=True, sasl_first=state.sasl_first)
                if ok is True:
                    state.protocol_requests += 1
                    try:
                        metadata, metadata_error = candidate.fetch_metadata(topics=None)
                        synchronized_metadata_denial = (
                            isinstance(metadata, dict) and metadata.get("auth_required") is True
                        )
                        if metadata is None or bool(metadata.get("auth_required")):
                            error = metadata_error or "metadata access denied after authentication"
                            metadata = None
                    except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
                        metadata = None
                        error = _friendly_error_from_exception(exc)
                        detail = str(exc)
                        if detail and detail not in error:
                            error = f"{error}: {detail}"
                if ok is True:
                    retained_session = candidate
                    break
                candidate.close()
                # Authentication failures are deterministic; an unavailable
                # authentication response remains unknown.
                break
            except (TimeoutError, ConnectionError, OSError) as exc:
                if candidate is not None:
                    candidate.close()
                error = _friendly_error_from_exception(exc)
                if attempt < attempts - 1:
                    state.transport_retries += 1
                    time.sleep(_retry_delay(attempt))
            except ValueError as exc:
                if candidate is not None:
                    candidate.close()
                error = _friendly_error_from_exception(exc)
                break
    else:
        ok, metadata, error, transport_mode = _authenticate_and_fetch_metadata(
            str(ctx.host),
            int(ctx.port),
            float(getattr(ctx.args, "timeout", 5.0)),
            username,
            password,
            use_tls=(state.transport_mode == "tls") or None,
            tls_config=state.tls_config,
            known_kafka=True,
            sasl_first=state.sasl_first,
        )
    topic_lifecycle = None
    if ok is True and bool(options.get("probe_topic", getattr(ctx.args, "probe_topic", False))):
        try:
            topic_lifecycle = probe_topic_lifecycle(
                str(ctx.host),
                int(ctx.port),
                float(getattr(ctx.args, "timeout", 5.0)),
                username=username,
                password=password,
                existing_session=retained_session,
                use_tls=(transport_mode == "tls") or None,
                tls_config=state.tls_config,
                sasl_first=state.sasl_first,
                debug_emit=getattr(ctx, "debug_emit", None) if bool(getattr(ctx.args, "debug", False)) else None,
            )
        except BaseException:
            if retained_session is not None:
                retained_session.close()
            raise
    key = _kafka_lifecycle_key(ctx)
    # A later observation for this exact actor replaces its earlier catalogue;
    # other actors and the independent anonymous observation are untouched.
    state.credential_metadata.pop(key, None)
    if state.authenticated_session_key == key:
        previous_session = state.authenticated_session
        state.authenticated_session = None
        state.authenticated_session_key = None
        if previous_session is not None:
            previous_session.close()
    if ok and metadata is not None:
        state.credential_metadata[key] = dict(metadata)
    retain_for_selected_configuration = (
        ok is True
        and synchronized_metadata_denial
        and bool(getattr(ctx.args, "discover", False))
        and bool(options.get("query_topic"))
    )
    if ok and (metadata is not None or retain_for_selected_configuration):
        if retained_session is not None and not getattr(retained_session, "closed", False):
            if state.authenticated_session is None:
                state.authenticated_session = retained_session
                state.authenticated_session_key = key
            else:
                retained_session.close()
    elif retained_session is not None:
        retained_session.close()
    anonymous_open = state.auth_required is False or str(payload.get("status") or "") == "open_no_auth"
    is_default = credential.source == "default"
    if ok:
        status = "weak_default_creds" if is_default else "valid_credentials"
    elif anonymous_open and ok is False:
        status = "invalid_credentials_anonymous"
    elif anonymous_open:
        status = "open_no_auth"
    else:
        status = "auth_required"

    topic_map = dict(metadata.get("topic_map") or {}) if isinstance(metadata, dict) else None
    topic_names = sorted(topic_map) if isinstance(topic_map, dict) else None
    debug_emit = getattr(ctx, "debug_emit", None)
    if bool(getattr(ctx.args, "debug", False)) and callable(debug_emit):
        reason = str(error or "-")
        if password:
            for secret in {
                password,
                json.dumps(password, ensure_ascii=True)[1:-1],
                json.dumps(password, ensure_ascii=False)[1:-1],
            }:
                reason = reason.replace(secret, "<redacted>")
        verdict = "valid" if ok is True else "invalid" if ok is False else "inconclusive"
        displayed_reason = reason if ok is True else reason[:512]
        debug_emit(
            f"{ctx.host}:{ctx.port} kafka auth mechanism=PLAIN transport={transport_mode or state.transport_mode} "
            f"username={json.dumps(username[:128], ensure_ascii=True)} verdict={verdict} "
            f"error={json.dumps(displayed_reason, ensure_ascii=True)}"
        )
    payload.update(
        {
            "timestamp": utc_now_iso(),
            "is_kafka": True,
            "status": status,
            "auth_required": state.auth_required,
            "provided_credentials": credential.source != "default",
            "provided_username": credential.username,
            "provided_password": credential.password if credential.source != "default" else None,
            # The verifier result belongs to this pair, including defaults.
            # Keeping None here erases explicit SASL rejections when the shared
            # runtime builds attempted_credentials for the sweep renderer.
            "provided_credentials_ok": ok,
            **({"topic_lifecycle": topic_lifecycle} if topic_lifecycle is not None else {}),
            "defcreds_enabled": credential.source == "default",
            "credential_attempts": [
                {
                    "username": credential.username,
                    "password": credential.password,
                    "default": bool(is_default),
                    "ok": ok,
                    "error": None if ok else error,
                }
            ],
            "effective_username": username if ok else None,
            # The supplied actor owns this catalogue; the detect payload may
            # contain an independently readable anonymous catalogue.
            "topic_count": len(topic_names) if topic_names is not None else None,
            "topics": topic_names,
            **(
                {
                    "credential_capabilities": {
                        "topic_count": len(topic_names) if topic_names is not None else None,
                        **({"topic_lifecycle": topic_lifecycle} if topic_lifecycle is not None else {}),
                    }
                }
                if ok is True
                else {}
            ),
            "transport_mode": transport_mode or state.transport_mode,
            # SASL success survives a subsequent metadata failure, and so
            # does that failure's full diagnostic.
            "error": error
            if ok is True
            else None
            if status == "invalid_credentials_anonymous"
            else error or "authentication failed",
        }
    )
    return payload


def _spool_kafka_dump_details(record: Mapping[str, Any]) -> str:
    """Write explicit broker message output without building a giant line list."""
    stream = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="", prefix="redposture-kafka-dump-", suffix=".txt", delete=False
    )
    try:
        prefix = _nxc_prefix(dict(record))
        results = record.get("dump_results")
        errors = record.get("dump_errors")
        coverage = record.get("dump_coverage")
        entries = coverage.get("topics") if isinstance(coverage, Mapping) else None
        statuses = (
            {str(item.get("topic")): str(item.get("status")) for item in entries if isinstance(item, Mapping)}
            if isinstance(entries, list)
            else {}
        )
        for topic in record.get("dump_topics") or ():
            status = statuses.get(str(topic))
            stream.write(f"{prefix} [*] Topic {topic}" + (f" (coverage:{status})" if status else "") + "\n")
            messages = results.get(topic) if isinstance(results, Mapping) else None
            count = 0
            if isinstance(messages, list):
                for message in messages:
                    stream.write(f"{prefix} ")
                    if isinstance(message, DiskBackedText):
                        for chunk in message.iter_text_chunks():
                            stream.write(chunk)
                    else:
                        stream.write(str(message))
                    stream.write("\n")
                    count += 1
            error = errors.get(topic) if isinstance(errors, Mapping) else None
            if error:
                stream.write(f"{prefix} {'[!]' if count else '[-]'} {error}\n")
            elif not count:
                stream.write(f"{prefix} <no messages>\n")
        stream.flush()
        return stream.name
    except BaseException:
        import os

        os.unlink(stream.name)
        raise
    finally:
        stream.close()


def _scan_broker_message(collector: DiscoveryCollector, topic: str, partition: int, offset: int, value: Any) -> None:
    """Scan the broker value without the human-readable pN@offset prefix."""
    source = f"topic.{topic}.partition.{partition}.offset.{offset}"
    if isinstance(value, SpoolBytes):
        with value.reader() as stream:
            collector._scan_retained_payload(source, stream)
    elif isinstance(value, bytes):
        with io.BytesIO(value) as memory_stream:
            collector._scan_retained_payload(source, memory_stream)
    elif isinstance(value, DiskBackedText):
        collector.scan_disk_text(source, value)
    elif isinstance(value, str):
        if value.lstrip().startswith(("{", "[")):
            collector.scan_json_chunks(source, (value.encode("utf-8"),))
        else:
            collector.add(source, value, charge=False)


def collect_kafka_configuration_only(ctx: Any, record: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    """Read only an explicit topic on an independently proven non-SASL session."""
    from .config_discovery import discover_configurations

    payload = dict(record.to_dict() if hasattr(record, "to_dict") else record)
    state = ctx.lifecycle_state
    collector = DiscoveryCollector("kafka", ctx, payload)
    ready = (
        isinstance(state, KafkaLifecycleState)
        and state.anonymous_configuration_session is not None
        and state.anonymous_configuration_session is state.anonymous_session
        and not state.anonymous_configuration_session.closed
        and state.anonymous_configuration_session.identity == (None, None)
        and state.anonymous_configuration_endpoint == (str(ctx.host), int(ctx.port))
    )
    configuration = discover_configurations(
        collector,
        session=state.anonymous_session if ready else None,
        metadata=None,
        host=str(ctx.host),
        port=int(ctx.port),
        topics=[str(options["query_topic"])],
        selected_topic=True,
        identity=(None, None),
    )
    payload["config_discovery"] = configuration
    payload["content_discovery"] = collector.result()
    if configuration.get("cancelled"):
        payload.update(
            partial=True, cancelled=True, cancelled_phase="configuration_discovery", operational_failure=True
        )
    return payload


def collect_kafka_data(ctx: Any, record: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    """Execute requested Kafka inventory/actions once for the selected identity."""

    from ...scheduler import NestedSchedulerCancelled

    state = ctx.lifecycle_state
    if not isinstance(state, KafkaLifecycleState):
        raise TypeError("kafka lifecycle state is unavailable")
    payload = dict(record.to_dict() if hasattr(record, "to_dict") else record)
    credential = ctx.credential
    status = str(payload.get("status") or "")
    use_authenticated = status in {"valid_credentials", "weak_default_creds"}
    metadata = (
        state.credential_metadata.get(_kafka_lifecycle_key(ctx)) if use_authenticated else state.anonymous_metadata
    )

    topic_map = dict(metadata.get("topic_map") or {}) if isinstance(metadata, dict) else {}
    topic_names = sorted(topic_map)
    query_topic_name = str(options.get("query_topic") or "").strip()
    show_topics = bool(options["show_topics"])
    dump = bool(options["dump"])
    target_started = getattr(ctx, "discovery_started_at", None)
    discover_deadline = (
        (target_started if target_started is not None else time.monotonic())
        + float(getattr(ctx.args, "discover_time", None) or DEFAULT_DISCOVER_TIME)
        if bool(getattr(ctx.args, "discover", False))
        else None
    )
    max_messages = int(options["max_messages"]) if options["max_messages"] is not None else None
    collector = DiscoveryCollector("kafka", ctx, payload) if discover_deadline is not None and dump else None
    if collector is not None:
        collector.declare_sources("broker_topic_metadata", "broker_message_walks")
        with collector.source_attempt(
            "kafka.broker_topic_metadata", scope="selected_identity_cached_metadata", content=False
        ) as evidence:
            if metadata is not None:
                evidence.accept()
    manifest = collector.source_manifest if collector is not None else None
    show_topics_limit = options.get("show_topics_limit")
    probe_write = bool(options["probe_write"])
    write_payload = options.get("write_payload")
    username = credential.username if use_authenticated else None
    password = credential.password if use_authenticated else None
    transport_mode = str(payload.get("transport_mode") or state.transport_mode or "plaintext")
    selected_session = (
        state.authenticated_session
        if use_authenticated and state.authenticated_session_key == _kafka_lifecycle_key(ctx)
        else state.anonymous_session
        if not use_authenticated
        else None
    )
    if selected_session is not None:
        state.sessions_reused += 1

    if not use_authenticated and state.auth_required is False and options.get("probe_topic"):
        payload["topic_lifecycle"] = probe_topic_lifecycle(
            str(ctx.host),
            int(ctx.port),
            float(getattr(ctx.args, "timeout", 5.0)),
            username=None,
            password=None,
            existing_session=selected_session,
            use_tls=(transport_mode == "tls") or None,
            tls_config=state.tls_config,
            sasl_first=state.sasl_first,
            debug_emit=getattr(ctx, "debug_emit", None) if bool(getattr(ctx.args, "debug", False)) else None,
        )

    query_topic_value: str | None = None
    if query_topic_name:
        if query_topic_name in topic_map:
            query_topic_value = f"{query_topic_name} (partitions:{int(topic_map[query_topic_name])})"
        elif metadata is not None:
            query_topic_value = f"{query_topic_name}:<not found>"
        else:
            query_topic_value = f"{query_topic_name}:<not available>"

    dump_topics: list[str] = []
    dump_results: dict[str, list[str] | None] = {}
    dump_errors: dict[str, str] = {}
    dump_error: str | None = None
    configuration: dict[str, Any] | None = None
    data_cancelled = False
    if dump:
        if metadata is None:
            dump_error = "topic metadata unavailable"
        elif query_topic_name:
            if query_topic_name in topic_map:
                dump_topics = [query_topic_name]
            else:
                dump_error = "topic not found"
        else:
            dump_topics = topic_names
        if collector is not None:
            from .config_discovery import discover_configurations

            configuration = discover_configurations(
                collector,
                session=selected_session,
                metadata=metadata,
                host=str(ctx.host),
                port=int(ctx.port),
                topics=[query_topic_name] if query_topic_name else dump_topics,
                selected_topic=bool(query_topic_name),
                identity=(username, password),
            )
            data_cancelled = bool(configuration.get("cancelled"))
            if selected_session is not None and selected_session.closed:
                selected_session = None
        if dump_topics and not data_cancelled:
            discovery_kwargs: dict[str, Any] = {}
            if discover_deadline is not None:
                discovery_kwargs["deadline"] = discover_deadline
                discovery_kwargs["max_bytes"] = 2**63 - 1
                if collector is not None:
                    discovery_kwargs["on_message"] = lambda topic, part, offset, value: _scan_broker_message(
                        collector, topic, part, offset, value
                    )
            if collector is not None:
                assert manifest is not None
                for _topic in dump_topics:
                    manifest.request("kafka.broker_message_walks", scope="selected_topic_high_watermark_walks")
            with (
                collector.source_guard(manifest, "kafka.broker_message_walks")
                if collector is not None and manifest is not None
                else nullcontext()
            ):
                try:
                    dump_results, dump_errors = _read_dump_topics(
                        host=str(ctx.host),
                        port=int(ctx.port),
                        timeout=float(getattr(ctx.args, "timeout", 5.0)),
                        topics=dump_topics,
                        max_messages=max_messages,
                        username=username,
                        password=password,
                        use_tls=(transport_mode == "tls") or None,
                        tls_config=state.tls_config,
                        known_kafka=True,
                        bootstrap_metadata=metadata,
                        sasl_first=state.sasl_first,
                        existing_session=selected_session,
                        leader_pool=state.leader_pool,
                        **discovery_kwargs,
                    )
                except NestedSchedulerCancelled as exc:
                    if collector is None:
                        raise
                    data_cancelled = True
                    collector.partial("broker_message_walks", "cancelled")
                    dump_errors = {topic: str(exc).strip() or "cancelled" for topic in dump_topics}

    topic_messages: list[str] | None = None
    topic_read_error: str | None = None
    if dump and query_topic_name:
        topic_messages = dump_results.get(query_topic_name)
        topic_read_error = dump_errors.get(query_topic_name) or dump_error
    if collector is not None:
        assert manifest is not None
        for topic in dump_topics:
            complete = topic not in dump_errors and topic in dump_results and dump_results[topic] is not None
            if complete and max_messages is not None and len(dump_results[topic] or []) >= max_messages:
                collector.mark_accessible_source()
                collector.partial(f"topic.{topic}", "message_limit_reached")
                complete = False
            if complete:
                collector.mark_accessible_source()
                manifest.read("kafka.broker_message_walks")
            manifest.finish(
                "kafka.broker_message_walks",
                complete=complete,
                denied="AUTHORIZATION_FAILED" in str(dump_errors.get(topic, "")).upper(),
            )
        for topic, read_error in dump_errors.items():
            reason = "access_denied" if "AUTHORIZATION_FAILED" in read_error.upper() else read_error
            collector.partial(f"topic.{topic}", reason)
        if dump_error:
            collector.partial("broker", dump_error)
    dump_coverage = _build_dump_coverage(dump_topics, dump_results, dump_errors, dump_error) if dump else None
    dump_partial = bool(dump_coverage and not dump_coverage["complete"])

    topic_permissions, cluster_permissions = (
        ({}, {})
        if data_cancelled
        else _probe_kafka_acl_state(
            host=str(ctx.host),
            port=int(ctx.port),
            timeout=float(getattr(ctx.args, "timeout", 5.0)),
            topic_names=topic_names,
            query_topic_name=query_topic_name,
            show_topics=show_topics,
            dump=dump,
            provided_credentials_ok=True if use_authenticated else None,
            auth_required=state.auth_required,
            username=username,
            password=password,
            transport_mode=transport_mode,
            show_topics_limit=show_topics_limit if isinstance(show_topics_limit, int) else None,
            probe_write=probe_write,
            debug_emit=ctx.debug_emit if bool(getattr(ctx.args, "debug", False)) else None,
            known_kafka=True,
            tls_config=state.tls_config,
            existing_session=selected_session,
            metadata=metadata,
            leader_pool=state.leader_pool,
        )
    )

    write_result: dict[str, Any] | None = None
    if isinstance(write_payload, bytes) and not data_cancelled:
        if use_authenticated or status == "open_no_auth":
            write_result = _kafka_client.produce_kafka_message(
                str(ctx.host),
                int(ctx.port),
                float(getattr(ctx.args, "timeout", 5.0)),
                query_topic_name,
                write_payload,
                key=options.get("write_key"),
                metadata=metadata,
                username=username,
                password=password,
                use_tls=(transport_mode == "tls") or None,
                tls_config=state.tls_config,
                sasl_first=state.sasl_first,
                existing_session=selected_session,
                leader_pool=state.leader_pool,
            )
        else:
            write_result = {"status": "unavailable", "reason": "authenticated access not verified"}

    errors: list[str] = []
    for item in (payload.get("error"),):
        clean = str(item or "").strip()
        if clean and clean not in errors:
            errors.append(clean)
    for item in (dump_error, *dump_errors.values()):
        clean = str(item or "").strip()
        budget_parts = clean.removeprefix("partial partition failures: ").split("; ")
        expected_budget_stop = bool(clean) and all(
            re.fullmatch(r"(?:p\d+: )?(?:discover_time|byte_budget)", part) for part in budget_parts
        )
        if clean and clean not in errors and not (discover_deadline is not None and expected_budget_stop):
            errors.append(clean)
    payload.update(
        {
            "timestamp": utc_now_iso(),
            "show_topics": show_topics,
            **({"probe_write": True} if probe_write else {}),
            "show_topics_limit": show_topics_limit,
            "query_topic": query_topic_name or None,
            "dump": dump,
            "max_messages": max_messages if dump else None,
            "max_messages_explicit": bool(options["max_messages_explicit"]),
            "topic_count": len(topic_names) if metadata is not None else payload.get("topic_count"),
            "topics": topic_names if metadata is not None else payload.get("topics"),
            "topic_permissions": topic_permissions or None,
            "cluster_permissions": (
                cluster_permissions if any(value is not None for value in cluster_permissions.values()) else None
            ),
            "query_topic_value": query_topic_value,
            "dump_topics": dump_topics if dump else None,
            "dump_results": dump_results if dump else None,
            "dump_errors": dump_errors if dump else None,
            "dump_error": dump_error,
            "dump_coverage": dump_coverage,
            "dump_partial": dump_partial,
            "partial": bool(payload.get("partial")) or dump_partial,
            "topic_messages": topic_messages,
            "topic_read_error": topic_read_error,
            "write_result": write_result,
            "error": "; ".join(errors) if errors else None,
        }
    )
    if collector is not None:
        payload["config_discovery"] = configuration
        payload["content_discovery"] = collector.result()
        if data_cancelled:
            payload.update(
                partial=True, cancelled=True, cancelled_phase="configuration_discovery", operational_failure=True
            )
    return payload


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{'KAFKA':<8}\t{host}\t{port}\t"


def _cluster_permission_markers(record: dict[str, Any]) -> list[str]:
    """Only the real lifecycle supplies these booleans, never dry-run ACLs."""
    perms = record.get("topic_lifecycle")
    if not isinstance(perms, dict):
        return []
    markers: list[str] = []
    for key in ("create", "delete"):
        value = perms.get(key)
        text = str(value) if type(value) is bool else "unknown"
        markers.append(f"(Topic {key}:{text})")
    return markers


def _with_optional_topics(record: dict[str, Any], message: str) -> str:
    parts = [message, f"(Topics:{format_count_value(record.get('topic_count'))})"]
    parts.extend(_cluster_permission_markers(record))
    return " ".join(parts)


def _max_messages_is_explicit(record: dict[str, Any]) -> bool:
    # See `_call_audit_kafka_host_with_stage_debug` — the runner injects a
    # boolean derived from whether the user actually set --max-messages or
    # --dump N. When absent (legacy/test payloads) fall back to False so old
    # tests stay green.
    return bool(record.get("max_messages_explicit"))


def _tls_suffix(record: dict[str, Any]) -> str:
    # Kafka: annotate the *detect* line only with `(tls:True|False)`. On the
    # credential/status line the transport is already implied by the detect
    # line above it, so duplicating the marker just adds noise. Emit both
    # boolean forms (not just tls:True) so the reader can see at a glance
    # that plaintext was confirmed rather than "TLS status unknown".
    mode = record.get("transport_mode")
    if mode == "tls":
        return " (tls:True)"
    if mode == "plaintext":
        return " (tls:False)"
    return ""


def _attempted_credentials_suffix(record: dict[str, Any]) -> str:
    return format_credential_attempts_suffix(
        record,
        field="attempted_credentials",
        min_attempts=2,
        default_username="user",
    )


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
                "host": record.get("host"),
                "port": record.get("port"),
                "service": "kafka",
                "detected": bool(record.get("is_kafka")),
                "auth_required": auth_required_value,
            },
            ensure_ascii=False,
        )
    return f"{_nxc_prefix(record)} [*] Kafka Broker (auth required:{auth_required_text}){_tls_suffix(record)}"


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)

    status = str(record.get("status") or "fail")
    prefix = _nxc_prefix(record)
    err = _clip(str(record.get("error") or "-"), 72)
    credential_attempts = record.get("attempted_credentials")
    if (
        isinstance(credential_attempts, list)
        and credential_attempts
        and status
        in {
            "auth_required",
            "invalid_credentials_anonymous",
            "valid_credentials",
            "weak_default_creds",
        }
    ):
        return ""

    if status == "open_no_auth":
        return ""

    if status == "invalid_credentials_anonymous":
        username = str(record.get("provided_username") or "user").strip() or "user"
        provided_password = record.get("provided_password")
        password_text = "<empty>" if provided_password == "" else str(provided_password or "")
        return f"{prefix} [-] {username}:{password_text}"

    if status == "valid_credentials":
        username = str(record.get("provided_username") or "user").strip() or "user"
        provided_password = record.get("provided_password")
        password_text = "<empty>" if provided_password == "" else str(provided_password or "")
        return _with_optional_topics(record, f"{prefix} [+] {username}:{password_text}")

    if status == "weak_default_creds":
        username = str(record.get("provided_username") or "user").strip() or "user"
        provided_password = record.get("provided_password")
        password_text = "<empty>" if provided_password == "" else str(provided_password or "")
        return _with_optional_topics(record, f"{prefix} [+] {username}:{password_text}")

    if status == "auth_required":
        attempts_suffix = _attempted_credentials_suffix(record)
        if attempts_suffix:
            return f"{prefix} [-] authentication required {attempts_suffix}"
        if record.get("provided_credentials") and record.get("provided_credentials_ok") is False:
            username = str(record.get("provided_username") or "user").strip() or "user"
            provided_password = record.get("provided_password")
            password_text = "<empty>" if provided_password == "" else str(provided_password or "")
            return f"{prefix} [-] {username}:{password_text}"
        return ""

    if status == "unknown_auth":
        line = f"{prefix} [!] auth status unknown"
        if err != "-":
            return f"{line} err={err}"
        return line

    line = f"{prefix} [!] connection failed"
    if err != "-":
        return f"{line} err={err}"
    return line


def _format_credential_attempts_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format != "txt":
        return []
    attempts = record.get("attempted_credentials")
    if not isinstance(attempts, list) or not attempts:
        return []
    prefix = _nxc_prefix(record)
    success_statuses = {"valid_credentials", "weak_default_creds"}
    lines: list[str] = []
    inconclusive = 0
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        status = str(attempt.get("status") or "")
        if status not in success_statuses and attempt.get("provided_credentials_ok") is not False:
            inconclusive += 1
            continue
        username = str(attempt.get("username") or "user")
        password = attempt.get("password")
        if password is None:
            password_text = "<no-password>"
        elif password == "":
            password_text = "<empty>"
        else:
            password_text = str(password)
        marker = "[+]" if status in success_statuses else "[-]"
        line = f"{prefix} {marker} {username}:{password_text}"
        capabilities = attempt.get("credential_capabilities")
        if not isinstance(capabilities, dict):
            capabilities = attempt
        if status in success_statuses:
            line = _with_optional_topics(capabilities, line)
        lines.append(line)
        if status in success_statuses:
            lines.extend(_topic_cleanup_warning(capabilities, prefix))
    if inconclusive:
        lines.append(f"{prefix} [*] {inconclusive} credential check(s) inconclusive; see --debug/JSON")
    return lines


_KAFKA_DEBUG_DIAG_SUFFIX_RE = re.compile(r"\s*\(topic=.*\)$")


def _topic_cleanup_warning(record: dict[str, Any], prefix: str) -> list[str]:
    probe = record.get("topic_lifecycle")
    if isinstance(probe, dict) and probe.get("cleanup_complete") is False:
        return [f"{prefix} [!] Temporary topic cleanup unverified: {probe.get('topic')}; see --debug/JSON"]
    return []


def _strip_debug_context(text: str, *, debug: bool) -> str:
    # Fetch errors from the client carry rich diagnostic context in a
    # trailing `(topic=..., partition=..., high_watermark=..., ...)` block
    # (see `_parse_fetch_response` in `redposture_core/clients/kafka.py`).
    # That's invaluable in `--debug` mode but noisy in the default one-line
    # summary. When debug is off, chop off the diagnostic tail so the user
    # sees just `[-] Fetch failed: TOPIC_AUTHORIZATION_FAILED`.
    if debug:
        return text
    return _KAFKA_DEBUG_DIAG_SUFFIX_RE.sub("", text)


def _format_topics_detail_records(record: dict[str, Any], output_format: str, *, debug: bool = False) -> list[str]:
    show_topics = bool(record.get("show_topics"))
    probe_write = bool(record.get("probe_write"))
    query_topic = str(record.get("query_topic") or "").strip()
    query_topic_value = record.get("query_topic_value")
    dump = bool(record.get("dump")) and not record.get("_kafka_dump_streamed")
    max_messages = int(record.get("max_messages") or 0)
    topic_messages_raw = record.get("topic_messages")
    topic_messages: list[str] = (
        [str(item) for item in topic_messages_raw]
        if isinstance(topic_messages_raw, list) and not record.get("_kafka_dump_streamed")
        else []
    )
    topic_read_error = str(record.get("topic_read_error") or "").strip()
    write_result = record.get("write_result")

    topics = record.get("topics")
    topic_names: list[str] = []
    if isinstance(topics, list):
        topic_names = sorted(str(item) for item in topics)
    raw_limit = record.get("show_topics_limit")
    show_topics_limit = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else None
    topic_meta = limit_metadata(topic_names, show_topics_limit)
    displayed_topic_names = limit_sequence(topic_names, show_topics_limit)

    dump_topics_raw = record.get("dump_topics")
    dump_topics: list[str] = []
    if isinstance(dump_topics_raw, list):
        dump_topics = [str(item) for item in dump_topics_raw if str(item).strip()]

    dump_results_raw = record.get("dump_results")
    dump_results: dict[str, list[str]] = {}
    if isinstance(dump_results_raw, dict):
        for topic_name, values in dump_results_raw.items():
            key = str(topic_name).strip()
            if not key:
                continue
            if isinstance(values, list) and not record.get("_kafka_dump_streamed"):
                dump_results[key] = [str(item) for item in values]
            else:
                dump_results[key] = []

    dump_errors_raw = record.get("dump_errors")
    dump_errors: dict[str, str] = {}
    if isinstance(dump_errors_raw, dict):
        for topic_name, value in dump_errors_raw.items():
            key = str(topic_name).strip()
            if not key:
                continue
            dump_errors[key] = str(value or "").strip()

    dump_error = str(record.get("dump_error") or "").strip()
    raw_dump_coverage = record.get("dump_coverage")
    dump_coverage: dict[str, Any] = raw_dump_coverage if isinstance(raw_dump_coverage, dict) else {}
    coverage_entries = dump_coverage.get("topics")
    coverage_by_topic = (
        {
            str(item.get("topic")): item
            for item in coverage_entries
            if isinstance(item, dict) and str(item.get("topic") or "").strip()
        }
        if isinstance(coverage_entries, list)
        else {}
    )
    dump_partial = bool(record.get("dump_partial") or (dump_coverage and not dump_coverage.get("complete")))

    def _topic_coverage_status(topic_name: str) -> str | None:
        entry = coverage_by_topic.get(topic_name)
        if not isinstance(entry, dict):
            return None
        value = str(entry.get("status") or "").strip()
        return value or None

    def _coverage_suffix(*, topic_name: str | None = None) -> str:
        if topic_name is not None:
            status = _topic_coverage_status(topic_name)
            return f" (coverage:{status})" if status else ""
        requested = dump_coverage.get("requested_count")
        successful = dump_coverage.get("successful_count")
        partial_count = dump_coverage.get("partial_count")
        if isinstance(requested, int) and isinstance(successful, int) and isinstance(partial_count, int):
            suffix = f" (coverage:{successful + partial_count}/{requested})"
            if dump_partial:
                suffix += " (partial:true)"
            return suffix
        return " (partial:true)" if dump_partial else ""

    # Keep compatibility with older record fields for query-topic dump.
    if query_topic:
        if query_topic not in dump_results and topic_messages:
            dump_results[query_topic] = topic_messages
        if query_topic not in dump_errors and topic_read_error:
            dump_errors[query_topic] = topic_read_error
        if query_topic not in dump_topics and (query_topic in dump_results or query_topic in dump_errors):
            dump_topics.append(query_topic)

    cleanup_lines = (
        _topic_cleanup_warning(record, _nxc_prefix(record)) if not record.get("attempted_credentials") else []
    )
    if not show_topics and not query_topic and not dump and not probe_write and not isinstance(write_result, dict):
        return cleanup_lines if output_format == "txt" else []

    if output_format == "json":
        lines: list[str] = []
        if show_topics and topic_names:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "topics_list",
                        "service": "kafka",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "topic_count": record.get("topic_count"),
                        "topics": displayed_topic_names,
                        "topics_shown": topic_meta["shown"],
                        "topics_limit": topic_meta["limit"],
                        "topics_truncated": topic_meta["truncated"],
                    },
                    ensure_ascii=False,
                )
            )
        if probe_write and not show_topics and not query_topic and not dump:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "write_probe",
                        "service": "kafka",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "topic_count": len(topic_names) if isinstance(topics, list) else None,
                        "topic_permissions": record.get("topic_permissions"),
                    },
                    ensure_ascii=False,
                )
            )
        if query_topic:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "topic_query",
                        "service": "kafka",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "topic": query_topic,
                        "value": query_topic_value,
                    },
                    ensure_ascii=False,
                )
            )
        if dump:
            if dump_topics:
                for topic_name in dump_topics:
                    topic_dump_messages = dump_results.get(topic_name, [])
                    topic_dump_error = dump_errors.get(topic_name) or None
                    lines.append(
                        json.dumps(
                            {
                                "timestamp": record.get("timestamp"),
                                "type": "topic_dump",
                                "service": "kafka",
                                "host": record.get("host"),
                                "port": record.get("port"),
                                "topic": topic_name,
                                "max_messages": max_messages,
                                "message_count": len(topic_dump_messages),
                                "messages": topic_dump_messages,
                                "error": topic_dump_error,
                                "coverage_status": _topic_coverage_status(topic_name),
                                "partial": _topic_coverage_status(topic_name) in {"partial", "failed", "not_attempted"},
                                "dump_coverage": dump_coverage or None,
                            },
                            ensure_ascii=False,
                        )
                    )
            elif dump_error:
                lines.append(
                    json.dumps(
                        {
                            "timestamp": record.get("timestamp"),
                            "type": "topic_dump",
                            "service": "kafka",
                            "host": record.get("host"),
                            "port": record.get("port"),
                            "topic": query_topic or None,
                            "max_messages": max_messages,
                            "message_count": 0,
                            "messages": [],
                            "error": dump_error,
                            "coverage_status": str(dump_coverage.get("status") or "failed"),
                            "partial": dump_partial,
                            "dump_coverage": dump_coverage or None,
                        },
                        ensure_ascii=False,
                    )
                )
        if isinstance(write_result, dict):
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "topic_write",
                        "service": "kafka",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "topic": query_topic,
                        **write_result,
                    },
                    ensure_ascii=False,
                )
            )
        return lines

    prefix = _nxc_prefix(record)
    lines = list(cleanup_lines)
    # Per-topic ACL probe results (read/write) — populated by
    # `_probe_topic_permissions_bulk`. Each entry is a dict {read: bool|None,
    # write: bool|None} where None means "inconclusive" (transient error,
    # not-leader, no auth). Renderer uses only what's present so operators
    # who didn't opt into --probe-write still get clean read-only markers.
    topic_permissions_raw = record.get("topic_permissions")
    topic_permissions: dict[str, dict[str, bool | None]] = (
        topic_permissions_raw if isinstance(topic_permissions_raw, dict) else {}
    )

    def _topic_marker_suffix(topic_name: str) -> str:
        # Shared per-topic (read/write) marker suffix. Used by both the
        # `--show-topics` list and the single-topic `--topic X` header so
        # the operator sees the same ACL info regardless of which flag
        # they chose.
        perms = topic_permissions.get(topic_name, {})
        if not isinstance(perms, dict):
            return ""
        parts: list[str] = []
        read_value = perms.get("read")
        if read_value is True:
            parts.append("(read:true)")
        elif read_value is False:
            parts.append("(read:false)")
        write_value = perms.get("write")
        if write_value is True:
            parts.append("(write:true)")
        elif write_value is False:
            parts.append("(write:false)")
        elif probe_write:
            parts.append("(write:unknown)")
        return (" " + " ".join(parts)) if parts else ""

    prefix = _nxc_prefix(record)
    lines = []
    if probe_write and not show_topics and not query_topic and not dump:
        count = len(topic_names) if isinstance(topics, list) else "unknown"
        lines.append(f"{prefix} [*] Write Probe (topics:{count})")
        if topic_names:
            for item in topic_names:
                lines.append(f"{prefix} {item}{_topic_marker_suffix(item)}")
        else:
            reason = "topic metadata unavailable" if topics is None else "no topics available"
            lines.append(f"{prefix} [!] Write probe unavailable: {reason}")
    rendered_dump_topics: set[str] = set()

    def append_topic_dump(topic_name: str) -> None:
        rendered_dump_topics.add(topic_name)
        lines.append(f"{prefix} [*] Topic {topic_name}{_coverage_suffix(topic_name=topic_name)}")
        topic_dump_messages = dump_results.get(topic_name, [])
        topic_dump_error = dump_errors.get(topic_name, "")
        if topic_dump_messages:
            for message in topic_dump_messages:
                lines.append(f"{prefix} {message}")
            if topic_dump_error:
                lines.append(f"{prefix} [!] partial: {topic_dump_error}")
        elif topic_dump_error:
            lines.append(f"{prefix} [-] {topic_dump_error}")
        else:
            lines.append(f"{prefix} <no messages>")

    if show_topics and topic_names:
        total = record.get("topic_count")
        if show_topics_limit is not None and isinstance(total, int) and total > len(displayed_topic_names):
            lines.append(f"{prefix} [*] Topics Enumeration (showing:{len(displayed_topic_names)} of {total})")
        else:
            lines.append(f"{prefix} [*] Topics Enumeration")
        if dump and not query_topic:
            dump_topics_header = f"{prefix} [*] Dump Topics"
            if _max_messages_is_explicit(record):
                dump_topics_header += f" (max:{max_messages})"
            lines.append(dump_topics_header + _coverage_suffix())
        for item in displayed_topic_names:
            lines.append(f"{prefix} {item}{_topic_marker_suffix(item)}")
            if dump and not query_topic and item in dump_topics:
                append_topic_dump(item)
    # `--topic X` (without `--dump`) prints a standalone header + partition
    # info; `--topic X --dump` folds the partition info into the Dump header
    # to avoid the previous 3-line duplicate:
    #     [*] Topic X
    #     X(partitions:N)
    #     [*] Dump Topic X (max:M)
    if query_topic and not dump:
        lines.append(f"{prefix} [*] Topic {query_topic}")
        if isinstance(query_topic_value, str):
            # ACL markers get suffixed onto the detail line so `--topic X`
            # gains parity with `--show-topics` (both show read/write).
            lines.append(f"{prefix} {query_topic_value}{_topic_marker_suffix(query_topic)}")
    if dump:
        if query_topic:
            # Extract partitions:N from query_topic_value when present so the
            # dump header carries the same info that the standalone --topic
            # header would have shown.
            partitions_suffix = ""
            if isinstance(query_topic_value, str):
                import re as _re

                match = _re.search(r"\(partitions:\d+\)", query_topic_value)
                if match:
                    partitions_suffix = f" {match.group(0)}"
            dump_header = f"{prefix} [*] Dump Topic {query_topic}{partitions_suffix}"
            if _max_messages_is_explicit(record):
                dump_header += f" (max:{max_messages})"
            dump_header += _coverage_suffix(topic_name=query_topic)
            dump_header += _topic_marker_suffix(query_topic)
            lines.append(dump_header)
            topic_dump_messages = dump_results.get(query_topic, [])
            topic_dump_error = dump_errors.get(query_topic) or dump_error
            if topic_dump_messages:
                for item in topic_dump_messages:
                    lines.append(f"{prefix} {item}")
                if topic_dump_error:
                    lines.append(f"{prefix} [!] partial: {_strip_debug_context(topic_dump_error, debug=debug)}")
            elif topic_dump_error:
                lines.append(f"{prefix} [-] {_strip_debug_context(topic_dump_error, debug=debug)}")
            else:
                lines.append(f"{prefix} <no messages>")
        else:
            dump_topics_header = f"{prefix} [*] Dump Topics"
            if _max_messages_is_explicit(record):
                dump_topics_header += f" (max:{max_messages})"
            dump_topics_header += _coverage_suffix()
            if not (show_topics and topic_names):
                lines.append(dump_topics_header)
            if dump_topics:
                for topic_name in dump_topics:
                    if topic_name not in rendered_dump_topics:
                        append_topic_dump(topic_name)
            elif dump_error:
                lines.append(f"{prefix} [-] {_strip_debug_context(dump_error, debug=debug)}")
            else:
                lines.append(f"{prefix} <no topics>")
    if isinstance(write_result, dict):
        lines.append(f"{prefix} [*] Topic Write")
        write_status = str(write_result.get("status") or "unknown")
        reason = str(write_result.get("reason") or "unknown")
        if write_status == "written":
            lines.append(
                f'{prefix} [+] Message written to "{query_topic}" '
                f"(partition:{write_result.get('partition')}) "
                f"(offset:{write_result.get('offset')}) "
                f"(bytes:{write_result.get('bytes')})"
            )
        elif write_status == "unknown":
            lines.append(f'{prefix} [!] Message write unconfirmed for "{query_topic}" (reason:{reason})')
        else:
            lines.append(f'{prefix} [-] Message not written to "{query_topic}" (reason:{reason})')
    return lines


def _render_colored_kafka_line(console: Console, line: str) -> bool:
    # First try marker-line coloring for `[*]/[+]/[-]/[!]` lead lines.
    # `partitions:N` follows the same "count of dangerous exposed resources"
    # convention as `topics:N` (both indicate access surface), so they share
    # the red highlight — makes multi-partition dumps stand out at a glance.
    #
    # Semantic booleans get the two-color treatment:
    #   * `tls:true` and per-topic `read:true` → bright_green (a *good* state
    #     for a defender inspecting an audit result: TLS confirmed, ACL
    #     enforced against reads or the auth session succeeded)
    #   * `tls:false` and per-topic ACL `false` → red (dangerous surface:
    #     plaintext broker, or the current identity really can read/write
    #     the topic)
    #   * `create:true` and `delete:true` at the cluster level → red — those
    #     are unambiguously destructive powers, so a *true* is a finding
    #     even if the audit itself succeeded.
    if render_colored_marker_line(
        console,
        line,
        tag="KAFKA",
        literals=(
            LiteralColorRule("(tls:True)", "bright_green"),
            LiteralColorRule("(tls:False)", "true_red"),
            LiteralColorRule("(tls:true)", "bright_green"),
            LiteralColorRule("(tls:false)", "true_red"),
            LiteralColorRule("(read:true)", "true_red"),
            LiteralColorRule("(read:false)", "bright_green"),
            LiteralColorRule("(write:true)", "true_red"),
            LiteralColorRule("(write:false)", "bright_green"),
            LiteralColorRule("(write:unknown)", "orange"),
            LiteralColorRule("(create:true)", "true_red"),
            LiteralColorRule("(create:false)", "bright_green"),
            LiteralColorRule("(delete:true)", "true_red"),
            LiteralColorRule("(delete:false)", "bright_green"),
            LiteralColorRule("(Topic create:True)", "true_red"),
            LiteralColorRule("(Topic create:False)", "bright_green"),
            LiteralColorRule("(Topic create:unknown)", "orange"),
            LiteralColorRule("(Topic delete:True)", "true_red"),
            LiteralColorRule("(Topic delete:False)", "bright_green"),
            LiteralColorRule("(Topic delete:unknown)", "orange"),
        ),
        counts=(
            CountColorRule("topics", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("Topics", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("partitions", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
        regexes=(RegexColorRule(r"\d+ credential check\(s\) inconclusive", "orange"),),
        extra_spans=lambda marker, right: (
            [(0, len(right), "orange")]
            if marker == "[!]" and right.startswith("Write probe unavailable:")
            else [(right.index('"'), len(right), "orange")]
            if right.startswith(("Message written to ", "Message not written to ", "Message write unconfirmed for "))
            and '"' in right
            else []
        ),
    ):
        return True
    # Fallback: detail lines like `KAFKA<tab>host<tab>port<tab>topic-name`
    # (topic-name listings + dumped message payloads) don't carry a marker
    # and were previously emitted as raw white text. Paint the tag/prefix
    # via `render_tagged_detail_line` for visual consistency with the
    # marker lines above — mirrors the gRPC module's two-tier approach.
    if line.startswith("KAFKA") and "\t" in line:
        _left, right = line.rsplit("\t", 1)
        spans: list[tuple[int, int, str]] = []
        # Count markers `(topics:N)` and `(partitions:N)`: the value is
        # the scary number (red), and the framing — both parens plus the
        # label — is neutral WHITE (not orange, so it doesn't blur with
        # the topic-name text next to it). We emit three explicit spans
        # per match so `strip_paren_wrappers=False` doesn't accidentally
        # cascade a single color across the whole token.
        for match in re.finditer(r"\((topics|partitions):(\d+)\)", right):
            value_start = match.start(2)
            value_end = match.end(2)
            spans.append((match.start(), value_start, "white"))  # "(topics:" / "(partitions:"
            spans.append((value_start, value_end, "true_red"))  # the number
            spans.append((value_end, match.end(), "white"))  # ")"
        # ACL markers `(read/write/create/delete/tls:true|false)`: whole
        # token (including parens) uniformly painted by semantic — red
        # for "dangerous power confirmed" / "plaintext confirmed",
        # bright_green for "ACL blocked" / "TLS active".
        for match in re.finditer(r"\((?:read|write|create|delete|tls):(?:true|false|True|False|unknown)\)", right):
            token = match.group(0)
            if token in {
                "(tls:false)",
                "(tls:False)",
                "(read:true)",
                "(write:true)",
                "(create:true)",
                "(delete:true)",
            }:
                spans.append((match.start(), match.end(), "true_red"))
            elif token in {
                "(tls:true)",
                "(tls:True)",
                "(read:false)",
                "(write:false)",
                "(create:false)",
                "(delete:false)",
            }:
                spans.append((match.start(), match.end(), "bright_green"))
            elif token == "(write:unknown)":
                spans.append((match.start(), match.end(), "orange"))
        return render_tagged_detail_line(
            console,
            line,
            tag="KAFKA",
            spans=spans,
            default_color="orange",
            strip_paren_wrappers=False,
        )
    return False


def _call_audit_kafka_host_with_stage_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    show_topics: bool,
    query_topic: str | None,
    dump: bool,
    max_messages: int,
    *,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
    show_topics_limit: int | None = None,
    max_messages_explicit: bool = False,
    probe_write: bool = False,
) -> dict[str, Any]:
    started = time.monotonic()
    record = _audit_kafka_host(
        host,
        port,
        timeout,
        retries,
        username,
        password,
        show_topics if run_deep_checks else False,
        query_topic if run_deep_checks else None,
        dump if run_deep_checks else False,
        max_messages,
        show_topics_limit=show_topics_limit if run_deep_checks else None,
        probe_write=bool(probe_write) if run_deep_checks else False,
        debug_emit=debug_emit if debug else None,
    )

    result: dict[str, Any] = dict(record)
    # E9: propagate whether user explicitly set --max-messages / --dump N so
    # the renderer can decide whether to emit the "(max:N)" header. Absent =
    # internal default (currently 10) that the operator didn't ask for.
    result["max_messages_explicit"] = bool(max_messages_explicit)
    status = str(result.get("status") or "fail")
    is_kafka = bool(result.get("is_kafka"))
    attempts = max(1, retries + 1)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    telemetry = StageTelemetryBuilder(host=host, port=port, attempts=attempts, debug=debug, debug_emit=debug_emit)

    if attempts > 1 and status == "fail":
        telemetry.retry(_STAGE_DETECT_PROTOCOL, 1, _retry_delay(0), "error")

    detect_result = "ok" if is_kafka else ("error" if status == "fail" else "skip")
    detect_error = str(result.get("error") or "") if detect_result == "error" else None
    telemetry.stage(_STAGE_DETECT_PROTOCOL, detect_result, detect_error, 0)

    auth_result = "ok" if is_kafka and status in _KAFKA_DEEP_STATUSES.union({"auth_required"}) else detect_result
    telemetry.stage(_STAGE_AUTH_INFERENCE, auth_result, detect_error if auth_result == "error" else None, 0)

    if run_deep_checks and status in _KAFKA_DEEP_STATUSES:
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

    return telemetry.attach(result, status=status, total_ms=elapsed_ms)


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    return merge_stage_records(detect_record, deep_record)


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_kafka_host_with_stage_debug


# Exact synchronous wrappers are the compatibility/override identities.
_ASYNC_RETAINED_STEPS = {
    _kafka_lifecycle_detection_record: _kafka_lifecycle_detection_record_detect_steps,
    detect_kafka: _detect_kafka_detect_steps,
}


def _sasl_handshake_plain_detect_steps(sock: Any, correlation_id: int) -> Any:
    # The public compatibility wrapper ordinarily forwards to this exact
    # client helper, while customized globals keep their legacy execution.
    from ...clients.async_http_detect import AsyncHttpFallback

    if not all(globals()[name] is original for name, original in _KAFKA_PRODUCTION_OVERRIDES.items()):
        raise AsyncHttpFallback("Kafka SASL helper override")
    return (yield _DetectCall(_CLIENT_SASL_HANDSHAKE_PLAIN, (sock, correlation_id), {}))


_ASYNC_RETAINED_STEPS[_sasl_handshake_plain] = _sasl_handshake_plain_detect_steps
