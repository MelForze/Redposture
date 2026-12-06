"""MongoDB audit stage."""

from __future__ import annotations

import ipaddress
import json
import threading
import time
from collections.abc import Callable
from contextlib import nullcontext
from functools import partial
from typing import Any, cast

from ...clients import transport
from ...clients.mongodb import (
    MongoAuditClient,
    MongoBudgetStop,
    MongoDependencyError,
    MongoNotMongoError,
    MongoPartialReadError,
    close_quietly,
    is_auth_error,
    is_legacy_wire_error,
    is_mongodb_hello_response,
    is_transient_network_error,
    json_safe,
    non_system_databases,
    normalize_mongodb_error,
    open_mongodb_client,
    probe_legacy_mongodb_hello,
)
from ...clients.session_handoff import SessionHandoff, SessionLease
from ...console import Console
from ...credential_evidence import attempt_capabilities
from ...detect_failures import note_detection_failure
from ...discovery_spool import SpoolingRecords
from ...discovery_values import iter_json_chunks
from ...rendering import (
    BooleanColorRule,
    CountColorRule,
    RegexColorRule,
    format_count_value,
    render_colored_marker_line,
    render_tagged_detail_line,
)
from ...scheduler import NestedSchedulerCancelled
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
    utc_now_iso,
)
from .completed_data import MongoDataCheckpoint

# Connection-error classification + framed reads are shared via the transport layer.
_is_timeout_error = transport.is_connection_timeout
_is_connection_refused_error = transport.is_connection_refused

_MONGODB_TAG = "MONGODB"
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_MONGODB_DEEP_STATUSES = {"open_no_auth", "valid_credentials", "weak_default_creds"}
_MONGODB_DEFAULT_CREDS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "changeme"),
    ("admin", "mongo"),
    ("admin", "mongodb"),
    ("admin", "password"),
    ("admin", "12345678"),
    ("dev", "dev"),
    ("mongo", "mongo"),
    ("mongo", "password"),
    ("mongodb", "mongodb"),
    ("mongodb", "password"),
    ("root", "admin"),
    ("root", "mongo"),
    ("root", "mongodb"),
    ("root", "password"),
    ("root", "root"),
    ("test", "test"),
    ("user", "password"),
    ("user", "user"),
)
_MONGODB_DUMP_SAFETY_LIMIT = 1000


def _clip(text: str, width: int = 96) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _document_preview(value: Any, width: int = 240) -> str:
    parts: list[str] = []
    remaining = width + 1
    for part in iter_json_chunks(value, max_chars=width + 1):
        parts.append(part[:remaining])
        remaining -= len(parts[-1])
        if remaining <= 0:
            break
    return _clip("".join(parts), width)


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


def _is_suppressed_fail_record(record: dict[str, Any]) -> bool:
    return str(record.get("status") or "") == "fail" and (
        _is_timeout_error(record.get("error")) or _is_connection_refused_error(record.get("error"))
    )


def _credential_runs(
    username: str | None,
    password: str | None,
    *,
    defcreds: bool,
) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    seen: set[tuple[str | None, str | None]] = set()
    if username is not None or password is not None:
        pair = (username, password)
        runs.append({"username": username, "password": password, "default": False})
        seen.add(pair)
    if defcreds:
        for user, secret in _MONGODB_DEFAULT_CREDS:
            pair = (user, secret)
            if pair in seen:
                continue
            runs.append({"username": user, "password": secret, "default": True})
            seen.add(pair)
    return runs


def _parse_json_object(raw: str | None, *, field_name: str) -> tuple[dict[str, Any] | None, str | None]:
    if raw is None:
        return None, None
    text = str(raw).strip()
    if not text:
        return {}, None
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"{field_name} must be valid JSON object: {exc.msg}"
    if not isinstance(value, dict):
        return None, f"{field_name} must be a JSON object"
    return value, None


def _parse_document_selector(raw: str | None) -> tuple[Any | None, Any | None, str | None]:
    if raw is None:
        return None, None, None
    text = str(raw).strip()
    if not text:
        return None, None, "--document must not be empty"
    if len(text) == 24 and all(char in "0123456789abcdefABCDEF" for char in text):
        try:
            from bson import ObjectId

            value = ObjectId(text)
            return value, json_safe(value), None
        except Exception:
            return text, text, None
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return text, text, None
    if isinstance(value, (dict, list)):
        return None, None, "--document must be a scalar _id value"
    return value, json_safe(value), None


def _split_csv_values(raw_values: list[str] | None) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw_value in raw_values or []:
        for part in str(raw_value).split(","):
            item = part.strip()
            if not item or item in seen:
                continue
            seen.add(item)
            result.append(item)
    return result


def _group_collection_targets(
    raw_targets: list[str],
    selected_database: str | None,
) -> tuple[list[str], dict[str | None, list[str]], str | None]:
    grouped: dict[str | None, list[str]] = {}
    normalized: list[str] = []
    for raw in raw_targets:
        value = str(raw or "").strip()
        if not value:
            continue
        # An explicit db.collection target is unambiguous and takes precedence
        # over the command-wide --database used for bare collection names.
        if "." in value:
            database, collection = value.split(".", 1)
            database = database.strip()
            collection = collection.strip()
            if not database or not collection:
                return [], {}, f"invalid --collection target: {value}"
            grouped.setdefault(database, []).append(collection)
            normalized.append(value)
        elif selected_database:
            grouped.setdefault(selected_database, []).append(value)
            normalized.append(value)
        else:
            grouped.setdefault(selected_database, []).append(value)
            normalized.append(value)
    return normalized, grouped, None


class MongoLifecycleState:
    def __init__(self, ctx: Any) -> None:
        # A PyMongo client also owns monitoring sockets. Reserve conservatively.
        self.sessions = SessionHandoff(getattr(ctx, "session_budget", None), budget_units=3)
        self._bootstrap: tuple[tuple[Any, ...], dict[str, Any]] | None = None
        self._bootstrap_lock = threading.Lock()
        self._closed = False

    def remember_bootstrap(self, key: tuple[Any, ...], record: dict[str, Any]) -> None:
        """Keep only a complete protected-backend proof in this target lifecycle."""
        hello = record.get("hello")
        if not (
            record.get("is_mongodb") is True
            and record.get("status") == "auth_required"
            and record.get("auth_required") is True
            and not record.get("database")
            and record.get("error") == "authentication required"
            and isinstance(hello, dict)
            and is_mongodb_hello_response(hello)
        ):
            with self._bootstrap_lock:
                self._bootstrap = None
            return
        proof = {
            "status": "auth_required",
            "auth_required": True,
            "hello": dict(hello),
            "server_version": record.get("server_version"),
        }
        with self._bootstrap_lock:
            if not self._closed:
                self._bootstrap = (key, proof)

    def take_bootstrap(self, key: tuple[Any, ...]) -> dict[str, Any] | None:
        """Consume once; a retry or changed connection must verify afresh."""
        with self._bootstrap_lock:
            proof, self._bootstrap = self._bootstrap, None
            if self._closed or proof is None or proof[0] != key:
                return None
            return proof[1]

    def close(self) -> None:
        with self._bootstrap_lock:
            self._closed = True
            self._bootstrap = None
        self.sessions.close()


def _mongo_session_key(
    host: str,
    port: int,
    timeout: float,
    username: Any,
    password: Any,
    auth_db: str,
    tls: bool,
    tls_ca: Any,
    tls_cert_key: Any,
    tls_insecure: bool,
) -> tuple[Any, ...]:
    return host, port, timeout, str(username or ""), password, auth_db, tls, tls_ca, tls_cert_key, tls_insecure


def _open_client(
    host: str,
    port: int,
    timeout: float,
    *,
    username: str | None,
    password: str | None,
    auth_db: str,
    tls: bool = False,
    tls_ca: str | None = None,
    tls_cert_key: str | None = None,
    tls_insecure: bool = False,
) -> MongoAuditClient:
    kwargs: dict[str, Any] = {}
    if tls or tls_ca or tls_cert_key or tls_insecure:
        kwargs.update(
            {
                "tls": tls,
                "tls_ca_file": tls_ca,
                "tls_certificate_key_file": tls_cert_key,
                "tls_insecure": tls_insecure,
            }
        )
    raw_client = open_mongodb_client(
        host,
        port,
        username=username,
        password=password,
        auth_db=auth_db,
        timeout=timeout,
        **kwargs,
    )
    return MongoAuditClient(raw_client)


_OPEN_CLIENT_ORIGINAL = _open_client
_OPEN_MONGODB_CLIENT_ORIGINAL = open_mongodb_client


def _open_metadata_client(
    host: str,
    port: int,
    timeout: float,
    *,
    username: str | None,
    password: str | None,
    auth_db: str,
    tls: bool = False,
    tls_ca: str | None = None,
    tls_cert_key: str | None = None,
    tls_insecure: bool = False,
) -> MongoAuditClient:
    from ...clients.mongodb_metadata import MongoMetadataClient, MongoMetadataFallback

    options = _mongodb_tls_kwargs(tls, tls_ca, tls_cert_key, tls_insecure)
    try:
        ipaddress.ip_address(host[1:-1] if host.startswith("[") and host.endswith("]") else host)
        numeric = True
    except ValueError:
        numeric = False
    # Preserve SDK DNS selection, TLS/OCSP/certificates and embedded factories.
    if (
        not options
        and numeric
        and _open_client is _OPEN_CLIENT_ORIGINAL
        and open_mongodb_client is _OPEN_MONGODB_CLIENT_ORIGINAL
        and isinstance(username, str)
        and isinstance(password, str)
    ):
        try:
            return MongoMetadataClient(
                host, port, username=username, password=password, auth_db=auth_db, timeout=timeout
            )
        except MongoMetadataFallback:
            # The native constructor guarantees no saslStart was sent.
            pass
    return _open_client(host, port, timeout, username=username, password=password, auth_db=auth_db, **options)


def _mongodb_tls_kwargs(
    tls: bool,
    tls_ca: str | None,
    tls_cert_key: str | None,
    tls_insecure: bool,
) -> dict[str, Any]:
    if not (tls or tls_ca or tls_cert_key or tls_insecure):
        return {}
    return {
        "tls": tls,
        "tls_ca": tls_ca,
        "tls_cert_key": tls_cert_key,
        "tls_insecure": tls_insecure,
    }


def _database_listing_error(exc: Exception) -> str:
    code = getattr(exc, "code", None)
    if code in {13, 18} or (code is None and is_auth_error(exc)):
        return "authentication required"
    return normalize_mongodb_error(exc)


def _database_listing_access(names: list[str] | None, error: str | None) -> bool | None:
    if names is not None:
        return True
    return False if error == "authentication required" else None


def _try_list_databases(client: MongoAuditClient) -> tuple[list[str] | None, str | None]:
    try:
        return client.list_database_names(), None
    except Exception as exc:
        note_detection_failure(exc, operation="mongodb_list_databases")
        return None, _database_listing_error(exc)


class _MongoFrontierCancelled(NestedSchedulerCancelled):
    def __init__(self, reason: str, frontier: dict[str, Any]) -> None:
        super().__init__(reason)
        self.frontier = frontier


def _check_mongodb_cancelled(cancelled: Callable[[], bool] | None) -> None:
    if cancelled is not None and cancelled():
        raise NestedSchedulerCancelled("cancelled during MongoDB auth/data")


def _mongodb_credential_frontier(
    template: dict[str, Any],
    attempts: list[dict[str, Any]],
    *,
    complete: bool,
    auth_required: bool | None,
    anon_error: str | None,
    hello: dict[str, Any],
    version: str | None,
) -> dict[str, Any]:
    """Project only completed identity/catalogue facts, never unread data."""
    history = [
        {
            **attempt,
            "credential_capabilities": dict(attempt.get("credential_capabilities") or {}),
        }
        for attempt in attempts
    ]
    accepted = next((attempt for attempt in history if attempt.get("ok") is True), None)
    explicit = [attempt for attempt in history if not attempt.get("default")]
    explicit_ok = any(attempt.get("ok") is True for attempt in explicit)
    state = (
        "valid"
        if explicit_ok
        else "invalid"
        if complete and explicit and all(attempt.get("ok") is False for attempt in explicit)
        else "unverified"
        if explicit
        else None
    )
    caps = dict(accepted.get("credential_capabilities") or {}) if accepted else {}
    first = accepted or (history[0] if history else {})
    identity_template = {
        key: template.get(key)
        for key in (
            "host",
            "port",
            "service",
            "auth_db",
            "database",
            "show_databases",
            "show_collections",
            "show_indexes",
            "dump_documents",
            "dump_limit",
        )
    }
    return {
        **identity_template,
        "timestamp": utc_now_iso(),
        "is_mongodb": True,
        "status": ("weak_default_creds" if accepted.get("default") else "valid_credentials")
        if accepted
        else "auth_required",
        "auth_required": auth_required,
        "auth_required_error": anon_error if auth_required is None else None,
        "hello": json_safe(hello),
        "server_version": version,
        "provided_credentials": bool(history),
        "provided_username": first.get("username"),
        "provided_password": first.get("password"),
        "effective_username": accepted.get("username") if accepted else None,
        "credential_attempts": history,
        "credential_capabilities": caps,
        "credential_state": state,
        "provided_credentials_ok": True if state == "valid" else False if state == "invalid" else None,
        "defcreds_enabled": any(bool(attempt.get("default")) for attempt in history),
        # Credential catalogue counts belong to the verified actor, not to
        # a later selected-database data request that has not completed.
        "database_count": None,
        "capabilities": {
            "can_list_databases": None,
            "can_list_collections": None,
            "can_count_documents": None,
            "can_read_documents": None,
            "can_list_indexes": None,
            "can_run_command": None,
        },
        "error": None,
    }


def _mongodb_anonymous_data_frontier(
    template: dict[str, Any],
    attempts: list[dict[str, Any]],
    *,
    hello: dict[str, Any],
    version: str | None,
) -> dict[str, Any]:
    """Keep proven public access separate from unverified submitted identities.

    Caller must already have completed the anonymous bootstrap and allowed the
    existing data path. This does not override the rejected-pair deep gate.
    """
    frontier = _mongodb_credential_frontier(
        template, attempts, complete=True, auth_required=False, anon_error=None, hello=hello, version=version
    )
    frontier.update(status="open_no_auth", effective_username=None, credential_capabilities={})
    return frontier


def _try_credentials(
    host: str,
    port: int,
    timeout: float,
    *,
    auth_db: str,
    credential_candidates: list[dict[str, Any]],
    tls: bool = False,
    tls_ca: str | None = None,
    tls_cert_key: str | None = None,
    tls_insecure: bool = False,
    selected_clients: list[tuple[Any, Any]] | None = None,
    session_cache: SessionHandoff | None = None,
    metadata_only: bool = False,
    frontier_observer: Callable[[list[dict[str, Any]], bool], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Try every candidate; return the first success + the complete attempt log.

    A7 fix: transient network failures (connection refused/reset/timeout, DNS
    blips) are NOT recorded as rejected credentials — the credential was never
    actually validated. Instead we retain `ok=None` and `transient=True` so callers
    can distinguish "credentials rejected" (server said no) from "we never got
    to ask the server". Previously any exception looked like a rejected
    credential, so a brief network hiccup during the defcreds loop reported
    5 phantom failed credential probes.
    """
    attempts: list[dict[str, Any]] = []
    selected: dict[str, Any] | None = None
    for candidate_index, candidate in enumerate(credential_candidates):
        _check_mongodb_cancelled(cancelled)
        username = candidate.get("username")
        password = candidate.get("password")
        pending = {
            "username": username,
            "password": password,
            "ok": None,
            "source": candidate.get("source") or ("default" if candidate.get("default") else "provided"),
            "default": bool(candidate.get("default")),
            "error": None,
            "credential_state": "unverified",
        }
        if frontier_observer is not None:
            frontier_observer([*attempts, pending], False)
        raw_client: Any = None
        lease: SessionLease | None = None
        try:
            key = _mongo_session_key(
                host, port, timeout, username, password, auth_db, tls, tls_ca, tls_cert_key, tls_insecure
            )
            lease = session_cache.take(key) if session_cache is not None else None
            mongo = (
                lease.value
                if lease is not None
                else (_open_metadata_client if metadata_only else _open_client)(
                    host,
                    port,
                    timeout,
                    username=str(username or ""),
                    password=None if password is None else str(password),
                    auth_db=auth_db,
                    **_mongodb_tls_kwargs(tls, tls_ca, tls_cert_key, tls_insecure),
                )
            )
            raw_client = mongo.client
            _check_mongodb_cancelled(cancelled)
            authenticated_hello = mongo.hello()
            _check_mongodb_cancelled(cancelled)
            identity = mongo.run_command("admin", {"connectionStatus": 1}).get("authInfo")
            _check_mongodb_cancelled(cancelled)
            users = identity.get("authenticatedUsers") if isinstance(identity, dict) else None
            if not isinstance(users, list) or not any(
                isinstance(item, dict) and item.get("user") == username and item.get("db") == auth_db for item in users
            ):
                raise ValueError("MongoDB did not confirm the authenticated identity")
            attempt = {
                "username": username,
                "password": password,
                "ok": True,
                "default": bool(candidate.get("default")),
                "error": None,
                "credential_state": "valid",
            }
            if frontier_observer is not None:
                frontier_observer([*attempts, attempt], False)
            evidence: dict[str, Any] = {}
            from ...server_implementation import mongodb_implementation

            build_info: dict[str, Any] = {}
            try:
                _check_mongodb_cancelled(cancelled)
                build_info = mongo.server_info()
                _check_mongodb_cancelled(cancelled)
            except NestedSchedulerCancelled:
                raise
            except Exception as exc:
                evidence["implementation_probe_error"] = normalize_mongodb_error(exc)
            implementation = mongodb_implementation(authenticated_hello, build_info)
            if implementation is not None:
                evidence["server_implementation"] = implementation
            try:
                _check_mongodb_cancelled(cancelled)
                names, database_error = _try_list_databases(mongo)
                _check_mongodb_cancelled(cancelled)
                evidence["database_count"] = len(names) if names is not None else None
                evidence["database_error"] = database_error
                count = 0
                if names is not None:
                    count_names = getattr(mongo, "count_collection_names", None)
                    for database_name in names:
                        _check_mongodb_cancelled(cancelled)
                        count += (
                            count_names(database_name)
                            if callable(count_names)
                            else len(mongo.list_collection_names(database_name))
                        )
                        _check_mongodb_cancelled(cancelled)
                evidence["collection_count"] = count if names is not None else None
            except NestedSchedulerCancelled:
                raise
            except Exception as exc:
                evidence["collection_count"] = None
                evidence["capability_error"] = normalize_mongodb_error(exc)
            attempt["credential_capabilities"] = evidence
            if selected is None and selected_clients is not None and lease is None and session_cache is not None:
                lease = session_cache.track(key, mongo, mongo.close)
            attempts.append(attempt)
            if frontier_observer is not None:
                frontier_observer(attempts, candidate_index == len(credential_candidates) - 1)
            if selected is None:
                selected = attempt
                if selected_clients is not None:
                    selected_clients.append((mongo, lease))
                    lease = None
                    raw_client = None
        except NestedSchedulerCancelled:
            raise
        except Exception as exc:
            transient = is_transient_network_error(exc) and not is_auth_error(exc)
            code = getattr(exc, "code", None)
            rejection = code == 18 or (code is None and "authentication failed" in str(exc).lower())
            attempts.append(
                {
                    "username": username,
                    "password": password,
                    "ok": False if rejection else None,
                    "default": bool(candidate.get("default")),
                    "error": normalize_mongodb_error(exc),
                    "transient": transient,
                    "credential_state": "invalid" if rejection else "unverified",
                }
            )
            if frontier_observer is not None:
                frontier_observer(attempts, candidate_index == len(credential_candidates) - 1)
        finally:
            if lease is not None and session_cache is not None:
                session_cache.finish(lease)
            else:
                close_quietly(raw_client)
    return selected, attempts


_TRY_CREDENTIALS_ORIGINAL = _try_credentials


def _selected_databases(
    database_names: list[str] | None,
    selected_database: str | None,
    needs_collection_walk: bool,
) -> list[str]:
    if selected_database:
        return [selected_database]
    if needs_collection_walk and database_names:
        return sorted(non_system_databases(database_names) or database_names)
    return []


def _metadata_failure_evidence(exc: Exception, error: str) -> bool | None:
    code = getattr(exc, "code", None)
    if code is not None:
        return False if code == 13 else None
    if error in {"authorization denied", "authentication failed", "command requires authentication"}:
        return False
    return None


def _summarize_capability_outcomes(
    outcomes: dict[str, list[bool | None]], capabilities: dict[str, Any]
) -> tuple[dict[str, dict[str, Any]], bool]:
    coverage: dict[str, dict[str, Any]] = {}
    total_successes = total_failures = 0
    for capability, values in outcomes.items():
        if not values:
            continue
        successes = sum(value is True for value in values)
        unverified = sum(value is None for value in values)
        failures = len(values) - successes
        capabilities[capability] = True if successes else None if unverified else False
        result = {
            "state": (
                "partial"
                if successes and failures
                else "allowed"
                if successes
                else "unknown"
                if unverified
                else "denied"
            ),
            "successes": successes,
            "failures": failures,
        }
        if unverified:
            result["unverified"] = unverified
        coverage[capability] = result
        total_successes += successes
        total_failures += failures
    return coverage, total_successes > 0 and total_failures > 0


def _collect_mongodb_data(
    client: MongoAuditClient,
    *,
    database_names: list[str] | None,
    selected_database: str | None,
    collection_targets: list[str],
    collection_targets_by_database: dict[str | None, list[str]],
    show_databases: bool,
    show_collections: bool,
    show_indexes: bool,
    dump_documents: bool,
    dump_limit: int | None,
    query_filter: dict[str, Any] | None,
    projection: dict[str, Any] | None,
    index_filter: str | None = None,
    nosql_command: dict[str, Any] | None = None,
    discovery_collector: DiscoveryCollector | None = None,
    database_error: str | None = None,
    cancelled: Callable[[], bool] | None = None,
    data_checkpoint: MongoDataCheckpoint | None = None,
) -> dict[str, Any]:
    _check_mongodb_cancelled(cancelled)
    server_options_error_detail: str | None = None
    if discovery_collector is not None:
        discovery_collector.declare_sources("database_catalog", "collection_catalog", "document_streams")
        if isinstance(client, MongoAuditClient):
            from .server_options import scan_server_options

            server_options_error_detail = scan_server_options(discovery_collector, client)
        if database_names is not None:
            with discovery_collector.source_attempt(
                "mongodb.database_catalog", scope="selected_identity_cached_database_names", content=False
            ) as database_evidence:
                if isinstance(database_names, list) and all(isinstance(name, str) for name in database_names):
                    database_evidence.accept()

    query_requested = query_filter is not None
    command_database = selected_database or "admin"
    needs_collection_walk = bool(show_collections or show_indexes or index_filter or dump_documents or query_requested)
    databases_for_walk = _selected_databases(database_names, selected_database, needs_collection_walk)
    collection_rows: list[dict[str, Any]] = []
    index_rows: list[dict[str, Any]] = []
    document_rows: list[dict[str, Any]] = SpoolingRecords() if discovery_collector is not None else []
    query_rows: list[dict[str, Any]] = SpoolingRecords() if discovery_collector is not None else []
    operation_errors: list[str] = []
    operation_results: list[dict[str, Any]] = []
    nosql_command_result: dict[str, Any] | None = None
    nosql_command_error: str | None = None
    capabilities: dict[str, bool | None] = {
        "can_list_databases": _database_listing_access(database_names, database_error),
        "can_list_collections": None,
        "can_count_documents": None,
        "can_read_documents": None,
        "can_list_indexes": None,
        "can_run_command": None,
    }
    capability_outcomes: dict[str, list[bool | None]] = {
        "can_list_collections": [],
        "can_count_documents": [],
        "can_read_documents": [],
        "can_list_indexes": [],
        "can_run_command": [],
    }

    def note(
        capability: str,
        ok: bool | None,
        operation: str,
        *,
        database: str | None = None,
        collection: str | None = None,
        error: str | None = None,
    ) -> None:
        capability_outcomes[capability].append(ok)
        row: dict[str, Any] = {"operation": operation, "ok": ok is True}
        if ok is None:
            row["access_state"] = "unknown"
        if database is not None:
            row["database"] = database
        if collection is not None:
            row["collection"] = collection
        if error:
            row["error"] = error
            if error not in operation_errors:
                operation_errors.append(error)
        operation_results.append(row)
        if data_checkpoint is not None:
            data_checkpoint.note(capability, ok, row)

    def append_row(family: str, target: list[dict[str, Any]], row: dict[str, Any]) -> None:
        target.append(row)
        if data_checkpoint is not None:
            data_checkpoint.add(family, row)

    def finish_operation() -> None:
        if data_checkpoint is not None:
            data_checkpoint.finish_operation()

    target_map: dict[str, list[str] | None] = {}
    if collection_targets_by_database:
        for db_name, values in collection_targets_by_database.items():
            effective_db = db_name or selected_database
            if effective_db:
                target_map.setdefault(effective_db, [])
                for value in values:
                    if value not in target_map[effective_db]:  # type: ignore[operator]
                        target_map[effective_db].append(value)  # type: ignore[union-attr]
        if None in collection_targets_by_database and not selected_database:
            for db_name in databases_for_walk:
                target_map.setdefault(db_name, [])
                for value in collection_targets_by_database.get(None, []):
                    if value not in target_map[db_name]:  # type: ignore[operator]
                        target_map[db_name].append(value)  # type: ignore[union-attr]
    elif databases_for_walk:
        for db_name in databases_for_walk:
            target_map[db_name] = None

    for db_name, explicit_collections in target_map.items():
        _check_mongodb_cancelled(cancelled)
        if discovery_collector is not None and not discovery_collector.allowed():
            break
        try:
            with (
                discovery_collector.source_attempt(
                    "mongodb.collection_catalog", scope="selected_database_collection_names", content=False
                )
                if discovery_collector is not None and explicit_collections is None
                else nullcontext() as evidence
            ):
                try:
                    collections = (
                        list(explicit_collections)
                        if explicit_collections is not None
                        else sorted(client.list_collection_names(db_name))
                    )
                    _check_mongodb_cancelled(cancelled)
                    if evidence is not None:
                        evidence.accept()
                        if not collections and discovery_collector is not None:
                            discovery_collector.mark_accessible_source()
                    if explicit_collections is None:
                        note("can_list_collections", True, "list_collections", database=db_name)
                    finish_operation()
                except Exception as exc:
                    if evidence is not None:
                        evidence.status = 403 if is_auth_error(exc) else None
                    raise
        except NestedSchedulerCancelled:
            raise
        except Exception as exc:
            note_detection_failure(exc, operation="mongodb_list_collections")
            error = normalize_mongodb_error(exc)
            if discovery_collector is not None:
                discovery_collector.partial(
                    "mongodb/collection_catalog", "access_denied" if is_auth_error(exc) else error
                )
            note(
                "can_list_collections",
                _metadata_failure_evidence(exc, error),
                "list_collections",
                database=db_name,
                error=error,
            )
            finish_operation()
            continue

        for collection_name in collections:
            _check_mongodb_cancelled(cancelled)
            if discovery_collector is not None and not discovery_collector.allowed():
                break
            try:
                _check_mongodb_cancelled(cancelled)
                count = (
                    client.count_documents(db_name, collection_name)
                    if discovery_collector is None or show_collections
                    else None
                )
                _check_mongodb_cancelled(cancelled)
                if count is not None:
                    note(
                        "can_count_documents",
                        True,
                        "count_documents",
                        database=db_name,
                        collection=collection_name,
                    )
            except NestedSchedulerCancelled:
                raise
            except Exception as exc:
                note_detection_failure(exc, operation="mongodb_count_documents")
                count = None
                error = normalize_mongodb_error(exc)
                note(
                    "can_count_documents",
                    _metadata_failure_evidence(exc, error),
                    "count_documents",
                    database=db_name,
                    collection=collection_name,
                    error=error,
                )
            append_row(
                "collections", collection_rows, {"database": db_name, "collection": collection_name, "documents": count}
            )
            finish_operation()

            if show_indexes or index_filter:
                try:
                    _check_mongodb_cancelled(cancelled)
                    indexes = client.list_indexes(db_name, collection_name)
                    _check_mongodb_cancelled(cancelled)
                    note(
                        "can_list_indexes",
                        True,
                        "list_indexes",
                        database=db_name,
                        collection=collection_name,
                    )
                    for item in indexes:
                        if index_filter and str(item.get("name") or "") != index_filter:
                            continue
                        append_row(
                            "indexes", index_rows, {"database": db_name, "collection": collection_name, "index": item}
                        )
                except NestedSchedulerCancelled:
                    raise
                except Exception as exc:
                    error = normalize_mongodb_error(exc)
                    note(
                        "can_list_indexes",
                        _metadata_failure_evidence(exc, error),
                        "list_indexes",
                        database=db_name,
                        collection=collection_name,
                        error=error,
                    )
                finish_operation()

            if dump_documents or query_requested:
                limit = (
                    dump_limit
                    if dump_limit is not None
                    else None
                    if discovery_collector is not None
                    else _MONGODB_DUMP_SAFETY_LIMIT
                )
                try:
                    with (
                        discovery_collector.source_attempt(
                            "mongodb.document_streams", scope="complete_selected_collection_cursors"
                        )
                        if discovery_collector is not None
                        else nullcontext() as evidence
                    ):
                        try:
                            discovery_kwargs: dict[str, Any] = {}
                            if discovery_collector is not None and isinstance(client, MongoAuditClient):
                                discovery_kwargs = {
                                    "on_document": lambda doc, db=db_name, coll=collection_name: (
                                        discovery_collector.add(f"database.{db}.collection.{coll}.document", doc)
                                    ),
                                    "deadline": discovery_collector.deadline,
                                    "batch_size": 1,
                                }
                            _check_mongodb_cancelled(cancelled)
                            docs = client.find_documents(
                                db_name,
                                collection_name,
                                query=query_filter or {},
                                projection=projection,
                                limit=limit,
                                **discovery_kwargs,
                            )
                            _check_mongodb_cancelled(cancelled)
                            if discovery_collector is not None:
                                discovery_collector.mark_accessible_source()
                                if limit is not None and len(docs) >= limit:
                                    discovery_collector.partial(f"{db_name}.{collection_name}", "document_limit")
                                if not discovery_kwargs:
                                    for doc in docs:
                                        if not discovery_collector.add(
                                            f"database.{db_name}.collection.{collection_name}.document", doc
                                        ):
                                            break
                            note(
                                "can_read_documents",
                                True,
                                "find_documents",
                                database=db_name,
                                collection=collection_name,
                            )
                            target = query_rows if query_requested else document_rows
                            for doc in docs:
                                append_row(
                                    "query_documents" if query_requested else "documents",
                                    target,
                                    {"database": db_name, "collection": collection_name, "document": doc},
                                )
                            if evidence is not None:
                                evidence.accept()
                            finish_operation()
                        except Exception as exc:
                            if evidence is not None:
                                evidence.status = 403 if is_auth_error(exc) else None
                            raise
                except NestedSchedulerCancelled:
                    raise
                except Exception as exc:
                    if discovery_collector is not None:
                        reason = "access_denied" if is_auth_error(exc) else normalize_mongodb_error(exc)
                        discovery_collector.partial(f"{db_name}.{collection_name}", reason)
                    if isinstance(exc, MongoBudgetStop):
                        target = query_rows if query_requested else document_rows
                        for doc in exc.documents:
                            append_row(
                                "query_documents" if query_requested else "documents",
                                target,
                                {"database": db_name, "collection": collection_name, "document": doc},
                            )
                        if exc.documents:
                            note(
                                "can_read_documents",
                                True,
                                "find_documents",
                                database=db_name,
                                collection=collection_name,
                            )
                        finish_operation()
                        continue
                    if isinstance(exc, MongoPartialReadError):
                        target = query_rows if query_requested else document_rows
                        for doc in exc.documents:
                            append_row(
                                "query_documents" if query_requested else "documents",
                                target,
                                {"database": db_name, "collection": collection_name, "document": doc},
                            )
                        # A returned document proves read access even if count
                        # and the eventual getMore both failed.
                        capability_outcomes["can_read_documents"].append(True)
                        if data_checkpoint is not None:
                            data_checkpoint.positive_prefix("can_read_documents")
                        if discovery_collector is not None and not discovery_kwargs:
                            for doc in exc.documents:
                                if not discovery_collector.add(
                                    f"database.{db_name}.collection.{collection_name}.document", doc
                                ):
                                    break
                    error = normalize_mongodb_error(exc)
                    note(
                        "can_read_documents",
                        _metadata_failure_evidence(exc, error),
                        "find_documents",
                        database=db_name,
                        collection=collection_name,
                        error=error,
                    )
                    finish_operation()

    if nosql_command is not None:
        try:
            _check_mongodb_cancelled(cancelled)
            nosql_command_result = client.run_command(command_database, nosql_command)
            _check_mongodb_cancelled(cancelled)
            note("can_run_command", True, "run_command", database=command_database)
        except NestedSchedulerCancelled:
            raise
        except Exception as exc:
            nosql_command_error = normalize_mongodb_error(exc)
            note(
                "can_run_command",
                _metadata_failure_evidence(exc, nosql_command_error),
                "run_command",
                database=command_database,
                error=nosql_command_error,
            )
        if data_checkpoint is not None:
            data_checkpoint.command_reply(nosql_command_result, nosql_command_error)
        finish_operation()

    capability_coverage, partial = _summarize_capability_outcomes(capability_outcomes, capabilities)

    result = {
        "database_names": database_names if show_databases else None,
        "database_count": len(database_names) if isinstance(database_names, list) else None,
        "collections": collection_rows
        if (show_collections or collection_targets or dump_documents or query_requested)
        else [],
        "indexes": index_rows if (show_indexes or index_filter) else [],
        "documents": document_rows if dump_documents else [],
        "query_documents": query_rows if query_requested else [],
        "query_error": "; ".join(operation_errors) if operation_errors else None,
        "operation_results": operation_results,
        "capability_coverage": capability_coverage,
        "partial": partial,
        "index_filter": index_filter,
        "nosql_command": json_safe(nosql_command) if nosql_command is not None else None,
        "nosql_command_database": command_database if nosql_command is not None else None,
        "nosql_command_result": nosql_command_result,
        "nosql_command_error": nosql_command_error,
        "capabilities": capabilities,
    }
    if discovery_collector is not None:
        result["content_discovery"] = discovery_collector.result()
        if server_options_error_detail is not None:
            result["server_options_error_detail"] = server_options_error_detail
    return result


def _base_record(
    *,
    host: str,
    port: int,
    auth_db: str,
    database: str | None,
    collection_targets: list[str],
    show_databases: bool,
    show_collections: bool,
    show_indexes: bool,
    dump_documents: bool,
    dump_limit: int | None,
    query_filter: dict[str, Any] | None,
    projection: dict[str, Any] | None,
    document_selector: Any | None = None,
    index_filter: str | None = None,
    nosql_command: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": int(port),
        "service": "mongodb",
        "auth_db": auth_db,
        "database": database,
        "is_mongodb": False,
        "status": "fail",
        "auth_required": None,
        "auth_required_error": None,
        "provided_credentials": False,
        "provided_credentials_ok": None,
        "credential_state": None,
        "provided_username": None,
        "provided_password": None,
        "defcreds_enabled": False,
        "effective_username": None,
        "credential_attempts": [],
        "credential_capabilities": {},
        "server_version": None,
        "hello": None,
        "show_databases": show_databases,
        "show_databases_limit": None,
        "show_collections": show_collections,
        "show_collections_limit": None,
        "show_indexes": show_indexes,
        "show_indexes_limit": None,
        "collection_targets": collection_targets,
        "dump_documents": dump_documents,
        "dump_limit": dump_limit,
        "dump_safety_limit": _MONGODB_DUMP_SAFETY_LIMIT if dump_documents and dump_limit is None else None,
        "document_selector": document_selector,
        "index_filter": index_filter,
        "query_filter": json_safe(query_filter) if query_filter is not None else None,
        "projection": json_safe(projection) if projection is not None else None,
        "nosql_command": json_safe(nosql_command) if nosql_command is not None else None,
        "nosql_command_database": None,
        "nosql_command_result": None,
        "nosql_command_error": None,
        "database_names": None,
        "database_count": None,
        "collections": [],
        "indexes": [],
        "documents": [],
        "query_documents": [],
        "query_error": None,
        "capabilities": {},
        "elapsed_ms": None,
        "error": None,
    }


def _emit_mongodb_error_detail(record: dict[str, Any], *, debug: bool, debug_emit: Any, cancelled: Any = None) -> None:
    """Emit diagnostic text only; it must never enter machine/debug-event noise."""
    detail = record.get("error_detail")
    if not debug or not detail or not callable(debug_emit):
        return
    if callable(cancelled) and cancelled():
        return
    debug_emit(
        f"mongodb_error_detail host={record.get('host')} port={record.get('port')} "
        f"detail={json.dumps(str(detail), ensure_ascii=False)}"
    )


def _audit_mongodb_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    credential_candidates: list[dict[str, Any]],
    auth_db: str,
    database: str | None,
    show_databases: bool,
    show_collections: bool,
    show_indexes: bool,
    collection_targets: list[str],
    collection_targets_by_database: dict[str | None, list[str]],
    dump_documents: bool,
    dump_limit: int | None,
    query_filter: dict[str, Any] | None,
    projection: dict[str, Any] | None,
    document_selector: Any | None = None,
    index_filter: str | None = None,
    nosql_command: dict[str, Any] | None = None,
    tls: bool = False,
    tls_ca: str | None = None,
    tls_cert_key: str | None = None,
    tls_insecure: bool = False,
    discover: bool = False,
    audit_ctx: Any | None = None,
    session_cache: SessionHandoff | None = None,
    anonymous_bootstrap: dict[str, Any] | None = None,
    data_render_limits: dict[str, int | None] | None = None,
) -> dict[str, Any]:
    attempts = max(1, int(retries) + 1)
    last_error: str | None = None
    last_error_detail: str | None = None
    selected_database = str(database or "").strip() or None
    auth_database = str(auth_db or "admin").strip() or "admin"
    record_template = _base_record(
        host=host,
        port=port,
        auth_db=auth_database,
        database=selected_database,
        collection_targets=collection_targets,
        show_databases=show_databases,
        show_collections=show_collections,
        show_indexes=show_indexes,
        dump_documents=dump_documents,
        dump_limit=dump_limit,
        query_filter=query_filter,
        projection=projection,
        document_selector=document_selector,
        index_filter=index_filter,
        nosql_command=nosql_command,
    )
    if discover:
        record_template["dump_safety_limit"] = None

    # A12 fix: persist credential_attempts across retries so the final fail
    # record still shows what was tried before the connection ultimately died.
    persisted_credential_attempts: list[dict[str, Any]] = []
    cancelled = getattr(audit_ctx, "cancelled", None)
    cancelled = cancelled if callable(cancelled) else None
    publisher = getattr(audit_ctx, "publish_completed_frontier", None)
    for attempt in range(attempts):
        started = time.monotonic()
        client: MongoAuditClient | None = None
        active_client_ref: MongoAuditClient | None = None
        active_client_owned_ref = False
        selected_clients: list[tuple[Any, Any]] = []
        active_lease: SessionLease | None = None
        audit_complete = False
        last_frontier: dict[str, Any] | None = None
        try:
            _check_mongodb_cancelled(cancelled)
            anon_databases: list[str] | None
            anon_error: str | None
            reuse_bootstrap = (
                attempt == 0
                and bool(credential_candidates)
                and selected_database is None
                and anonymous_bootstrap is not None
                and anonymous_bootstrap.get("status") == "auth_required"
                and anonymous_bootstrap.get("auth_required") is True
                and isinstance(anonymous_bootstrap.get("hello"), dict)
                and is_mongodb_hello_response(anonymous_bootstrap["hello"])
            )
            if reuse_bootstrap:
                assert anonymous_bootstrap is not None
                hello = anonymous_bootstrap["hello"]
                version = anonymous_bootstrap.get("server_version")
                anon_databases, anon_error = None, "authentication required"
            else:
                client = _open_client(
                    host,
                    port,
                    timeout,
                    username=None,
                    password=None,
                    auth_db=auth_database,
                    **_mongodb_tls_kwargs(tls, tls_ca, tls_cert_key, tls_insecure),
                )
                _check_mongodb_cancelled(cancelled)
                hello = client.hello()
                _check_mongodb_cancelled(cancelled)
                version = None
                try:
                    info = client.server_info()
                    version = str(info.get("version") or "").strip() or None
                except Exception as exc:
                    note_detection_failure(exc, operation="mongodb_version")
                    version = str(hello.get("version") or "").strip() or None
                _check_mongodb_cancelled(cancelled)
                anon_databases, anon_error = _try_list_databases(client)
                _check_mongodb_cancelled(cancelled)
            # Only the anonymous operation determines this scoped gate. A
            # failed response is not evidence of open access, and successful
            # authentication later cannot turn that failure into a denial.
            anonymous_access = _database_listing_access(anon_databases, anon_error)
            auth_required = None if anonymous_access is None else not anonymous_access
            credential_attempts: list[dict[str, Any]] = []
            selected_credential: dict[str, Any] | None = None
            active_client = client

            def observe_frontier(
                history: list[dict[str, Any]],
                complete: bool,
                *,
                auth_policy: bool | None = auth_required,
                anonymous_error: str | None = anon_error,
                known_hello: dict[str, Any] = hello,
                known_version: str | None = version,
            ) -> None:
                nonlocal last_frontier
                if not callable(publisher):
                    return
                _check_mongodb_cancelled(cancelled)
                sourced = [
                    {
                        **row,
                        "source": credential_candidates[index].get("source")
                        or ("default" if credential_candidates[index].get("default") else "provided"),
                    }
                    for index, row in enumerate(history)
                ]
                last_frontier = _mongodb_credential_frontier(
                    record_template,
                    sourced,
                    complete=complete,
                    auth_required=auth_policy,
                    anon_error=anonymous_error,
                    hello=known_hello,
                    version=known_version,
                )
                if not publisher(last_frontier):
                    raise NestedSchedulerCancelled("cancelled during MongoDB auth/data")

            if credential_candidates:
                ownership_options: dict[str, Any] = (
                    {
                        "selected_clients": selected_clients,
                        "session_cache": session_cache,
                        "frontier_observer": observe_frontier if callable(publisher) else None,
                        "cancelled": cancelled,
                        "metadata_only": not any(
                            (
                                selected_database,
                                show_databases,
                                show_collections,
                                show_indexes,
                                collection_targets,
                                collection_targets_by_database,
                                dump_documents,
                                query_filter is not None,
                                projection is not None,
                                document_selector is not None,
                                index_filter,
                                nosql_command is not None,
                                discover,
                            )
                        ),
                    }
                    if _try_credentials is _TRY_CREDENTIALS_ORIGINAL
                    else {}
                )
                selected_credential, credential_attempts = _try_credentials(
                    host,
                    port,
                    timeout,
                    auth_db=auth_database,
                    credential_candidates=credential_candidates,
                    **ownership_options,
                    **_mongodb_tls_kwargs(tls, tls_ca, tls_cert_key, tls_insecure),
                )
                _check_mongodb_cancelled(cancelled)
                # A12: cache the attempt log immediately after _try_credentials
                # returns, before any subsequent step can raise and lose it.
                if credential_attempts:
                    persisted_credential_attempts = list(credential_attempts)
                if selected_credential is not None:
                    retained = selected_clients.pop(0) if selected_clients else None
                    active_lease = retained[1] if retained is not None else None
                    active_client = (
                        retained[0]
                        if retained is not None
                        else _open_client(
                            host,
                            port,
                            timeout,
                            username=str(selected_credential.get("username") or ""),
                            password=None
                            if selected_credential.get("password") is None
                            else str(selected_credential.get("password")),
                            auth_db=auth_database,
                            **_mongodb_tls_kwargs(tls, tls_ca, tls_cert_key, tls_insecure),
                        )
                    )
                    # A10 fix: mirror ownership onto the outer refs so the finally
                    # block can close the credentialed client if _collect_mongodb_data
                    # (or anything after it) raises. Without this, active_client
                    # leaked pymongo topology/monitor threads under exceptions.
                    active_client_ref = active_client
                    active_client_owned_ref = True
                    selected_implementation = (selected_credential.get("credential_capabilities") or {}).get(
                        "server_implementation"
                    )
                    if version is None and isinstance(selected_implementation, dict):
                        version = selected_implementation.get("version")
                    if version is None:
                        try:
                            authenticated_info = active_client.server_info()
                            version = str(authenticated_info.get("version") or "").strip() or None
                        except Exception:
                            pass
                    _check_mongodb_cancelled(cancelled)
                    database_names, database_error = _try_list_databases(active_client)
                    _check_mongodb_cancelled(cancelled)
                    status = "weak_default_creds" if selected_credential.get("default") else "valid_credentials"
                    effective_username = selected_credential.get("username")
                    effective_password = selected_credential.get("password")
                elif anon_databases is not None:
                    database_names = anon_databases
                    database_error = None
                    status = (
                        "invalid_credentials_anonymous"
                        if credential_attempts
                        and all(item.get("credential_state") == "invalid" for item in credential_attempts)
                        else "open_no_auth"
                    )
                    effective_username = credential_candidates[0].get("username")
                    effective_password = credential_candidates[0].get("password")
                    auth_required = False
                else:
                    database_names = None
                    database_error = anon_error or "authentication required"
                    # A7 fix: if every credential attempt was actually a network
                    # transient (nothing reached the server verdict), do NOT
                    # advertise "auth_required with N failed credentials". Report
                    # the underlying transport failure so the operator can retry.
                    non_transient_attempts = [item for item in credential_attempts if not item.get("transient")]
                    if credential_attempts and not non_transient_attempts:
                        first_error = credential_attempts[0].get("error") or "connection failed"
                        raise ConnectionError(first_error)
                    status = "auth_required"
                    effective_username = credential_candidates[0].get("username")
                    effective_password = credential_candidates[0].get("password")
            elif anon_databases is not None:
                database_names = anon_databases
                database_error = None
                status = "open_no_auth"
                effective_username = None
                effective_password = None
                auth_required = False
            else:
                database_names = None
                database_error = anon_error or "authentication required"
                status = "auth_required" if auth_required else "fail"
                effective_username = None
                effective_password = None

            allow_data_actions = status in _MONGODB_DEEP_STATUSES
            discovery_collector = (
                DiscoveryCollector(
                    "mongodb",
                    audit_ctx,
                    {"status": status, "provided_credentials_ok": selected_credential is not None},
                )
                if discover and audit_ctx is not None and allow_data_actions
                else None
            )
            # No credential was accepted after a protected cached bootstrap:
            # the empty collector is pure (no selected DB or enabled actions).
            # Successful credentials always own their independently verified SDK
            # client; an async client is never moved to this sync worker.
            if allow_data_actions:
                assert active_client is not None
            data_checkpoint: MongoDataCheckpoint | None = None
            checkpoint_opener = getattr(audit_ctx, "open_completed_data_checkpoint", None)
            ordinary_dump = dump_documents and not bool(
                getattr(getattr(audit_ctx, "args", None), "_discover_implicit_dump", False)
            )
            data_requested = bool(
                show_databases
                or show_collections
                or show_indexes
                or index_filter
                or collection_targets
                or collection_targets_by_database
                or ordinary_dump
                or query_filter is not None
                or nosql_command is not None
            )
            anonymous_data = allow_data_actions and selected_credential is None and anonymous_access is True
            if anonymous_data and data_requested and callable(publisher):
                history = last_frontier.get("credential_attempts") if last_frontier is not None else []
                last_frontier = _mongodb_anonymous_data_frontier(
                    record_template,
                    history if isinstance(history, list) else [],
                    hello=hello,
                    version=version,
                )
                if not publisher(last_frontier):
                    raise NestedSchedulerCancelled("cancelled during MongoDB anonymous data")
            if (
                allow_data_actions
                and data_requested
                and callable(checkpoint_opener)
                and last_frontier is not None
                and (selected_credential is not None or anonymous_data)
            ):
                requested = set()
                if show_collections or collection_targets or dump_documents or query_filter is not None:
                    requested.add("collections")
                if show_indexes or index_filter:
                    requested.add("indexes")
                if ordinary_dump:
                    requested.add("documents")
                if query_filter is not None:
                    requested.add("query_documents")
                resource = checkpoint_opener(
                    last_frontier,
                    partial(
                        MongoDataCheckpoint,
                        requested=frozenset(requested),
                        database_names=database_names,
                        database_access=_database_listing_access(database_names, database_error),
                        show_databases=show_databases,
                        render_limits=data_render_limits,
                        request_context={
                            "query_filter": record_template.get("query_filter"),
                            "projection": record_template.get("projection"),
                            "nosql_command": record_template.get("nosql_command"),
                            "nosql_command_database": (selected_database or "admin")
                            if nosql_command is not None
                            else None,
                        },
                    ),
                )
                if resource is not None:
                    if not isinstance(resource, MongoDataCheckpoint):
                        raise ValueError("invalid Mongo completed-data checkpoint")
                    data_checkpoint = resource
            collector_options: dict[str, Any] = {}
            if cancelled is not None:
                collector_options["cancelled"] = cancelled
            if data_checkpoint is not None:
                collector_options["data_checkpoint"] = data_checkpoint
            data = _collect_mongodb_data(
                cast(MongoAuditClient, active_client),
                database_names=database_names,
                selected_database=selected_database,
                collection_targets=collection_targets if allow_data_actions else [],
                collection_targets_by_database=collection_targets_by_database if allow_data_actions else {},
                show_databases=show_databases if allow_data_actions else False,
                show_collections=show_collections if allow_data_actions else False,
                show_indexes=show_indexes if allow_data_actions else False,
                dump_documents=dump_documents if allow_data_actions else False,
                dump_limit=dump_limit if allow_data_actions else None,
                query_filter=query_filter if allow_data_actions else None,
                projection=projection if allow_data_actions else None,
                index_filter=index_filter if allow_data_actions else None,
                nosql_command=nosql_command if allow_data_actions else None,
                discovery_collector=discovery_collector,
                database_error=database_error,
                **collector_options,
            )
            _check_mongodb_cancelled(cancelled)
            explicit_attempts = [item for item in credential_attempts if not item.get("default")]
            credential_state = (
                "valid"
                if any(item.get("credential_state") == "valid" for item in explicit_attempts)
                else "invalid"
                if explicit_attempts and all(item.get("credential_state") == "invalid" for item in explicit_attempts)
                else "unverified"
                if explicit_attempts
                else None
            )
            record = dict(record_template)
            record.update(data)
            record.update(
                {
                    "timestamp": utc_now_iso(),
                    "is_mongodb": True,
                    "status": status,
                    "auth_required": auth_required,
                    "auth_required_error": anon_error if auth_required is None else None,
                    "provided_credentials": bool(credential_candidates),
                    "provided_username": effective_username if credential_candidates else None,
                    "provided_password": effective_password if credential_candidates else None,
                    # A11 fix: reflect actual attempts, not whether the caller
                    # *supplied* defaults. If the user's own credential succeeded
                    # first, the defcreds probes were never exercised and the
                    # report should not claim defcreds coverage.
                    "defcreds_enabled": any(bool(item.get("default")) for item in credential_attempts),
                    "effective_username": effective_username if selected_credential is not None else None,
                    "credential_attempts": credential_attempts,
                    "credential_capabilities": dict(selected_credential.get("credential_capabilities") or {})
                    if selected_credential is not None
                    else {},
                    "provided_credentials_ok": (
                        True if credential_state == "valid" else False if credential_state == "invalid" else None
                    ),
                    "credential_state": credential_state,
                    "server_version": version,
                    "hello": hello,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": data.get("query_error") or data.get("nosql_command_error") or database_error,
                }
            )
            audit_complete = True
            return record
        except (MongoNotMongoError, MongoDependencyError) as exc:
            note_detection_failure(exc, operation="mongodb_detect")
            # A9 fix: fail-fast on terminal classifications. A non-MongoDB
            # endpoint (banner does not match) or a missing pymongo install
            # will never succeed on a retry — burning the retry budget just
            # multiplies latency across large scans.
            last_error = normalize_mongodb_error(exc)
            last_error_detail = str(exc)
            break
        except NestedSchedulerCancelled as exc:
            if last_frontier is not None:
                raise _MongoFrontierCancelled(str(exc), last_frontier) from exc
            raise
        except Exception as exc:
            note_detection_failure(exc, operation="mongodb_detect")
            _check_mongodb_cancelled(cancelled)
            if is_legacy_wire_error(exc):
                try:
                    legacy_hello = probe_legacy_mongodb_hello(
                        host,
                        port,
                        timeout=timeout,
                        tls=tls,
                        tls_ca_file=tls_ca,
                        tls_certificate_key_file=tls_cert_key,
                        tls_insecure=tls_insecure,
                    )
                except Exception as legacy_error:
                    note_detection_failure(legacy_error, operation="mongodb_legacy_hello")
                    legacy_hello = None
                if legacy_hello is not None:
                    record = dict(record_template)
                    record.update(
                        {
                            "timestamp": utc_now_iso(),
                            "is_mongodb": True,
                            "detection_status": "confirmed",
                            "detection_signals": ["legacy_ismaster_wire_reply"],
                            "status": "legacy_wire_unsupported",
                            "auth_required": None,
                            "credential_state": "unverified" if credential_candidates else None,
                            "credential_verification_status": "unavailable",
                            "credential_verification_reason": "legacy wire protocol is unsupported by installed PyMongo",
                            "credential_attempts": [],
                            "server_version": None,
                            "hello": legacy_hello,
                            "error": "installed PyMongo cannot authenticate to this legacy MongoDB wire version",
                        }
                    )
                    return record
            last_error = normalize_mongodb_error(exc)
            last_error_detail = str(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))
        finally:
            if client is not None:
                client.close()
            if active_client_owned_ref and active_client_ref is not None:
                if active_lease is not None and session_cache is not None:
                    session_cache.finish(active_lease, keep=audit_complete)
                else:
                    close_quietly(active_client_ref)
            for unused_client, unused_lease in selected_clients:
                if unused_lease is not None and session_cache is not None:
                    session_cache.finish(unused_lease)
                else:
                    close_quietly(unused_client)

    record = dict(record_template)
    record.update(
        {
            "timestamp": utc_now_iso(),
            "status": "fail",
            "is_mongodb": False,
            "error": last_error or "connection failed",
            "error_detail": last_error_detail,
            # A12 fix: surface any credential probes that reached the server
            # before the terminal failure — otherwise the final record silently
            # loses evidence of what was tried.
            "credential_attempts": persisted_credential_attempts,
        }
    )
    return record


def _audit_mongodb_host_stage(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    credential_candidates: list[dict[str, Any]],
    auth_db: str,
    database: str | None,
    show_databases: bool,
    show_collections: bool,
    show_indexes: bool,
    collection_targets: list[str],
    collection_targets_by_database: dict[str | None, list[str]],
    dump_documents: bool,
    dump_limit: int | None,
    query_filter: dict[str, Any] | None,
    projection: dict[str, Any] | None,
    document_selector: Any | None = None,
    index_filter: str | None = None,
    nosql_command: dict[str, Any] | None = None,
    show_databases_limit: int | None = None,
    show_collections_limit: int | None = None,
    show_indexes_limit: int | None = None,
    tls: bool = False,
    tls_ca: str | None = None,
    tls_cert_key: str | None = None,
    tls_insecure: bool = False,
    *,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
    discover: bool = False,
    audit_ctx: Any | None = None,
    lifecycle_state: Any | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    bootstrap_options: dict[str, Any] = {}
    if callable(getattr(audit_ctx, "open_completed_data_checkpoint", None)):
        bootstrap_options["data_render_limits"] = {
            "show_databases_limit": show_databases_limit,
            "show_collections_limit": show_collections_limit,
            "show_indexes_limit": show_indexes_limit,
        }
    if isinstance(lifecycle_state, MongoLifecycleState):
        bootstrap_options["session_cache"] = lifecycle_state.sessions
    if isinstance(lifecycle_state, MongoLifecycleState) and run_deep_checks and credential_candidates and not database:
        key = _mongo_session_key(
            host,
            port,
            timeout,
            None,
            None,
            str(auth_db or "admin").strip() or "admin",
            tls,
            tls_ca,
            tls_cert_key,
            tls_insecure,
        )
        proof = lifecycle_state.take_bootstrap(key)
        if proof is not None:
            bootstrap_options["anonymous_bootstrap"] = proof
    try:
        record = _audit_mongodb_host(
            host,
            port,
            timeout,
            retries,
            credential_candidates,
            auth_db,
            database,
            show_databases if run_deep_checks else False,
            show_collections if run_deep_checks else False,
            show_indexes if run_deep_checks else False,
            collection_targets if run_deep_checks else [],
            collection_targets_by_database if run_deep_checks else {},
            dump_documents if run_deep_checks else False,
            dump_limit if run_deep_checks else None,
            query_filter if run_deep_checks else None,
            projection if run_deep_checks else None,
            document_selector if run_deep_checks else None,
            index_filter if run_deep_checks else None,
            nosql_command if run_deep_checks else None,
            tls=tls,
            tls_ca=tls_ca,
            tls_cert_key=tls_cert_key,
            tls_insecure=tls_insecure,
            discover=discover and run_deep_checks,
            audit_ctx=audit_ctx,
            **bootstrap_options,
        )
    except _MongoFrontierCancelled as exc:
        record = {
            **exc.frontier,
            "cancelled": True,
            "partial": True,
            "error": str(exc),
            "deep_error": str(exc),
            "detection_preserved": True,
            "operational_failure": True,
            "credential_stop_reason": "cancelled",
        }
    if isinstance(lifecycle_state, MongoLifecycleState) and not run_deep_checks and not credential_candidates:
        lifecycle_state.remember_bootstrap(
            _mongo_session_key(
                host,
                port,
                timeout,
                None,
                None,
                str(auth_db or "admin").strip() or "admin",
                tls,
                tls_ca,
                tls_cert_key,
                tls_insecure,
            ),
            record,
        )
    record["show_databases_limit"] = show_databases_limit if run_deep_checks else None
    record["show_collections_limit"] = show_collections_limit if run_deep_checks else None
    record["show_indexes_limit"] = show_indexes_limit if run_deep_checks else None
    result = dict(record)
    status = str(result.get("status") or "fail")
    is_mongodb = bool(result.get("is_mongodb"))
    attempts = max(1, int(retries) + 1)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    _emit_mongodb_error_detail(
        result, debug=debug, debug_emit=debug_emit, cancelled=getattr(audit_ctx, "cancelled", None)
    )
    telemetry = StageTelemetryBuilder(host=host, port=port, attempts=attempts, debug=debug, debug_emit=debug_emit)

    detect_result = "ok" if is_mongodb else ("error" if status == "fail" else "skip")
    detect_error = str(result.get("error") or "") if detect_result == "error" else None
    telemetry.stage(_STAGE_DETECT_PROTOCOL, detect_result, detect_error, 0)
    auth_result = "ok" if is_mongodb and status in _MONGODB_DEEP_STATUSES.union({"auth_required"}) else detect_result
    telemetry.stage(_STAGE_AUTH_INFERENCE, auth_result, detect_error if auth_result == "error" else None, 0)
    if run_deep_checks and status in _MONGODB_DEEP_STATUSES:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "ok", None, 0)
        data_error = str(result.get("query_error") or result.get("nosql_command_error") or "") or None
        telemetry.stage(_STAGE_DATA, "error" if data_error else "ok", data_error, elapsed_ms)
    else:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "skip", "deep checks disabled", 0)
        telemetry.stage(_STAGE_DATA, "skip", "deep checks disabled", 0)

    durations = {str(item.get("stage_name") or ""): int(item.get("duration_ms") or 0) for item in telemetry.stages}
    telemetry.debug(
        f"stage_timing_summary status={status} attempts=1/{attempts} "
        f"detect_ms={durations.get(_STAGE_DETECT_PROTOCOL, 0)} "
        f"auth_ms={durations.get(_STAGE_AUTH_INFERENCE, 0)} "
        f"capabilities_ms={durations.get(_STAGE_ACCESS_CAPABILITIES, 0)} "
        f"data_ms={durations.get(_STAGE_DATA, 0)} total_ms={elapsed_ms}"
    )
    return telemetry.attach(result, status=status, total_ms=elapsed_ms)


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{_MONGODB_TAG:<8}\t{host}\t{port}\t"


def _caps_suffix(record: dict[str, Any]) -> str:
    database_count = record.get("database_count")
    collections = record.get("collections")
    collection_count = record.get("collection_count")
    if not isinstance(collection_count, int):
        collection_count = len(collections) if isinstance(collections, list) else None
    return f"(DBs:{format_count_value(database_count)}) (collections:{format_count_value(collection_count)})"


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    auth_required = record.get("auth_required")
    auth_required_text = "True" if auth_required is True else "False" if auth_required is False else "unknown"
    if output_format == "json":
        return json.dumps(
            {
                "timestamp": record.get("timestamp"),
                "type": "detect",
                "service": "mongodb",
                "host": record.get("host"),
                "port": record.get("port"),
                "detected": bool(record.get("is_mongodb")),
                "auth_required": auth_required,
                "server_version": record.get("server_version"),
            },
            ensure_ascii=False,
        )
    version = str(record.get("server_version") or "-")
    return f"{_nxc_prefix(record)} [*] MongoDB Service (auth required:{auth_required_text}) (version:{version})"


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)
    status = str(record.get("status") or "fail")
    prefix = _nxc_prefix(record)
    if status == "open_no_auth":
        return ""
    if status == "weak_default_creds":
        if len(_credential_attempt_rows(record)) > 1:
            return ""
        username = str(record.get("effective_username") or "-")
        password = str(record.get("provided_password") or "")
        return f"{prefix} [+] {username}:{password} {_caps_suffix(record)}"
    if status == "valid_credentials":
        if len(_credential_attempt_rows(record)) > 1:
            return ""
        username = str(record.get("effective_username") or record.get("provided_username") or "-")
        provided_password = record.get("provided_password")
        password_text = "<empty>" if provided_password == "" else str(provided_password or "")
        return f"{prefix} [+] {username}:{password_text} {_caps_suffix(record)}"
    if status == "invalid_credentials_anonymous":
        if len(_credential_attempt_rows(record)) > 1:
            return ""
        username = str(record.get("provided_username") or "-")
        provided_password = record.get("provided_password")
        password_text = "<empty>" if provided_password == "" else str(provided_password or "")
        return f"{prefix} [!] invalid credentials {username}:{password_text}; anonymous access still available {_caps_suffix(record)}"
    if status == "auth_required":
        attempts = _credential_attempt_rows(record)
        if (
            len(attempts) > 1
            or record.get("credential_state") == "unverified"
            or any(item.get("ok") is None or item.get("credential_state") == "unverified" for item in attempts)
        ):
            return ""
        if record.get("provided_credentials"):
            username = str(record.get("provided_username") or "-")
            provided_password = record.get("provided_password")
            password_text = "<empty>" if provided_password == "" else str(provided_password or "")
            return f"{prefix} [-] {username}:{password_text}"
        return ""
    if status == "legacy_wire_unsupported":
        return f"{prefix} [*] credential verification unavailable (reason:legacy MongoDB wire protocol)"
    err = _clip(str(record.get("error") or "connection failed"), 96)
    return f"{prefix} [!] connection failed err={err}"


def _credential_attempt_rows(record: dict[str, Any]) -> list[dict[str, Any]]:
    runtime_attempts = record.get("attempted_credentials")
    if isinstance(runtime_attempts, list) and runtime_attempts:
        return _generic_credential_attempt_rows(runtime_attempts)
    attempts = record.get("credential_attempts")
    if isinstance(attempts, list) and attempts:
        return [item for item in attempts if isinstance(item, dict)]
    return _generic_credential_attempt_rows(record.get("attempted_credentials"))


def _generic_credential_attempt_rows(attempted_credentials: Any) -> list[dict[str, Any]]:
    if not isinstance(attempted_credentials, list):
        return []
    rows: list[dict[str, Any]] = []
    for item in attempted_credentials:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "")
        rows.append(
            {
                "username": item.get("username"),
                "password": item.get("password"),
                "source": item.get("source", "provided"),
                "credential_capabilities": item.get("credential_capabilities"),
                "ok": status in {"open_no_auth", "valid_credentials", "weak_default_creds"},
                "default": item.get("source") == "default",
                "error": status or None,
                "credential_state": item.get("credential_state")
                or (
                    "valid"
                    if status in {"valid_credentials", "weak_default_creds"}
                    else "invalid"
                    if status == "invalid_credentials_anonymous"
                    else "unverified"
                ),
            }
        )
    return rows


def _format_credential_attempts_records(record: dict[str, Any], output_format: str) -> list[str]:
    attempts = _credential_attempt_rows(record)
    if output_format == "json":
        return []
    inconclusive = sum(1 for item in attempts if item.get("ok") is None or item.get("credential_state") == "unverified")
    if len(attempts) < 2 and not inconclusive:
        return []
    prefix = _nxc_prefix(record)
    lines: list[str] = []
    selected_username = record.get("effective_username")
    selected_password = record.get("provided_password")
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        if attempt.get("ok") is None or attempt.get("credential_state") == "unverified":
            continue
        username = str(attempt.get("username") or "-")
        password = attempt.get("password")
        password_text = "<empty>" if password == "" else str(password or "")
        if attempt.get("ok"):
            selected = attempt.get("username") == selected_username and password == selected_password
            suffix = _caps_suffix(attempt_capabilities(record, attempt, selected=selected))
            lines.append(f"{prefix} [+] {username}:{password_text} {suffix}")
        else:
            lines.append(f"{prefix} [-] {username}:{password_text}")
    if inconclusive:
        lines.append(f"{prefix} [*] {inconclusive} credential check(s) inconclusive; see --debug/JSON")
    return lines


def _format_databases_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if record.get("_mongodb_data_checkpoint_streamed"):
        return []
    names = record.get("database_names")
    if not isinstance(names, list):
        return []
    raw_limit = record.get("show_databases_limit")
    limit = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else None
    meta = limit_metadata(names, limit)
    displayed_names = limit_sequence(names, limit)
    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "databases",
                    "service": "mongodb",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "databases": displayed_names,
                    "databases_shown": meta["shown"],
                    "databases_limit": meta["limit"],
                    "databases_truncated": meta["truncated"],
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    if limit is not None and len(names) > len(displayed_names):
        header = f"{prefix} [*] Databases (showing:{len(displayed_names)} of {len(names)})"
    else:
        header = f"{prefix} [*] Databases"
    return [header] + [f"{prefix} {name}" for name in displayed_names]


def _format_collections_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if record.get("_mongodb_data_checkpoint_streamed"):
        return []
    rows = record.get("collections")
    if not isinstance(rows, list) or not rows:
        return []
    raw_limit = record.get("show_collections_limit")
    limit = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else None
    meta = limit_metadata(rows, limit)
    displayed_rows = limit_sequence(rows, limit)
    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "collections",
                    "service": "mongodb",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "collections": displayed_rows,
                    "collections_shown": meta["shown"],
                    "collections_limit": meta["limit"],
                    "collections_truncated": meta["truncated"],
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    if limit is not None and len(rows) > len(displayed_rows):
        lines = [f"{prefix} [*] Collections (showing:{len(displayed_rows)} of {len(rows)})"]
    else:
        lines = [f"{prefix} [*] Collections"]
    for row in displayed_rows:
        count = row.get("documents") if isinstance(row, dict) else None
        count_text = format_count_value(count)
        lines.append(f"{prefix} {row.get('database')}.{row.get('collection')} (documents:{count_text})")
    return lines


def _format_indexes_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if record.get("_mongodb_data_checkpoint_streamed"):
        return []
    rows = record.get("indexes")
    if not isinstance(rows, list) or not rows:
        return []
    raw_limit = record.get("show_indexes_limit")
    limit = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else None
    meta = limit_metadata(rows, limit)
    displayed_rows = limit_sequence(rows, limit)
    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "indexes",
                    "service": "mongodb",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "indexes": displayed_rows,
                    "indexes_shown": meta["shown"],
                    "indexes_limit": meta["limit"],
                    "indexes_truncated": meta["truncated"],
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    if limit is not None and len(rows) > len(displayed_rows):
        lines = [f"{prefix} [*] Indexes (showing:{len(displayed_rows)} of {len(rows)})"]
    else:
        lines = [f"{prefix} [*] Indexes"]
    for row in displayed_rows:
        index = row.get("index") if isinstance(row, dict) else {}
        index_name = index.get("name") if isinstance(index, dict) else "-"
        lines.append(f"{prefix} {row.get('database')}.{row.get('collection')} index={index_name}")
    return lines


def _format_documents_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if record.get("_mongodb_data_checkpoint_streamed"):
        return []
    rows = record.get("documents")
    if not isinstance(rows, list) or not rows:
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "documents_dump",
                    "service": "mongodb",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "documents": rows,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Dump Documents"]
    for row in rows:
        payload = _document_preview(row.get("document"))
        lines.append(f"{prefix} {row.get('database')}.{row.get('collection')}:{payload}")
    return lines


def _format_query_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if record.get("_mongodb_data_checkpoint_streamed"):
        return []
    rows = record.get("query_documents")
    error = record.get("query_error")
    if not rows and not error:
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "query",
                    "service": "mongodb",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "query": record.get("query_filter"),
                    "documents": rows or [],
                    "error": error,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Query"]
    if error:
        lines.append(f"{prefix} [!] query failed err={_clip(str(error), 120)}")
    for row in rows or []:
        payload = _document_preview(row.get("document"))
        lines.append(f"{prefix} {row.get('database')}.{row.get('collection')}:{payload}")
    return lines


def _format_partial_operation_records(record: dict[str, Any], output_format: str) -> list[str]:
    """Make per-database/collection failures visible in manual text output."""

    if record.get("_mongodb_data_checkpoint_streamed"):
        return []
    raw_results = record.get("operation_results")
    if not isinstance(raw_results, list):
        return []
    failures = [item for item in raw_results if isinstance(item, dict) and item.get("ok") is False]
    if not failures or output_format == "json":
        return []
    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [!] partial MongoDB data: {len(failures)} operation(s) failed"]
    for item in failures[:20]:
        target = ".".join(
            str(value) for value in (item.get("database"), item.get("collection")) if value not in (None, "")
        )
        target_suffix = f" target={target}" if target else ""
        lines.append(
            f"{prefix} [!] {item.get('operation') or 'operation'}{target_suffix} "
            f"err={_clip(str(item.get('error') or 'denied'), 120)}"
        )
    if len(failures) > 20:
        lines.append(f"{prefix} [!] ... {len(failures) - 20} more failed operation(s)")
    return lines


def _format_nosql_command_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if record.get("_mongodb_data_checkpoint_streamed"):
        return []
    command = record.get("nosql_command")
    result = record.get("nosql_command_result")
    error = record.get("nosql_command_error")
    if command is None and result is None and not error:
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "mongo_command",
                    "service": "mongodb",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "database": record.get("nosql_command_database"),
                    "command": command,
                    "result": result,
                    "error": error,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    database = str(record.get("nosql_command_database") or "admin")
    command_text = json.dumps(command or {}, ensure_ascii=False, separators=(",", ":"))
    lines = [f"{prefix} [*] Mongo Command database={database} command={_clip(command_text, 160)}"]
    if error:
        lines.append(f"{prefix} [!] command failed err={_clip(str(error), 160)}")
    elif result is not None:
        payload = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        lines.append(f"{prefix} {_clip(payload, 240)}")
    return lines


def _render_colored_mongodb_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag=_MONGODB_TAG,
        include_auth_required=False,
        booleans=(
            BooleanColorRule(
                "auth required", true_color="bright_green", false_color="true_red", unknown_color="orange"
            ),
        ),
        counts=(
            CountColorRule("DBs", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("collections", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("documents", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
        regexes=(
            RegexColorRule(r"\d+ credential check\(s\) inconclusive", "orange"),
            RegexColorRule(r"credential verification unavailable", "orange"),
            RegexColorRule(r"legacy MongoDB wire protocol", "orange"),
        ),
    ):
        return True
    if line.startswith(_MONGODB_TAG) and "\t" in line:
        return render_tagged_detail_line(
            console, line, tag=_MONGODB_TAG, default_color="orange", resource_counts=("documents",)
        )
    return False


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    return merge_stage_records(detect_record, deep_record)


def _open_client_for_successful_record(
    record: dict[str, Any],
    *,
    timeout: float,
    auth_db: str,
    tls: bool = False,
    tls_ca: str | None = None,
    tls_cert_key: str | None = None,
    tls_insecure: bool = False,
) -> MongoAuditClient:
    status = str(record.get("status") or "")
    if status == "open_no_auth":
        return _open_client(
            str(record.get("host") or ""),
            int(record.get("port") or 0),
            timeout,
            username=None,
            password=None,
            auth_db=auth_db,
            **_mongodb_tls_kwargs(tls, tls_ca, tls_cert_key, tls_insecure),
        )
    if status in {"valid_credentials", "weak_default_creds"}:
        return _open_client(
            str(record.get("host") or ""),
            int(record.get("port") or 0),
            timeout,
            username=str(record.get("effective_username") or record.get("provided_username") or ""),
            password=None if record.get("provided_password") is None else str(record.get("provided_password")),
            auth_db=auth_db,
            **_mongodb_tls_kwargs(tls, tls_ca, tls_cert_key, tls_insecure),
        )
    raise RuntimeError(f"mongodb shell requires successful access/auth, got status={status}")


def _run_mongodb_nosql_shell_session(
    client: MongoAuditClient,
    *,
    initial_database: str,
    input_func: Callable[[str], str],
    emit_line: Callable[[str], None],
) -> int:
    database = str(initial_database or "admin").strip() or "admin"
    while True:
        try:
            raw = input_func(f"mongodb:{database}> ")
        except EOFError:
            break
        line = str(raw or "").strip()
        if not line:
            continue
        if line.lower() in {"exit", "quit"}:
            break
        if line.lower().startswith("use "):
            next_database = line[4:].strip()
            if not next_database:
                emit_line("[!] database name is required")
                continue
            database = next_database
            emit_line(f"[*] switched to db {database}")
            continue
        command, error = _parse_json_object(line, field_name="command")
        if error:
            emit_line(f"[!] {error}")
            continue
        try:
            result = client.run_command(database, command or {})
            emit_line(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
        except Exception as exc:
            emit_line(f"[!] command failed err={_clip(normalize_mongodb_error(exc), 160)}")
    return 0


def _run_mongodb_nosql_shell(
    *,
    host: str,
    port: int,
    timeout: float,
    retries: int,
    credential_candidates: list[dict[str, Any]],
    auth_db: str,
    database: str | None,
    emit_line: Callable[[str], None],
    shell_emit_line: Callable[[str], None],
    input_func: Callable[[str], str] = input,
    tls: bool = False,
    tls_ca: str | None = None,
    tls_cert_key: str | None = None,
    tls_insecure: bool = False,
) -> int:
    record = _audit_mongodb_host(
        host,
        port,
        timeout,
        retries,
        credential_candidates,
        auth_db,
        database,
        False,
        False,
        False,
        [],
        {},
        False,
        None,
        None,
        None,
        tls=tls,
        tls_ca=tls_ca,
        tls_cert_key=tls_cert_key,
        tls_insecure=tls_insecure,
    )
    if bool(record.get("is_mongodb")):
        emit_line(_format_detect_record(record, "txt"))
    record_line = _format_record(record, "txt")
    if record_line:
        emit_line(record_line)
    if str(record.get("status") or "") not in _MONGODB_DEEP_STATUSES:
        return 1
    client = _open_client_for_successful_record(
        record,
        timeout=timeout,
        auth_db=auth_db,
        tls=tls,
        tls_ca=tls_ca,
        tls_cert_key=tls_cert_key,
        tls_insecure=tls_insecure,
    )
    try:
        return _run_mongodb_nosql_shell_session(
            client,
            initial_database=database or "admin",
            input_func=input_func,
            emit_line=shell_emit_line,
        )
    finally:
        client.close()


__all__ = [
    "_audit_mongodb_host",
    "_format_detect_record",
    "_format_record",
    "_format_credential_attempts_records",
]


# Typed runner boundary -----------------------------------------------------
host_stage = _audit_mongodb_host_stage
