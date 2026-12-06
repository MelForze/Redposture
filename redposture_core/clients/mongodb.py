"""MongoDB client helpers used by the MongoDB audit stage."""

from __future__ import annotations

import base64
import json
import re
import socket
import ssl
import struct
import time
from collections.abc import Callable, Iterable
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from typing import Any
from urllib.parse import quote

from ..detect_failures import mark_detection_failure_incomplete, note_detection_failure
from ..discovery_spool import SpoolingRecords
from ..discovery_values import DiskBackedText
from ..scheduler import NestedSchedulerCancelled

_DEFAULT_SERVER_SELECTION_MS = 1000
_SYSTEM_DATABASES = {"admin", "config", "local"}
_SCAN_FACTORY: ContextVar[Any] = ContextVar("mongodb_scan_factory", default=None)


@contextmanager
def scan_client_factory(factory: Any):
    token = _SCAN_FACTORY.set(factory)
    try:
        yield
    finally:
        _SCAN_FACTORY.reset(token)


class MongoDependencyError(RuntimeError):
    """Raised when pymongo is unavailable at runtime."""


class MongoClientError(RuntimeError):
    """Normalized MongoDB client error."""


class MongoPartialReadError(MongoClientError):
    """A cursor failed after returning useful documents."""

    def __init__(self, documents: list[dict[str, Any]], cause: Exception) -> None:
        super().__init__(normalize_mongodb_error(cause))
        self.documents = documents


class MongoBudgetStop(MongoPartialReadError):
    """Discovery stopped by its requested budget after preserving documents."""


class MongoAuthError(MongoClientError):
    """Normalized MongoDB auth/permission error."""


class MongoNotMongoError(MongoClientError):
    """Raised when the endpoint does not look like MongoDB."""


def is_mongodb_hello_response(result: Any) -> bool:
    """Return whether *result* has a MongoDB-specific hello/isMaster shape.

    ``{"ok": 1}`` is a generic command acknowledgement and is insufficient.
    A real hello response advertises a coherent wire-version range and at
    least one topology/role field defined by MongoDB's handshake protocol.
    """

    if not isinstance(result, dict):
        return False
    ok = result.get("ok")
    if isinstance(ok, bool) or not isinstance(ok, (int, float)) or ok != 1:
        return False
    minimum = result.get("minWireVersion")
    maximum = result.get("maxWireVersion")
    if (
        not isinstance(minimum, int)
        or isinstance(minimum, bool)
        or not isinstance(maximum, int)
        or isinstance(maximum, bool)
        or minimum < 0
        or maximum < minimum
        or maximum > 10_000
    ):
        return False
    return any(
        key in result
        for key in (
            "isWritablePrimary",
            "ismaster",
            "secondary",
            "arbiterOnly",
            "setName",
            "msg",
            "topologyVersion",
        )
    )


def is_legacy_wire_error(exc: BaseException) -> bool:
    """PyMongo 4 refuses servers whose handshake advertises wire < 8."""

    message = str(exc).lower()
    return "reports wire version" in message and "requires at least" in message


def probe_legacy_mongodb_hello(
    host: str,
    port: int,
    *,
    timeout: float,
    tls: bool = False,
    tls_ca_file: str | None = None,
    tls_certificate_key_file: str | None = None,
    tls_insecure: bool = False,
) -> dict[str, Any] | None:
    """Read a bounded unauthenticated OP_QUERY isMaster reply for legacy detection.

    This is only used after PyMongo reports its unsupported wire floor. It does
    not authenticate or imply that any application data is accessible.
    """

    from bson import BSON

    document = BSON.encode({"isMaster": 1})
    body = struct.pack("<i", 0) + b"admin.$cmd\0" + struct.pack("<ii", 0, 1) + document
    request = struct.pack("<iiii", 16 + len(body), 1, 0, 2004) + body

    def read_exact(conn: socket.socket | ssl.SSLSocket, length: int) -> bytes:
        result = bytearray()
        while len(result) < length:
            part = conn.recv(length - len(result))
            if not part:
                raise ConnectionError("truncated MongoDB reply")
            result.extend(part)
        return bytes(result)

    with socket.create_connection((host, port), timeout=timeout) as raw:
        raw.settimeout(timeout)
        connection: socket.socket
        if tls:
            context = ssl.create_default_context(cafile=tls_ca_file)
            if tls_insecure:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            if tls_certificate_key_file:
                context.load_cert_chain(tls_certificate_key_file)
            connection = context.wrap_socket(raw, server_hostname=host)
        else:
            connection = raw
        with connection:
            connection.sendall(request)
            header = read_exact(connection, 16)
            length, _request_id, response_to, opcode = struct.unpack("<iiii", header)
            if not 36 <= length <= 1024 * 1024 or response_to != 1 or opcode != 1:
                return None
            payload = read_exact(connection, length - 16)
    if len(payload) < 20:
        return None
    _flags, _cursor_id, _starting_from, returned = struct.unpack("<iqii", payload[:20])
    if returned < 1 or len(payload) < 24:
        return None
    document_size = struct.unpack("<i", payload[20:24])[0]
    if not 5 <= document_size <= len(payload) - 20:
        return None
    try:
        result = BSON(payload[20 : 20 + document_size]).decode()
    except Exception:
        return None
    return result if is_mongodb_hello_response(result) else None


def _load_pymongo() -> Any:
    try:
        import pymongo
    except ModuleNotFoundError as exc:  # pragma: no cover - exercised by stage-level fallback tests
        raise MongoDependencyError(
            "pymongo is required for mongodb module; install redposture with dependencies"
        ) from exc
    return pymongo


def _load_bson_json_util() -> Any | None:
    try:
        from bson import json_util
    except ModuleNotFoundError:
        return None
    return json_util


def build_mongodb_uri(
    host: str,
    port: int,
    *,
    username: str | None = None,
    password: str | None = None,
    auth_db: str | None = "admin",
) -> str:
    user = str(username or "").strip()
    secret = password
    auth_source = str(auth_db or "admin").strip() or "admin"
    normalized_host = str(host or "").strip()
    if normalized_host.startswith("[") and normalized_host.endswith("]"):
        normalized_host = normalized_host[1:-1]
    # RFC 3986 requires an IPv6 literal in a URI authority to be bracketed.
    uri_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    host_part = f"{uri_host}:{int(port)}"
    if user or secret is not None:
        auth = quote(user, safe="")
        if secret is not None:
            auth += f":{quote(str(secret), safe='')}"
        host_part = f"{auth}@{host_part}"
    return f"mongodb://{host_part}/?authSource={quote(auth_source, safe='')}&directConnection=true"


def normalize_mongodb_error(exc: BaseException) -> str:
    text = str(exc or "").strip()
    if not text:
        return "mongodb operation failed"
    lower = text.lower()
    # These are server decisions, not words in a timeout/configuration footer.
    if getattr(exc, "code", None) == 18:
        return "authentication failed"
    if getattr(exc, "code", None) == 13:
        return "authorization denied"
    # Async PyMongo reports ECONNREFUSED as "Connect call failed" followed by
    # "configured timeouts". Inspect the actual errno before that generic text.
    # A multi-address error containing a genuine timeout is not all-refused.
    errnos: set[int | None] = set()
    for index, error in enumerate(re.finditer(r"\[errno\s+(-?\d+)\]", text, flags=re.IGNORECASE)):
        if index >= 32:
            errnos.add(None)  # Ambiguous oversized diagnostic; do not guess.
            break
        errnos.add(int(error.group(1)))
    if errnos.intersection({60, 110}) or "timed out" in lower:
        return "connection timeout"
    if errnos and errnos.issubset({61, 111}):
        return "connection refused (service is not listening on target port)"
    if errnos and errnos.issubset({8, -2}):
        return "dns lookup failed"
    if "connection refused" in lower:
        return "connection refused (service is not listening on target port)"
    if "timed out" in lower or "timeout" in lower or "serverselectiontimeouterror" in lower:
        return "connection timeout"
    if "authentication failed" in lower:
        return "authentication failed"
    if "not authorized" in lower or "unauthorized" in lower:
        return "authorization denied"
    if "name or service not known" in lower or "temporary failure in name resolution" in lower:
        return "dns lookup failed"
    match = re.search(r"\[errno\s+(-?\d+)\]\s*(.*)", text, flags=re.IGNORECASE)
    if match:
        errno_num = match.group(1)
        detail = (match.group(2) or "").strip()
        if errno_num in {"61", "111"}:
            return "connection refused (service is not listening on target port)"
        if errno_num in {"60", "110"}:
            return "connection timeout"
        if errno_num in {"8", "-2"}:
            return "dns lookup failed"
        if detail:
            return detail
    return text


def is_auth_error(exc: BaseException | str | None) -> bool:
    text = str(exc or "").lower()
    return (
        any(
            needle in text
            for needle in (
                "authentication failed",
                "not authorized",
                "authorization denied",
                "unauthorized",
                "requires authentication",
                "command requires authentication",
                "auth error",
            )
        )
        or re.search(r"\bcode\s+(?:13|18)\b", text) is not None
    )


def is_transient_network_error(exc: BaseException | str | None) -> bool:
    """True when the failure is a network-shaped transient (timeout, refused,
    reset, DNS blip) rather than an auth verdict from the server. Callers use
    this to avoid misclassifying network noise as 'invalid credential'."""
    text = str(exc or "").lower()
    return any(
        needle in text
        for needle in (
            "connection refused",
            "connection reset",
            "connection timeout",
            "timed out",
            "serverselectiontimeouterror",
            "dns lookup failed",
            "name or service not known",
            "temporary failure in name resolution",
            "network is unreachable",
            "no route to host",
            "topologydescription",
        )
    )


def json_safe(value: Any) -> Any:
    json_util = _load_bson_json_util()
    if json_util is not None:
        try:
            return json.loads(json_util.dumps(value, json_options=json_util.RELAXED_JSON_OPTIONS))
        except Exception:
            pass
    try:
        json.dumps(value)
        return value
    except TypeError:
        if isinstance(value, dict):
            return {str(key): json_safe(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [json_safe(item) for item in value]
        return str(value)


def _discovery_document(value: Any, deadline: float | None) -> Any:
    """Relaxed Extended JSON without serializing a whole BSON document twice.

    PyMongo still decodes one server-bounded BSON document. Large scalar
    values move to disk before the next document or result spool is read.
    """
    json_util = _load_bson_json_util()

    def text(value: str) -> str | DiskBackedText:
        if len(value) <= 65_536:
            return value
        result = DiskBackedText()
        try:
            for offset in range(0, len(value), 65_536):
                check()
                result.append_text(value[offset : offset + 65_536])
            result.finish()
            return result
        except BaseException:
            result.close()
            raise

    def check() -> None:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("discover_time")

    def convert(item: Any) -> Any:
        check()
        if type(item) is str:
            return text(item)
        if item is None or type(item) in (bool, int):
            return item
        if isinstance(item, dict):
            return {str(key): convert(child) for key, child in item.items()}
        if isinstance(item, (list, tuple)):
            return [convert(child) for child in item]
        if isinstance(item, bytes):
            # BSON Binary is a bytes subclass; its public subtype must survive
            # just as it does in json_util's relaxed Extended JSON.
            subtype = getattr(item, "subtype", 0)
            if len(item) <= 49_152:
                encoded: str | DiskBackedText = base64.b64encode(item).decode("ascii")
            else:
                encoded = DiskBackedText()
                try:
                    for offset in range(0, len(item), 49_152):
                        check()
                        encoded.append_text(base64.b64encode(item[offset : offset + 49_152]).decode("ascii"))
                    encoded.finish()
                except BaseException:
                    encoded.close()
                    raise
            return {"$binary": {"base64": encoded, "subType": f"{subtype:02x}"}}
        if json_util is not None:
            try:
                converted = json_util.default(item, json_options=json_util.RELAXED_JSON_OPTIONS)
            except TypeError:
                pass
            else:
                return converted if converted is item else convert(converted)
        if isinstance(item, float):
            return item
        return text(str(item))

    return convert(value)


def _command(client: Any, database: str, command: str | dict[str, Any]) -> Any:
    db = client[database]
    return db.command(command)


def open_mongodb_client(
    host: str,
    port: int,
    *,
    username: str | None = None,
    password: str | None = None,
    auth_db: str | None = "admin",
    timeout: float = 1.0,
    tls: bool = False,
    tls_ca_file: str | None = None,
    tls_certificate_key_file: str | None = None,
    tls_insecure: bool = False,
    mongo_client_cls: Any | None = None,
) -> Any:
    client_cls = mongo_client_cls
    if client_cls is None and username is None and password is None:
        client_cls = _SCAN_FACTORY.get()
    if client_cls is None:
        client_cls = _load_pymongo().MongoClient
    timeout_ms = max(100, int(float(timeout) * 1000))
    uri = build_mongodb_uri(host, port, username=username, password=password, auth_db=auth_db)
    kwargs: dict[str, Any] = {
        "serverSelectionTimeoutMS": timeout_ms,
        "connectTimeoutMS": timeout_ms,
        "socketTimeoutMS": timeout_ms,
        "appname": "redposture",
    }
    if tls or tls_ca_file or tls_certificate_key_file or tls_insecure:
        kwargs["tls"] = True
        if tls_ca_file:
            kwargs["tlsCAFile"] = tls_ca_file
        if tls_certificate_key_file:
            kwargs["tlsCertificateKeyFile"] = tls_certificate_key_file
        if tls_insecure:
            kwargs["tlsAllowInvalidCertificates"] = True
            kwargs["tlsAllowInvalidHostnames"] = True
    return client_cls(uri, **kwargs)


def _close_mongodb_client(client: Any) -> None:
    close = getattr(client, "close", None)
    if callable(close):
        from .mongodb_retirement import MONGODB_RETIREMENTS, mongodb_monitor_threads

        monitors = mongodb_monitor_threads(client)
        close()
        # Only a successful driver close guarantees its monitors were
        # signalled. Never wait on a still-running client after an error.
        MONGODB_RETIREMENTS.retire(monitors)


class MongoAuditClient:
    def __init__(self, client: Any) -> None:
        self.client = client

    def close(self) -> None:
        _close_mongodb_client(self.client)

    def hello(self) -> dict[str, Any]:
        mark_detection_failure_incomplete("mongodb_sdk_internal_attempts")
        try:
            result = _command(self.client, "admin", "hello")
        except Exception as exc:
            try:
                from pymongo.errors import OperationFailure, ProtocolError, ServerSelectionTimeoutError
            except ImportError:
                # Embedded callers may supply a client without the optional
                # driver. Preserve their actual failure rather than masking it.
                note_detection_failure(exc, operation="mongodb_hello")
                raise exc from None

            # Only an unsupported command justifies the legacy spelling. A
            # selection/socket timeout must not receive a second full budget.
            if isinstance(exc, OperationFailure) and exc.code == 59:
                note_detection_failure(exc, operation="mongodb_hello")
                try:
                    result = _command(self.client, "admin", "isMaster")
                except Exception as legacy_error:
                    note_detection_failure(legacy_error, operation="mongodb_legacy_hello")
                    raise
            else:
                # PyMongo wraps wire errors in ServerSelectionTimeoutError;
                # retain the actual protocol failure instead of triggering
                # the runtime's longer retry for genuine network timeouts.
                if isinstance(exc, ServerSelectionTimeoutError):
                    topology = getattr(self.client, "topology_description", None)
                    descriptions = getattr(topology, "server_descriptions", None)
                    if callable(descriptions):
                        protocol_error: BaseException | None = None
                        protocol_only = True
                        for server in descriptions().values():
                            error = getattr(server, "error", None)
                            if isinstance(error, BaseException):
                                note_detection_failure(error, operation="mongodb_topology")
                            if not isinstance(error, ProtocolError):
                                protocol_only = False
                            elif protocol_error is None:
                                protocol_error = error
                        if protocol_only and protocol_error is not None:
                            # Selection expiry is not a socket timeout. Keep
                            # the actual wire error as cause, so a later audit
                            # observation cannot reclassify the wrapper.
                            raise MongoClientError(f"mongodb protocol error: {protocol_error}") from protocol_error
                note_detection_failure(exc, operation="mongodb_hello")
                raise
        if not isinstance(result, dict):
            raise MongoNotMongoError("hello did not return a document")
        if not is_mongodb_hello_response(result):
            raise MongoNotMongoError("hello response is not MongoDB-like")
        safe = json_safe(dict(result))
        return safe if isinstance(safe, dict) else dict(result)

    def server_info(self) -> dict[str, Any]:
        info = self.client.server_info()
        if not isinstance(info, dict):
            return {}
        safe = json_safe(dict(info))
        return safe if isinstance(safe, dict) else dict(info)

    def list_database_names(self) -> list[str]:
        return [str(item) for item in self.client.list_database_names()]

    def list_collection_names(self, database: str) -> list[str]:
        return [str(item) for item in self.client[database].list_collection_names()]

    def list_indexes(self, database: str, collection: str) -> list[dict[str, Any]]:
        return [json_safe(item) for item in self.client[database][collection].list_indexes()]

    def run_command(self, database: str, command: dict[str, Any]) -> dict[str, Any]:
        result = _command(self.client, database, command)
        if not isinstance(result, dict):
            return {"result": json_safe(result)}
        safe = json_safe(dict(result))
        return safe if isinstance(safe, dict) else dict(result)

    def count_documents(self, database: str, collection: str) -> int | None:
        coll = self.client[database][collection]
        try:
            return int(coll.estimated_document_count())
        except Exception as exc:
            note_detection_failure(exc, operation="mongodb_count_documents")
            # The exact fallback is useful for views/engines that do not
            # support estimated counts.  If it also fails, surface that error
            # so the audit can report a partial collection result instead of
            # silently turning an authorization/network failure into None.
            return int(coll.count_documents({}))

    def find_documents(
        self,
        database: str,
        collection: str,
        *,
        query: dict[str, Any] | None = None,
        projection: dict[str, Any] | None = None,
        limit: int | None = None,
        on_document: Callable[[dict[str, Any]], bool] | None = None,
        deadline: float | None = None,
        batch_size: int | None = None,
    ) -> list[dict[str, Any]]:
        documents: list[dict[str, Any]] = SpoolingRecords() if on_document is not None else []
        cursor: Any = None
        try:
            if deadline is not None:
                if time.monotonic() >= deadline:
                    raise TimeoutError("discover_time")
                import pymongo

                scope = pymongo.timeout(max(0.001, deadline - time.monotonic()))
            else:
                scope = nullcontext()
            with scope:
                cursor = self.client[database][collection].find(query or {}, projection)
                if limit is not None:
                    cursor = cursor.limit(int(limit))
                effective_batch = batch_size if batch_size is not None else 1 if on_document is not None else None
                if effective_batch is not None:
                    cursor = cursor.batch_size(int(effective_batch))
                for item in cursor:
                    document = _discovery_document(item, deadline) if on_document is not None else json_safe(item)
                    # PyMongo has already popped this decoded BSON from its
                    # batch. Do not keep it alive while fetching/decoding the
                    # next one: a single wide Unicode character can widen the
                    # entire native Python string to four bytes per character.
                    del item
                    if on_document is not None and not on_document(document):
                        raise MongoBudgetStop(documents, TimeoutError("discover budget reached"))
                    documents.append(document)
            return documents
        except NestedSchedulerCancelled:
            raise
        except MongoPartialReadError:
            raise
        except Exception as exc:
            if documents:
                raise MongoPartialReadError(documents, exc) from exc
            raise
        finally:
            if cursor is not None:
                if deadline is not None:
                    # killCursors is a network operation too. Do not restore
                    # the client's much longer socket timeout during cleanup.
                    with pymongo.timeout(max(0.001, deadline - time.monotonic())):
                        close_quietly(cursor)
                else:
                    close_quietly(cursor)


def close_quietly(client: Any) -> None:
    try:
        _close_mongodb_client(client)
    except Exception:
        return


def non_system_databases(names: Iterable[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in names:
        name = str(raw or "").strip()
        if not name or name in _SYSTEM_DATABASES or name in seen:
            continue
        seen.add(name)
        result.append(name)
    return result


__all__ = [
    "MongoAuditClient",
    "is_transient_network_error",
    "MongoAuthError",
    "MongoClientError",
    "MongoDependencyError",
    "MongoNotMongoError",
    "MongoPartialReadError",
    "is_mongodb_hello_response",
    "build_mongodb_uri",
    "close_quietly",
    "is_auth_error",
    "json_safe",
    "non_system_databases",
    "normalize_mongodb_error",
    "open_mongodb_client",
]
