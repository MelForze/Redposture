"""RabbitMQ detection, identity verification, permissions, and enumeration.

Only metadata GET endpoints are used. No message consumption, declarations,
publishing, or definitions import occurs in this module.
"""

from __future__ import annotations

import base64
import re
import uuid
from copy import deepcopy
from dataclasses import asdict
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote, urlsplit

from ...clients.http_api import http_response_origin, http_response_requires_https, http_scheme_candidates
from ...clients.http_session import HttpSessionPool
from ...clients.rabbitmq_api import RabbitMQClient, RabbitMQResponse, response_detail
from ...detection_io import DetectCall, run_sync
from ...html_fingerprint import document_title
from ...http_headers import http_auth_header_context, merge_custom_http_headers

# guest:guest is the vendor default; the remaining pairs are common weak
# deployment credentials, not additional RabbitMQ factory defaults.
DEFAULT_CREDENTIALS = (
    ("admin", "admin"),
    ("admin", "changeme"),
    ("admin", "password"),
    ("admin", "rabbitmq"),
    ("admin", "12345678"),
    ("guest", "guest"),
    ("guest", "password"),
    ("rabbitmq", "admin"),
    ("rabbitmq", "password"),
    ("rabbitmq", "rabbitmq"),
    ("root", "password"),
    ("root", "root"),
    ("service", "password"),
    ("service", "service"),
    ("test", "test"),
    ("user", "password"),
    ("user", "user"),
)
host_stage = None


class RabbitMQLifecycleState:
    def __init__(self, ctx: Any) -> None:
        self.host = str(ctx.host)
        self.port = int(ctx.port)
        target = getattr(ctx, "target", None)
        self.scheme = getattr(target, "scheme", None)
        if self.scheme not in {None, "http", "https"}:
            raise ValueError("rabbitmq supports HTTP/HTTPS Management targets only")
        self.base_path = getattr(target, "path", "") or ""
        # Targets copied from an API or UI page still refer to the same mount.
        self.base_path = re.sub(r"/api(?:/.*)?$|/index\.html$", "", self.base_path.rstrip("/"))
        self.pool = HttpSessionPool(
            timeout=float(getattr(ctx.args, "timeout", 5.0)),
            insecure=True,
            retries=int(getattr(ctx.args, "retries", 0)),
            proxy=getattr(ctx.args, "_proxy_config", None),
        )
        self.overview: RabbitMQResponse | None = None
        self.anonymous_identity: str | None = None
        self._overview_policy: tuple[Any, ...] | None = None
        self._closed = False
        self._admin_read: tuple[tuple[Any, ...], dict[str, Any]] | None = None

    def client(self, credential: Any = None) -> RabbitMQClient:
        return RabbitMQClient(
            self.pool,
            host=self.host,
            port=self.port,
            scheme=self.scheme or ("https" if self.port in {443, 15671} else "http"),
            base_path=self.base_path,
            username=getattr(credential, "username", None),
            password=getattr(credential, "password", None),
        )

    def resolve(self) -> RabbitMQResponse:
        return run_sync(RabbitMQLifecycleState._detect_resolve_steps(self))

    def _detect_resolve_steps(self) -> Any:
        if self._closed:
            return RabbitMQResponse(0, error="RabbitMQ lifecycle closed")
        policy = (self.host, self.port, self.base_path, self.pool, tuple(sorted(merge_custom_http_headers({}).items())))
        if self.overview is not None and self._overview_policy == policy:
            return self.overview
        self.overview = None
        self.anonymous_identity = None
        preferred = self.scheme
        candidates = http_scheme_candidates(preferred, self.port, tls_ports=frozenset({443, 15671}))
        response = RabbitMQResponse(0, error="connection failed")
        for scheme in candidates:
            self.scheme = scheme
            response = yield DetectCall(self.client().get, ("/api/overview",), {})
            detail = (response.error or "").lower()
            mismatch = any(
                word in detail
                for word in (
                    "wrong_version_number",
                    "unknown_protocol",
                    "remote end closed",
                    "remotedisconnected",
                    "badstatusline",
                    "connection reset",
                    "connectionreset",
                    "reset by peer",
                    "unknown protocol",
                    "record layer failure",
                )
            )
            tls_required = scheme == "http" and http_response_requires_https(response.status, response.body)
            if response.error is not None or mismatch or tls_required:
                continue
            self.scheme, self.host, self.port = http_response_origin(
                response,
                fallback_scheme=scheme,
                fallback_host=self.host,
                fallback_port=self.port,
            )
            final_path = urlsplit(str(response.final_url or "")).path
            endpoint = "/api/overview"
            if response.redirect_history and final_path.endswith(endpoint):
                self.base_path = final_path[: -len(endpoint)].rstrip("/")
            break
        if self._closed:
            return RabbitMQResponse(0, error="RabbitMQ lifecycle closed")
        self.overview = response
        self._overview_policy = (
            self.host,
            self.port,
            self.base_path,
            self.pool,
            tuple(sorted(merge_custom_http_headers({}).items())),
        )
        return response

    def _read_key(self, credential: Any) -> tuple[Any, ...]:
        username, password = getattr(credential, "username", None), getattr(credential, "password", None)
        intended = (
            {"Authorization": "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()}
            if username is not None and password is not None
            else {}
        )
        return (
            self.host,
            self.port,
            self.scheme,
            self.base_path,
            self.pool,
            tuple(
                getattr(self.pool, k, None)
                for k in ("insecure", "ca_file", "cert_file", "key_file", "proxy", "timeout")
            ),
            tuple(sorted(merge_custom_http_headers(intended).items())),
        )

    def remember_admin(self, credential: Any, value: dict[str, Any]) -> None:
        if not self._closed:
            self._admin_read = (self._read_key(credential), deepcopy(value))

    def take_admin(self, credential: Any) -> dict[str, Any] | None:
        cached, self._admin_read = self._admin_read, None
        if not self._closed and cached is not None and cached[0] == self._read_key(credential):
            return deepcopy(cached[1])
        return None

    def close(self) -> None:
        self._closed = True
        self.overview = None
        self.anonymous_identity = None
        self._overview_policy = None
        self._admin_read = None
        self.pool.close()


def _state(ctx: Any) -> RabbitMQLifecycleState:
    state = ctx.lifecycle_state
    if not isinstance(state, RabbitMQLifecycleState):
        raise TypeError("RabbitMQ hooks require a RabbitMQLifecycleState")
    return state


def _overview(response: RabbitMQResponse) -> dict[str, Any] | None:
    data = response.data
    if response.outcome == "ok" and isinstance(data, dict):
        if isinstance(data.get("rabbitmq_version"), str) and any(
            key in data for key in ("management_version", "erlang_version", "cluster_name")
        ):
            return data
    return None


def _identity(response: RabbitMQResponse) -> dict[str, Any] | None:
    data = response.data
    if response.outcome == "ok" and isinstance(data, dict) and isinstance(data.get("name"), str):
        tags = data.get("tags")
        if data["name"] and (
            isinstance(tags, str) or isinstance(tags, list) and all(isinstance(tag, str) for tag in tags)
        ):
            return data
    return None


def _tags(identity: dict[str, Any]) -> list[str]:
    value = identity.get("tags", [])
    return [
        tag.strip()
        for tag in (value.split(",") if isinstance(value, str) else value)
        if isinstance(tag, str) and tag.strip()
    ]


def _header_context(credential: Any = None) -> dict[str, Any] | None:
    username, password = getattr(credential, "username", None), getattr(credential, "password", None)
    intended = (
        {"Authorization": "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()}
        if username is not None and password is not None
        else None
    )
    context = http_auth_header_context(intended)
    if not context.custom_header_names:
        return None
    return {
        "source": "custom_headers",
        "custom_header_names": list(context.custom_header_names),
        "replaced_header_names": list(context.replaced_header_names),
        "matches_intended_credentials": context.matches_intended_credentials,
    }


def _request_admin(client: RabbitMQClient) -> dict[str, Any]:
    value = check_admin(client)
    return {"value": value["admin"], "status": value["admin_status"], "evidence": value["admin_evidence"]}


def detect_record(ctx: Any) -> dict[str, Any]:
    return run_sync(_detect_detect_record_steps(ctx))


def _management_realm(challenge: str) -> bool:
    """Recognize a Management realm, never a product substring in an error.

    Commas in quoted parameters are not challenge separators. Realm proof is
    confined to one Basic/Bearer challenge, with no duplicate parameters; an
    unrelated challenge or a quoted description cannot supply its realm.
    This header fingerprints the product, not the anonymous access policy.
    """
    if any(ord(char) < 32 and char != "\t" or ord(char) == 127 for char in challenge):
        return False
    parts: list[str] = []
    start = 0
    quoted = escaped = False
    for position, char in enumerate(challenge):
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == "," and not quoted:
            parts.append(challenge[start:position].strip())
            start = position + 1
    if quoted or escaped:
        return False
    parts.append(challenge[start:].strip())
    token = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
    parameter = re.compile(rf'({token})[ \t]*=[ \t]*(?:"((?:[^"\\]|\\.)*)"|({token}))')
    scheme = ""
    params: dict[str, str] = {}
    valid = False
    matched = False
    for part in parts:
        item = parameter.fullmatch(part)
        if item is None:
            matched |= valid and scheme in {"basic", "bearer"} and params.get("realm") == "rabbitmq management"
            params = {}
            prefix = re.fullmatch(rf"({token})[ \t]+(.+)", part)
            scheme = prefix[1].lower() if prefix else ""
            item = parameter.fullmatch(prefix[2]) if prefix else None
            valid = item is not None
        if item is not None:
            name = item[1].lower()
            if name in params:
                valid = False
            value = re.sub(r"\\(.)", r"\1", item[2]) if item[2] is not None else item[3]
            params[name] = value.lower()
        else:
            valid = False
    return matched or valid and scheme in {"basic", "bearer"} and params.get("realm") == "rabbitmq management"


def _detect_detect_record_steps(ctx: Any) -> Any:
    state = _state(ctx)
    header_context = _header_context()
    response = yield DetectCall(state.resolve, (), {})
    client = state.client()
    overview = _overview(response)
    challenge = next((v for k, v in response.headers.items() if k.lower() == "www-authenticate"), "")
    realm = _management_realm(challenge)
    evidence: dict[str, Any] = {"overview_status": response.status, "rabbitmq_realm": realm}
    confirmed = overview is not None or (realm and response.status in {401, 403})
    ui = False
    if not confirmed and not response.error:
        root = yield DetectCall(client.get, ("/",), {"accept": "text/html,application/xhtml+xml"})
        ui = not root.error and bool(
            re.match(r"RabbitMQ\s+Management\b", document_title(root.body.decode("utf-8", errors="replace")), re.I)
        )
        evidence["management_ui"] = ui
        # A generic HTML login page is not an API verifier.
        confirmed = (
            ui and response.status in {401, 403} and isinstance(response.data, dict) and "error" in response.data
        )
    detection = (
        "confirmed" if confirmed else "probable" if ui else "transport_failure" if response.error else "not_rabbitmq"
    )
    record: dict[str, Any] = {
        "host": ctx.host,
        "port": ctx.port,
        "service": "rabbitmq",
        "is_rabbitmq": confirmed,
        "status": "detected" if confirmed else "probable" if ui else "fail" if response.error else "not_service",
        "detection_status": detection,
        "detection": evidence,
        "api_endpoint": client.base_url,
        "auth_required": None,
        "credential_verification_status": "available" if confirmed else "unavailable",
    }
    if response.error:
        record["error"] = response.error
    if not confirmed:
        return record
    anonymous_endpoints = []
    if overview is not None:
        record["version"] = overview["rabbitmq_version"]
        anonymous_endpoints.append("/api/overview")
    whoami = yield DetectCall(client.get, ("/api/whoami",), {})
    identity = _identity(whoami)
    if identity and header_context is None:
        state.anonymous_identity = identity["name"]
        record["anonymous_username"] = identity["name"]
        record["anonymous_tags"] = _tags(identity)
        anonymous_endpoints.append("/api/whoami")
        # A proxy-authenticated identity cannot verify the submitted password.
        record["credential_verification_status"] = "unavailable"
    vhosts = yield DetectCall(client.collection, ("/api/vhosts",), {"limit": 1, "columns": "name", "paginated": False})
    if vhosts.status == "ok" and all(isinstance(row.get("name"), str) for row in vhosts.items):
        anonymous_endpoints.append("/api/vhosts")
    if header_context is not None:
        state.anonymous_identity = None
        record.update(
            http_auth_context=header_context,
            credential_verification_status="unverified",
            request_endpoints=anonymous_endpoints + (["/api/whoami"] if identity else []),
            request_username=identity["name"] if identity else None,
            request_tags=_tags(identity) if identity else [],
        )
        return record
    record["anonymous_endpoints"] = anonymous_endpoints
    record["anonymous"] = (
        "accessible" if anonymous_endpoints else "denied" if response.outcome == "denied" else "unknown"
    )
    if anonymous_endpoints:
        record["auth_required"] = False
        record["status"] = "open_no_auth"
    elif (
        response.status == 401
        and response.outcome == "denied"
        and whoami.status == 401
        and whoami.outcome == "denied"
        and vhosts.http_status == 401
        and vhosts.status == "denied"
    ):
        record["auth_required"] = True
    return record


def check_admin(client: RabbitMQClient) -> dict[str, Any]:
    """Verify access to the admin-only users API without modifying the broker.

    RabbitMQ's rabbit_mgmt_wm_users calls is_authorized_admin for this route.
    Request only one name; never retain user records or password hashes.
    """
    result = client.collection("/api/users", limit=1, page_size=1, columns="name")
    status = result.status
    if status == "ok" and any(not isinstance(row.get("name"), str) for row in result.items):
        status = "unexpected_response"
    admin = True if status == "ok" else False if status == "denied" else None
    return {
        "admin": admin,
        "admin_status": "confirmed" if admin is True else "denied" if admin is False else "unknown",
        "admin_evidence": {
            "endpoint": "/api/users",
            "http_status": result.http_status,
            "outcome": status,
            "error_detail": result.error_detail,
        },
    }


def _native_rejected(response: RabbitMQResponse) -> bool:
    data = response.data if isinstance(response.data, dict) else {}
    return (
        response.status == 401
        and response.outcome == "denied"
        and data.get("error") in ("not_authorised", "not_authorized")
        and data.get("reason") in ("Not_Authorized", "Not authorized")
    )


def auth_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    record = dict(prior)
    credential = ctx.credential
    if credential.username is None or credential.password is None:
        return record
    for name in (
        "admin",
        "admin_status",
        "admin_evidence",
        "effective_username",
        "observed_username",
        "tags",
        "credential_control",
        "enumeration",
        "cluster_id",
        "cluster_name",
        "permissions",
        "topic_permissions",
        "permissions_status",
        "topic_permissions_status",
        "permissions_truncated",
        "topic_permissions_truncated",
        "permissions_error_detail",
        "topic_permissions_error_detail",
    ):
        record.pop(name, None)
    state = _state(ctx)
    if isinstance(state, RabbitMQLifecycleState):
        state._admin_read = None
    client = state.client(credential)
    response = client.get("/api/whoami")
    identity = _identity(response)
    header_context = _header_context(credential)
    valid = (
        identity is not None
        and identity["name"] == credential.username
        and header_context is None
        and getattr(state, "anonymous_identity", None) is None
    )
    control = None
    if valid:
        control = state.client(
            SimpleNamespace(username=credential.username, password="redposture-control-" + uuid.uuid4().hex)
        ).get("/api/whoami")
        record["credential_control"] = {
            "http_status": control.status,
            "outcome": control.outcome,
            "error_detail": response_detail(control),
        }
        valid = _native_rejected(control)
    # Native authentication rejection and Management ACL denial have distinct
    # bodies, even though RabbitMQ reports both with HTTP 401.
    native_error = response.data if isinstance(response.data, dict) else {}
    management_denied = (
        response.outcome == "denied"
        and native_error.get("error") in ("not_authorised", "not_authorized")
        and native_error.get("reason") == "Not management user"
    )
    native_rejected = _native_rejected(response)
    result = (
        "unverified"
        if header_context is not None
        else "valid"
        if valid
        else "denied"
        if management_denied or (response.status == 403 and response.outcome == "denied")
        else "rejected"
        if native_rejected
        else "unverified"
    )
    record.update(
        credential_state=result,
        provided_credentials_ok=True if valid else False if result == "rejected" else None,
        credential_username=credential.username,
        credential_password=credential.password,
        credential_http_status=response.status,
        credential_error=response.error,
        credential_type="basic",
        default_credentials=valid and (credential.username, credential.password) in DEFAULT_CREDENTIALS,
    )
    if not valid and result != "rejected":
        record["credential_error"] = "whoami " + response_detail(response)
        if control is not None:
            record["credential_error"] += "; independent secret control: " + response_detail(control)
    if header_context is not None:
        for name in (
            "effective_username",
            "anonymous_username",
            "anonymous_tags",
            "anonymous_admin",
            "admin",
            "admin_status",
            "admin_evidence",
            "tags",
        ):
            record.pop(name, None)
        record.update(
            auth_required=None,
            http_auth_context=header_context,
            request_username=identity["name"] if identity else None,
            request_tags=_tags(identity) if identity else [],
            credential_error="Fixed custom authentication headers prevent independent credential verification; "
            f"whoami HTTP {response.status}; {response.error or response.body.decode('utf-8', 'replace')}",
            request_capabilities={"admin": _request_admin(client)},
        )
        if isinstance(state, RabbitMQLifecycleState):
            state.remember_admin(credential, record["request_capabilities"]["admin"])
    elif identity:
        record["effective_username" if valid else "observed_username"] = identity["name"]
    if valid:
        record["tags"] = _tags(identity or {})
        # Probe every accepted candidate, not only the identity later selected
        # for enumeration: --defcreds can find users with different privileges.
        record.update(check_admin(client))
    return record


def _can_read(prior: dict[str, Any]) -> bool:
    return (
        prior.get("provided_credentials_ok") is True
        or prior.get("auth_required") is False
        or (prior.get("is_rabbitmq") is True and _header_context() is not None)
    )


def _read_client(ctx: Any, prior: dict[str, Any]) -> RabbitMQClient:
    return _state(ctx).client(
        ctx.credential if prior.get("provided_credentials_ok") is True or _header_context() is not None else None
    )


def capabilities_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    record = dict(prior)
    for name in ("permissions", "topic_permissions"):
        for suffix in ("", "_status", "_truncated", "_error_detail"):
            record.pop(name + suffix, None)
    if not _can_read(prior):
        return record
    client = _read_client(ctx, prior)
    if _header_context() is not None:
        state = _state(ctx)
        cached = state.take_admin(ctx.credential) if isinstance(state, RabbitMQLifecycleState) else None
        record["request_capabilities"] = {
            **record.get("request_capabilities", {}),
            "admin": cached if cached is not None else _request_admin(client),
        }
    elif prior.get("provided_credentials_ok") is not True:
        record.update(check_admin(client))
        record["anonymous_admin"] = record["admin"]
    response = client.get("/api/overview")
    overview = _overview(response)
    if overview:
        record["version"] = overview["rabbitmq_version"]
        record["cluster_name"] = overview.get("cluster_name")
    user = (
        prior.get("request_username")
        if _header_context() is not None
        else prior.get("effective_username")
        if prior.get("provided_credentials_ok")
        else prior.get("anonymous_username")
    )
    if not user:
        record["permissions_status"] = "identity_unknown"
        return record
    if _header_context() is None and prior.get("provided_credentials_ok") is not True:
        record["tags"] = prior.get("anonymous_tags", [])
    vhost = getattr(ctx.args, "vhost", None)
    for name, suffix in (("permissions", "permissions"), ("topic_permissions", "topic-permissions")):
        result = client.collection(
            f"/api/users/{quote(str(user), safe='')}/{suffix}",
            limit=ctx.args.limit,
            page_size=ctx.args.page_size,
            paginated=False,
        )
        record[name] = [row for row in result.items if vhost is None or row.get("vhost") == vhost]
        record[f"{name}_status"] = result.status
        record[f"{name}_truncated"] = result.truncated
        record[f"{name}_error_detail"] = result.error_detail
    return record


def data_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    record = dict(prior)
    collections = {
        "vhosts": "name",
        "queues": "name,vhost,type,durable,auto_delete,messages,messages_ready,messages_unacknowledged,consumers",
        "exchanges": "name,vhost,type,durable,auto_delete,internal",
        "bindings": "vhost,source,destination,destination_type,routing_key",
        "nodes": "name,type,running,mem_alarm,disk_free_alarm,partitions",
    }
    show_all = bool(getattr(ctx.args, "enum", False))
    selected = [name for name in collections if show_all or getattr(ctx.args, f"show_{name}", False)]
    show_permissions = show_all or bool(getattr(ctx.args, "show_permissions", False))
    discovery = bool(getattr(ctx.args, "discover", False))
    if selected or show_permissions or discovery:
        record.pop("enumeration", None)
        record.pop("cluster_id", None)
    if not (selected or show_permissions or discovery) or not _can_read(prior):
        return record
    if discovery and not (selected or show_permissions):
        from .discover import discover

        record["content_discovery"] = discover(ctx, record)
        return record
    record["show_permissions"] = show_permissions
    client = _read_client(ctx, prior)
    vhost = getattr(ctx.args, "vhost", None)
    identity = client.get("/api/global-parameters/internal_cluster_id")
    if (
        identity.outcome == "ok"
        and isinstance(identity.data, dict)
        and identity.data.get("name") == "internal_cluster_id"
        and isinstance(identity.data.get("value"), str)
        and identity.data["value"]
    ):
        record["cluster_id"] = identity.data["value"]
    suffix = "/" + quote(vhost, safe="") if vhost is not None else ""
    enumeration: dict[str, Any] = {}
    for name in selected:
        columns = collections[name]
        if name == "vhosts" and vhost is not None:
            response = client.get("/api/vhosts" + suffix)
            if response.outcome == "denied":
                # Management-only users can list visible vhosts while the
                # single-vhost metrics endpoint requires a stronger tag.
                visible = client.collection("/api/vhosts", limit=ctx.args.limit, columns="name", paginated=False)
                enumeration[name] = {
                    **asdict(visible),
                    "items": [{"name": vhost} for row in visible.items if row.get("name") == vhost],
                }
                continue
            good = response.outcome == "ok" and isinstance(response.data, dict) and response.data.get("name") == vhost
            enumeration[name] = {
                "items": [{"name": vhost}] if good else [],
                "status": "ok" if good else response.outcome if response.outcome != "ok" else "unexpected_response",
                "truncated": response.truncated,
                "http_status": response.status,
            }
        else:
            result = client.collection(
                f"/api/{name}" + (suffix if name not in {"vhosts", "nodes"} else ""),
                limit=ctx.args.limit,
                page_size=ctx.args.page_size,
                columns=columns,
                paginated=name not in {"vhosts", "nodes"},
            )
            # Project locally too: servers and reverse proxies may ignore columns.
            projected = [_project_row(row, columns) for row in result.items]
            enumeration[name] = {**asdict(result), "items": projected}
    record["enumeration"] = enumeration
    if discovery:
        ready = getattr(ctx, "emit_ready_inventory", None)
        if callable(ready):
            ready(record)
        from .discover import discover

        record["content_discovery"] = discover(ctx, record)
    return record


def _project_row(row: dict[str, Any], columns: str) -> dict[str, Any]:
    projected = {key: row[key] for key in columns.split(",") if key in row}
    for key in {"running", "mem_alarm", "disk_free_alarm", "durable", "auto_delete", "internal"} & projected.keys():
        if type(projected[key]) is not bool:
            projected[key] = None
    for key in {"messages", "messages_ready", "messages_unacknowledged", "consumers"} & projected.keys():
        if type(projected[key]) is not int or projected[key] < 0:
            projected[key] = None
    return projected


_ASYNC_DETECT_STEPS = {
    RabbitMQClient.get: RabbitMQClient._detect_get_steps,
    RabbitMQClient.collection: RabbitMQClient._detect_collection_steps,
    detect_record: _detect_detect_record_steps,
    RabbitMQLifecycleState.resolve: RabbitMQLifecycleState._detect_resolve_steps,
}
