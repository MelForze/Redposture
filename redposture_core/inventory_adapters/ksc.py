"""Read-only metadata from the Kaspersky Administration Server Open API."""

from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import urlsplit

from ..clients.http_session import HttpResponse, HttpSessionPool
from .common import clean_auth_response, observe_anonymous_access, permission, read_document, version_text

_ROUTE = "/api/v1.0/HostGroup.GetStaticInfo"
_HEADERS = {"Content-Type": "application/json", "Accept": "application/json"}


def _void_success(response: Any) -> bool:
    if response.status != 200 or response.error or response.truncated or getattr(response, "redirected", False):
        return False
    try:
        value = json.loads(response.body)
    except (ValueError, RecursionError):
        return False
    # KLOAPI void methods without output parameters return exactly an empty
    # JSON object. A blank HTTP body or a business-error object is not proof.
    return isinstance(value, dict) and not value


def _session_header(value: Any) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 16384 and all(0x21 <= ord(char) <= 0x7E for char in value)


def _login(
    base: str, pool: HttpSessionPool, username: str, password: str, account_type: str, domain: str | None
) -> tuple[str | None, str]:
    def encoded(value: str) -> str:
        return base64.b64encode(value.encode("utf-8")).decode("ascii")

    header = (
        f'KSCBasic user="{encoded(username)}", pass="{encoded(password)}", internal="{int(account_type == "internal")}"'
    )
    if domain is not None:
        header += f', domain="{encoded(domain)}"'
    response = pool.request_once(
        "POST",
        base + "/api/v1.0/Session.StartSession",
        body=b"{}",
        headers={**_HEADERS, "Authorization": header},
        response_size_cap=65536,
    )
    document = read_document(response)
    session = document.get("PxgRetVal") if "PxgError" not in document else None
    if _session_header(session) and clean_auth_response(response):
        return session, "unknown"
    # A 403 also covers valid users denied session access. Preserve uncertainty.
    return None, "rejected" if response.status == 401 and clean_auth_response(response) else "unknown"


def inspect(
    base: str,
    pool: HttpSessionPool,
    *,
    token: str | None,
    username: str | None = None,
    password: str | None = None,
    account_type: str = "internal",
    domain: str | None = None,
    discover: bool = False,
    discover_time: float = 900.0,
    show_inventory: bool = False,
) -> dict[str, Any]:
    if account_type not in {"internal", "windows"} or (domain is not None and account_type != "windows"):
        raise ValueError("invalid KSC account type/domain")
    if (username is None) != (password is None) or (token is not None and username is not None):
        raise ValueError("select one KSC authentication source")
    result: dict[str, Any] = {
        "status": "unverified",
        "product_version": None,
        "auth": {"status": "unknown"},
        "auth_required": None,
        "inventory": {},
        "sources": {},
    }
    owned: str | None = None
    try:
        if username is not None and password is not None:
            owned, login_state = _login(base, pool, username, password, account_type, domain)
            token = owned
        else:
            login_state = "unknown"
        metadata, anonymous_metadata = _metadata(base, pool, token=token)
        result.update(metadata)
        if result["status"] != "identified":
            return result
        if username is not None:
            result["auth"]["status"] = login_state
        if token is not None and (
            owned is not None
            or (
                result["auth"]["status"] == "unknown"
                and clean_auth_response(anonymous_metadata)
                and anonymous_metadata.status == 200
            )
        ):
            # Ping is explicitly documented as the validity check for the
            # selected session. Public metadata alone cannot verify a pair.
            anonymous_ping = pool.request_once(
                "POST",
                base + "/api/v1.0/Session.Ping",
                body=b"{}",
                headers=_HEADERS,
                response_size_cap=65536,
            )
            ping = pool.request_once(
                "POST",
                base + "/api/v1.0/Session.Ping",
                body=b"{}",
                headers={**_HEADERS, "X-KSC-Session": token},
                response_size_cap=65536,
            )
            valid = (
                _void_success(ping)
                and clean_auth_response(anonymous_ping)
                and permission(anonymous_ping, False) == "denied"
            )
            observe_anonymous_access(result, anonymous_ping, source="POST /api/v1.0/Session.Ping")
            result["sources"]["session_validity"] = permission(ping, valid)
            result["auth"]["status"] = "accepted" if valid else "unknown"
        if discover or show_inventory:
            from .ksc_content import inspect_content

            inspect_content(
                base,
                pool,
                result,
                token=token if result["auth"]["status"] == "accepted" else None,
                discover=discover,
                discover_time=discover_time,
                show_inventory=show_inventory,
            )
        return result
    except (OSError, TimeoutError, RuntimeError):
        result["auth"].setdefault("reason", "transport_error")
        return result
    finally:
        if owned is not None:
            try:
                cleanup = pool.request_once(
                    "POST",
                    base + "/api/v1.0/Session.EndSession",
                    body=b"{}",
                    headers={**_HEADERS, "X-KSC-Session": owned},
                    response_size_cap=65536,
                )
                result["auth"]["session_cleanup"] = "requested" if _void_success(cleanup) else "unconfirmed"
            except (OSError, TimeoutError, RuntimeError):
                result["auth"]["session_cleanup"] = "unconfirmed"


def _metadata(base: str, pool: HttpSessionPool, *, token: str | None) -> tuple[dict[str, Any], HttpResponse]:
    # GetStaticInfo(null) is the documented read-only set of server metadata.
    # Its default result omits the separate explicitly requested key fields.
    anonymous = pool.request_once(
        "POST", base + _ROUTE, body=b'{"pValues":null}', headers=_HEADERS, response_size_cap=65536
    )
    response = (
        pool.request_once(
            "POST",
            base + _ROUTE,
            body=b'{"pValues":null}',
            headers={**_HEADERS, "X-KSC-Session": token},
            response_size_cap=65536,
        )
        if token
        else anonymous
    )
    doc = read_document(response)
    values = doc.get("PxgRetVal") if "PxgError" not in doc else None
    values = values if isinstance(values, dict) else {}
    name = values.get("KLADMSRV_PRODUCT_NAME")
    version = version_text(values.get("KLADMSRV_PRODUCT_FULL_VERSION"))
    release_id = values.get("KLADMSRV_SERVER_VERSION_ID")
    confirmed = (
        clean_auth_response(response)
        and isinstance(name, str)
        and (name == "Kaspersky Security Center" or name == "Kaspersky Security Center Linux")
        and version is not None
        and type(release_id) is int
        and release_id > 0
    )
    result: dict[str, Any] = {
        "status": "unverified",
        "product_version": None,
        "auth": {"status": "unknown"},
        "auth_required": None,
        "inventory": {},
        "sources": {"server_metadata": permission(response, confirmed)},
    }
    if confirmed:
        result.update(product="ksc", status="identified", product_version=version, version_source="GetStaticInfo")
        observe_anonymous_access(result, anonymous, source="POST /api/v1.0/HostGroup.GetStaticInfo")
        result["inventory"]["server_release_id"] = release_id
        linux = values.get("KLADMSRV_LINUX_EDITION")
        # A core product version cannot stand in for a Web Console/agent
        # package, nor can a KSC account establish local Windows access.
        windows: bool | None = None
        if name == "Kaspersky Security Center Linux":
            if linux is not False:
                windows = False
        elif type(linux) is bool:
            windows = not linux
        if windows is not None:
            target = urlsplit(base)
            result["cve_condition_observations"] = {
                "ksc.windows_server": {
                    "module": "ksc",
                    "host": target.hostname,
                    "port": target.port or (443 if target.scheme == "https" else 80),
                    "source": "POST /api/v1.0/HostGroup.GetStaticInfo",
                    "scope": "administration_server",
                    "value": windows,
                }
            }
        network_size = values.get("KLSRV_NETSIZE")
        if type(network_size) is int and network_size >= 0:
            result["inventory"]["network_size"] = network_size
        for field, wire_field in (
            ("linux_edition", "KLADMSRV_LINUX_EDITION"),
            ("virtual_server", "KLADMSRV_IS_VIRTUAL"),
        ):
            if type(values.get(wire_field)) is bool:
                result["inventory"][field] = values[wire_field]
        if token and clean_auth_response(anonymous) and permission(anonymous, False) == "denied":
            result["auth"]["status"] = "accepted"
        elif not token:
            result["auth"]["status"] = "anonymous"
    return result, anonymous
