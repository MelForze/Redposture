"""Read-only Keycloak fingerprint and Admin API probes."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

from ...clients.http_api import HttpApiClient, HttpClientConfig, HttpResponse, http_response_requires_https
from ...clients.http_session import HttpSessionPool
from ...clients.scoped_http import HttpLifecycleState, ScopedHttpClient
from ...detection_steps import DetectionRequests, run_requests
from ...http_headers import http_auth_header_context, merge_custom_http_headers

host_stage = None  # The module uses phase-aware audit hooks.

_REALM_PATH = re.compile(r"^(?P<base>.*?)/realms/(?P<realm>[^/]+)(?:/.*)?$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_COMMON_REALMS = (
    "master",
    "admin",
    "dev",
    "development",
    "test",
    "testing",
    "staging",
    "stage",
    "prod",
    "production",
    "internal",
    "external",
    "public",
    "api",
    "app",
    "sso",
    "auth",
    "users",
    "customers",
    "partners",
    "employees",
    "corp",
    "demo",
    "uat",
    "qa",
    "identity",
    "idp",
    "keycloak",
    "login",
)
_MAX_REALMS = 12
_MAX_REALM_CANDIDATES = 32
_MAX_CLIENT_ENDPOINT_VALUES = 20
_MAX_CLIENT_ENDPOINT_LENGTH = 512


@dataclass
class KeycloakLifecycleState(HttpLifecycleState):
    # Keys contain the effective request credentials; keep them internal and
    # out of dataclass repr/records, and clear them with the target lifecycle.
    observations: dict[tuple[Any, ...], list[str]] = field(default_factory=dict, repr=False)

    def close(self) -> None:
        self.observations.clear()
        super().close()


def _candidate_token(ctx: Any) -> str | None:
    credential = getattr(ctx, "credential", None)
    candidate = getattr(credential, "token", None)
    if candidate and candidate != "<redacted>":
        return str(candidate)
    if candidate is None and getattr(credential, "source", None) == "anonymous":
        return None
    prepared = getattr(ctx.args, "_keycloak_token", None)
    return str(prepared) if prepared else None


def _header_context(token: str | None = None) -> dict[str, Any] | None:
    context = http_auth_header_context({"Authorization": "Bearer " + token} if token else None)
    if not context.custom_header_names:
        return None
    return {
        "source": "custom_headers",
        "header_names": list(context.custom_header_names),
        "replaced_header_names": list(context.replaced_header_names),
        "reason": "custom HTTP authentication headers ("
        + ", ".join(context.custom_header_names)
        + "); no independent anonymous credential control",
    }


def _scope(response: HttpResponse, valid: bool, phase: str) -> dict[str, Any]:
    access = (
        None
        if response.error or response.truncated
        else True
        if response.status == 200 and valid
        else False
        if response.status in {401, 403}
        else None
    )
    error = (
        None
        if access is True
        else "; ".join(
            str(value)
            for value in (
                response.error,
                "response truncated" if response.truncated else None,
                f"HTTP {response.status}",
                next((value for name, value in response.headers.items() if name.lower() == "www-authenticate"), None),
                response.body.decode("utf-8", errors="replace"),
            )
            if value
        )
    )
    return {"access": access, "status": response.status, "error": error, "phase": phase}


def _realm_names(response: HttpResponse) -> list[str] | None:
    rows = _json_list(response)
    if rows is None or any(
        not isinstance(row, dict) or not isinstance(row.get("realm"), str) or not row["realm"].strip() for row in rows
    ):
        return None
    return sorted({row["realm"] for row in rows})


def _observation_key(ctx: Any, base: str, token: str | None) -> tuple[Any, ...]:
    headers = merge_custom_http_headers({"Authorization": "Bearer " + token} if token else None)
    return (base, tuple(sorted((name.lower(), value) for name, value in headers.items())))


def _remember_realms(ctx: Any, base: str, token: str | None, names: list[str]) -> None:
    state = getattr(ctx, "lifecycle_state", None)
    if isinstance(state, KeycloakLifecycleState):
        state.observations[_observation_key(ctx, base, token)] = list(names)


def _previous_realms(ctx: Any, base: str, token: str | None) -> list[str] | None:
    state = getattr(ctx, "lifecycle_state", None)
    return (
        state.observations.get(_observation_key(ctx, base, token))
        if isinstance(state, KeycloakLifecycleState)
        else None
    )


def _token_realm_hint(token: str) -> str | None:
    """Untrusted routing hint can suppress a false rejection, never prove auth."""
    parts = token.split(".")
    if len(parts) != 3 or len(parts[1]) > 16384:
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        issuer = payload.get("iss") if isinstance(payload, dict) else None
        match = _REALM_PATH.match(urlsplit(issuer).path) if isinstance(issuer, str) else None
        return unquote(match.group("realm")) if match is not None else None
    except (ValueError, UnicodeError):
        return None


def _token_has_master_admin_role(token: str) -> bool:
    """Return whether an accepted token explicitly carries Keycloak's server-admin role.

    The caller must first establish that this exact token was accepted by the
    target. Decoding claims alone is not authentication. This role is required
    before an incomplete-looking accessible-realm inventory can support a
    server-wide negative CVE fact.
    """
    parts = token.split(".")
    if len(parts) != 3 or len(parts[1]) > 16384:
        return False
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (ValueError, UnicodeError):
        return False
    if not isinstance(payload, dict):
        return False
    issuer = payload.get("iss")
    if not isinstance(issuer, str):
        return False
    try:
        issuer_url = urlsplit(issuer)
    except ValueError:
        return False
    match = _REALM_PATH.match(issuer_url.path)
    if (
        issuer_url.scheme not in {"http", "https"}
        or not issuer_url.hostname
        or issuer_url.query
        or issuer_url.fragment
        or match is None
        or issuer_url.path != f"{match.group('base')}/realms/{match.group('realm')}"
        or unquote(match.group("realm")) != "master"
    ):
        return False
    realm_access = payload.get("realm_access")
    roles = realm_access.get("roles") if isinstance(realm_access, dict) else None
    return isinstance(roles, list) and "admin" in roles


def _json_object(response: HttpResponse) -> dict[str, Any] | None:
    if response.error or response.status != 200 or response.truncated:
        return None
    try:
        value = response.json()
    except (ValueError, UnicodeDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _realm_response(value: dict[str, Any] | None, realm: str) -> bool:
    """Reject generic realm/name/version JSON and foreign OIDC providers."""
    if value is None or value.get("realm") != realm:
        return False
    public_key = value.get("public_key")
    token_service = value.get("token-service")
    account_service = value.get("account-service")
    return (
        isinstance(public_key, str)
        and len(public_key) >= 32
        and isinstance(token_service, str)
        and f"/realms/{quote(realm, safe='')}/protocol/openid-connect" in token_service
        and isinstance(account_service, str)
        and f"/realms/{quote(realm, safe='')}/account" in account_service
    )


def _oidc_response(value: dict[str, Any] | None, realm: str) -> bool:
    if value is None:
        return False
    issuer = value.get("issuer")
    jwks = value.get("jwks_uri")
    token = value.get("token_endpoint")
    authorization = value.get("authorization_endpoint")
    if not all(isinstance(item, str) for item in (issuer, jwks, token, authorization)):
        return False
    try:
        issuer_url = urlsplit(str(issuer))
    except ValueError:
        return False
    if issuer_url.scheme not in {"http", "https"} or not issuer_url.hostname:
        return False
    if not issuer_url.path.endswith(f"/realms/{quote(realm, safe='')}"):
        return False
    for url, suffix in (
        (jwks, "/protocol/openid-connect/certs"),
        (token, "/protocol/openid-connect/token"),
        (authorization, "/protocol/openid-connect/auth"),
    ):
        try:
            parsed = urlsplit(str(url))
        except ValueError:
            return False
        if (parsed.scheme, parsed.netloc) != (issuer_url.scheme, issuer_url.netloc):
            return False
        if parsed.path != issuer_url.path + suffix:
            return False
    return True


def _mount_candidates(path: str) -> tuple[str, ...]:
    normalized = "/" + str(path or "").strip("/") if path and path != "/" else ""
    match = _REALM_PATH.match(normalized)
    if match is not None:
        return (match.group("base"),)
    if normalized.endswith("/admin"):
        normalized = normalized[:-6]
    candidates = [normalized]
    if not normalized.endswith("/auth"):
        candidates.append(normalized + "/auth")
    return tuple(dict.fromkeys(candidates))


def _realms(args: Any, target_path: str) -> tuple[str, ...]:
    selected = list(getattr(args, "realm", None) or [])
    match = _REALM_PATH.match("/" + target_path.strip("/")) if target_path else None
    if match is not None and not selected:
        selected.append(unquote(match.group("realm")))
    if not selected:
        selected.append("master")
    if getattr(args, "enum_realms", False):
        selected.extend(_COMMON_REALMS)
    return tuple(dict.fromkeys(selected))[:_MAX_REALM_CANDIDATES]


def _json_list(response: HttpResponse) -> list[Any] | None:
    if response.error or response.status != 200 or response.truncated:
        return None
    try:
        value = response.json()
    except (ValueError, UnicodeDecodeError):
        return None
    return value if isinstance(value, list) else None


def _realm_settings(value: dict[str, Any] | None, realm: str) -> dict[str, Any] | None:
    if value is None or value.get("realm") != realm:
        return None
    brute_force = value.get("bruteForceProtected")
    registration = value.get("registrationAllowed")
    ssl_required = value.get("sslRequired")
    password_policy = value.get("passwordPolicy")
    return {
        "realm": realm,
        "brute_force_protected": brute_force if isinstance(brute_force, bool) else None,
        "registration_allowed": registration if isinstance(registration, bool) else None,
        "ssl_required": ssl_required
        if isinstance(ssl_required, str) and ssl_required in {"all", "external", "none"}
        else None,
        "password_policy": password_policy if isinstance(password_policy, str) else None,
    }


def _endpoint_values(value: Any) -> tuple[list[str], int | None, bool]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        return [], None, False
    selected = value[:_MAX_CLIENT_ENDPOINT_VALUES]
    return (
        [item[:_MAX_CLIENT_ENDPOINT_LENGTH] for item in selected],
        len(value),
        len(value) > len(selected) or any(len(item) > _MAX_CLIENT_ENDPOINT_LENGTH for item in selected),
    )


def _client_settings(value: dict[str, Any], realm: str) -> dict[str, Any] | None:
    client_id = value.get("clientId")
    if not isinstance(client_id, str) or not client_id:
        return None
    public = value.get("publicClient")
    bearer_only = value.get("bearerOnly")
    direct_grants = value.get("directAccessGrantsEnabled")
    implicit = value.get("implicitFlowEnabled")
    redirects, redirect_count, redirects_truncated = _endpoint_values(value.get("redirectUris"))
    origins, origin_count, origins_truncated = _endpoint_values(value.get("webOrigins"))
    client_type = (
        "bearer-only"
        if bearer_only is True
        else "public"
        if public is True
        else "confidential"
        if public is False
        else "unknown"
    )
    return {
        "realm": realm,
        "client_id": client_id,
        "type": client_type,
        "direct_access_grants": direct_grants if isinstance(direct_grants, bool) else None,
        "implicit_flow": implicit if isinstance(implicit, bool) else None,
        "redirect_uris": redirects,
        "redirect_uri_count": redirect_count,
        "redirects_truncated": redirects_truncated,
        "web_origins": origins,
        "web_origin_count": origin_count,
        "origins_truncated": origins_truncated,
    }


def _origin(ctx: Any, scheme: str) -> str:
    host = str(ctx.host)
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{scheme}://{host}:{ctx.port}"


def _client(ctx: Any) -> HttpApiClient | ScopedHttpClient:
    pool = getattr(getattr(ctx, "lifecycle_state", None), "http", None)
    if isinstance(pool, HttpSessionPool):
        return ScopedHttpClient(pool, 512 * 1024)
    return HttpApiClient(
        HttpClientConfig(
            timeout=float(getattr(ctx.args, "timeout", 5.0) or 5.0),
            retries=int(getattr(ctx.args, "retries", 0) or 0),
            proxy=getattr(ctx.args, "proxy", None),
            insecure=True,
            response_size_cap=512 * 1024,
            allow_cross_origin_redirects=False,
        )
    )


def _get(client: HttpApiClient | ScopedHttpClient, url: str, token: str | None = None) -> HttpResponse:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return client.get(url, headers=headers)


def _get_public(client: HttpApiClient | ScopedHttpClient, url: str) -> HttpResponse:
    return run_requests(_public_requests(url), lambda base, path: _get(client, base + path))


def _public_requests(url: str) -> Any:
    """Follow one same-host GET redirect only when the realm endpoint is preserved."""
    response = yield ("", url)
    if response.status not in {301, 302, 307, 308}:
        return response
    location = next((value for key, value in response.headers.items() if key.lower() == "location"), "")
    if not location:
        return response
    try:
        target = urljoin(url, location)
        original_url, target_url = urlsplit(url), urlsplit(target)
        if target_url.port == 0:
            return response
    except ValueError:
        # A malformed redirect is an unavailable endpoint, not a reason to
        # discard product evidence already obtained from other public reads.
        return response
    index = original_url.path.find("/realms/")
    endpoint_suffix = original_url.path[index:] if index >= 0 else original_url.path
    if (
        original_url.scheme in {"http", "https"}
        and target_url.scheme in {"http", "https"}
        and original_url.hostname == target_url.hostname
        and target_url.path.endswith(endpoint_suffix)
        and not target_url.query
    ):
        return (yield ("", target))
    return response


def detect_record(ctx: Any) -> dict[str, Any]:
    client = _client(ctx)
    return run_requests(detect_requests(ctx), lambda base, path: _get(client, base + path))


def detect_requests(ctx: Any) -> DetectionRequests:
    target_path = str(getattr(ctx.target, "path", "") or "")
    target_scheme = str(getattr(ctx.target, "scheme", "") or "").lower()
    schemes = (
        ("https",)
        if target_scheme == "https"
        else ("http", "https")
        if target_scheme == "http"
        else ("https", "http")
        if ctx.port in {443, 8443}
        else ("http", "https")
    )
    signals: list[str] = []
    transport_ok = False
    probable = False
    for scheme in schemes:
        retry_alternate_scheme = False
        for mount in _mount_candidates(target_path):
            base = _origin(ctx, scheme) + mount
            for realm in _realms(ctx.args, target_path):
                quoted = quote(realm, safe="")
                realm_url = f"{base}/realms/{quoted}"
                realm_result = yield from _public_requests(realm_url)
                retry_alternate_scheme |= realm_result.status == 0 or http_response_requires_https(
                    realm_result.status, realm_result.body
                )
                realm_data = _json_object(realm_result)
                transport_ok |= realm_result.status > 0
                has_realm = _realm_response(realm_data, realm)
                if has_realm:
                    signals.append("keycloak.realm_resource")
                realm_final_url = str(realm_result.final_url or realm_url)
                oidc_result = yield from _public_requests(f"{realm_final_url}/.well-known/openid-configuration")
                oidc_data = _json_object(oidc_result)
                transport_ok |= oidc_result.status > 0
                has_oidc = _oidc_response(oidc_data, realm)
                if has_realm and has_oidc and realm_data is not None and oidc_data is not None:
                    issuer = str(oidc_data["issuer"])
                    has_oidc = (
                        realm_data.get("token-service") == issuer + "/protocol/openid-connect"
                        and realm_data.get("account-service") == issuer + "/account"
                    )
                if has_oidc:
                    signals.append("oidc.consistent_discovery")
                probable |= has_realm or has_oidc
                if not (has_realm and has_oidc):
                    continue
                # A valid public JWKS corroborates the two independent endpoint
                # shapes; an inaccessible JWKS does not discard their evidence.
                jwks_uri = str(oidc_data["jwks_uri"]) if oidc_data else ""
                # Never turn a target-controlled OIDC document into an
                # unrelated outbound request. Only probe this target's origin.
                jwks_url = urlsplit(jwks_uri)
                realm_final = urlsplit(realm_final_url)
                if (jwks_url.scheme, jwks_url.netloc) == (realm_final.scheme, realm_final.netloc):
                    jwks_result = yield ("", jwks_uri)
                    jwks = _json_object(jwks_result)
                    if jwks is not None and isinstance(jwks.get("keys"), list):
                        signals.append("oidc.jwks")
                # Follow only a same-endpoint redirect. A redirect to an IdP or
                # generic login page cannot rebase subsequent token requests.
                final = realm_final
                if not final.path.endswith(f"/realms/{quoted}"):
                    continue
                resolved_base = urlunsplit(
                    (final.scheme, final.netloc, final.path[: -len(f"/realms/{quoted}")], "", "")
                )
                admin = yield ("", f"{resolved_base}/admin/serverinfo")
                admin_data = _json_object(admin)
                version = _server_version(admin_data)
                admin_access = admin_data is not None and isinstance(admin_data.get("systemInfo"), dict)
                admin_scope = _scope(admin, admin_access, "detect")
                context = _header_context()
                return {
                    "host": ctx.host,
                    "port": ctx.port,
                    "service": "keycloak",
                    "status": "detected"
                    if context is not None
                    else "auth_required"
                    if admin_scope["access"] is False
                    else "open_no_auth"
                    if admin_access
                    else "detected",
                    "is_keycloak": True,
                    "detection_status": "confirmed",
                    "detection_signals": list(dict.fromkeys(signals)),
                    "auth_required": None
                    if context is not None
                    else True
                    if admin_scope["access"] is False
                    else False
                    if admin_access
                    else None,
                    "version": version,
                    "api_endpoint": resolved_base,
                    "detected_realm": realm,
                    "request_scopes": {"serverinfo": admin_scope},
                    **(
                        {
                            "http_auth_context": context,
                            "inventory_source": "custom_headers",
                            "auth_inference_error": context["reason"],
                        }
                        if context is not None
                        else {}
                    ),
                }
        if scheme != schemes[-1] and not retry_alternate_scheme:
            break
    return {
        "host": ctx.host,
        "port": ctx.port,
        "service": "keycloak",
        "status": "probable" if probable else "not_service" if transport_ok else "transport_failure",
        "is_keycloak": False,
        "detection_status": "probable" if probable else "not_service" if transport_ok else "transport_failure",
        "detection_signals": list(dict.fromkeys(signals)),
    }


_SYNC_DETECT_RECORD = detect_record


def _server_version(data: dict[str, Any] | None) -> str | None:
    system = data.get("systemInfo") if data else None
    value = system.get("version") if isinstance(system, dict) else None
    return value if isinstance(value, str) and _VERSION.fullmatch(value) else None


def auth_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    result = dict(prior)
    token = _candidate_token(ctx)
    if not token:
        return result
    base = str(prior.get("api_endpoint") or "")
    realm = str(prior.get("detected_realm") or "master")
    client = _client(ctx)
    context = _header_context(token)
    ownership = http_auth_header_context({"Authorization": "Bearer " + token})
    server = _get(client, f"{base}/admin/serverinfo", token)
    version = _server_version(_json_object(server))
    if version:
        result["version"] = version
    realms = _get(client, f"{base}/admin/realms", token)
    names = _realm_names(realms)
    if names is not None:
        _remember_realms(ctx, base, token, names)
    info_url = f"{base}/realms/{quote(realm, safe='')}/protocol/openid-connect/userinfo"
    identity_response = _get(client, info_url, token)
    identity = _json_object(identity_response)
    subject = identity.get("sub") if identity else None
    has_subject = isinstance(subject, str) and bool(subject.strip())
    scopes = {
        "serverinfo": _scope(server, version is not None, "auth"),
        "realms": _scope(realms, names is not None, "auth"),
        "userinfo": _scope(identity_response, has_subject, "auth"),
    }
    result["request_scopes"] = scopes
    for key in ("token_subject", "whoami_username", "request_subject", "request_whoami_username"):
        result.pop(key, None)
    if has_subject:
        result["request_subject"] = subject
    identity_verified = False
    realm_verified = False
    # A denial of serverinfo says nothing about the separate realm catalogue
    # or UserInfo endpoint. Each positive differential needs its own control.
    if context is None:
        if names is not None and version is None:
            control = _get(client, f"{base}/admin/realms", None)
            result["anonymous_realms_scope"] = _scope(control, _realm_names(control) is not None, "auth_control")
            realm_verified = result["anonymous_realms_scope"]["access"] is False
        if has_subject:
            control = _get(client, info_url, None)
            control_identity = _json_object(control)
            control_subject = control_identity.get("sub") if control_identity else None
            result["anonymous_userinfo_scope"] = _scope(
                control, isinstance(control_subject, str) and bool(control_subject.strip()), "auth_control"
            )
            identity_verified = result["anonymous_userinfo_scope"]["access"] is False
    server_verified = (
        context is None
        and prior.get("auth_required") is True
        and version is not None
        and not server.error
        and not server.truncated
    )
    confirmed = server_verified or realm_verified or identity_verified
    if identity_verified:
        result["token_subject"] = subject
    whoami_response = _get(client, f"{base}/admin/{quote(realm, safe='')}/console/whoami", token)
    whoami = _json_object(whoami_response)
    username = whoami.get("username") if whoami else None
    if isinstance(username, str) and username:
        result["request_whoami_username"] = username
        # This is an observation of the named whoami API, not token_subject
        # or an independently verified identity. Retain the existing key.
        result["whoami_username"] = username
    challenge = next(
        (value for name, value in identity_response.headers.items() if name.lower() == "www-authenticate"), ""
    )
    rejected = (
        not identity_response.error
        and not identity_response.truncated
        and identity_response.status == 401
        and re.match(r"^Bearer\b", challenge, re.I) is not None
        and re.search(r'(?:^|,)\s*error="invalid_token"(?:,|$)', challenge, re.I) is not None
        and ownership.matches_intended_credentials
    )
    hint = _token_realm_hint(token)
    wrong_realm = hint is not None and hint != realm
    contradictory_read = any(scope["access"] is True for scope in scopes.values())
    credential_state = (
        "valid" if confirmed else "invalid" if rejected and not wrong_realm and not contradictory_read else "unknown"
    )
    reason = None
    if credential_state == "unknown":
        parts = [str(context["reason"])] if context is not None else []
        if wrong_realm:
            parts.append("untrusted token realm hint differs from selected verifier realm; not an invalid-token proof")
        parts.extend(
            f"{name}: {scope['error'] or 'readable response without an independent credential control'}"
            for name, scope in scopes.items()
        )
        reason = "; ".join(parts)
        debug = getattr(ctx, "debug_emit", None)
        if callable(debug):
            debug("keycloak token verification unavailable reason=" + reason)
    result.update(
        provided_credentials_ok=True if confirmed else False if credential_state == "invalid" else None,
        credential_state=credential_state,
        credential_verification_reason=reason,
        token_access="allowed" if confirmed else "denied" if credential_state == "invalid" else "unknown",
    )
    if confirmed:
        result["status"] = "valid_credentials"
    elif context is not None or any(scope["access"] is True for scope in scopes.values()):
        result["status"] = "detected"
    if context is not None:
        result.update(http_auth_context=context, inventory_source="custom_headers", auth_required=None)
    return result


def data_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    result = dict(prior)
    enum_realms = bool(getattr(ctx.args, "enum_realms", False))
    show_realms = bool(getattr(ctx.args, "show_realms", False))
    show_clients = bool(getattr(ctx.args, "show_clients", False))
    discovery = bool(getattr(ctx.args, "discover", False))
    if not (enum_realms or show_realms or show_clients):
        if discovery:
            from .discover import discover

            result["content_discovery"] = discover(ctx, result)
        return result
    base = str(prior.get("api_endpoint") or "")
    token = _candidate_token(ctx)
    client = _client(ctx)
    if enum_realms:
        selected = _realms(ctx.args, str(getattr(ctx.target, "path", "") or ""))
        found: set[str] = set()
        detected_realm = prior.get("detected_realm")
        if isinstance(detected_realm, str) and detected_realm in selected:
            found.add(detected_realm)
        for realm in selected:
            if realm in found:
                continue
            realm_url = f"{base}/realms/{quote(realm, safe='')}"
            realm_response = _get_public(client, realm_url)
            realm_data = _json_object(realm_response)
            if not _realm_response(realm_data, realm):
                continue
            resolved_url = str(realm_response.final_url or realm_url)
            oidc_response = _get_public(client, f"{resolved_url}/.well-known/openid-configuration")
            oidc_data = _json_object(oidc_response)
            if not _oidc_response(oidc_data, realm) or realm_data is None or oidc_data is None:
                continue
            issuer = str(oidc_data["issuer"])
            if (
                realm_data.get("token-service") == issuer + "/protocol/openid-connect"
                and realm_data.get("account-service") == issuer + "/account"
            ):
                found.add(realm)
        result["public_realms"] = sorted(found)
        result["public_realm_candidates_checked"] = len(selected)
    if show_realms:
        for key in (
            "visible_realms",
            "realms_partial",
            "realms_error",
            "realms_access",
            "realms_latest_access",
            "realms_observation_phase",
            "realms_truncated",
            "realm_settings",
            "realm_settings_access",
            "realm_settings_errors",
        ):
            result.pop(key, None)
        response = _get(client, f"{base}/admin/realms", token)
        realm_names = _realm_names(response)
        observation = _scope(response, realm_names is not None, "data")
        result["realms_latest_access"] = (
            "allowed" if observation["access"] is True else "denied" if observation["access"] is False else "unknown"
        )
        if realm_names is None:
            realm_names = _previous_realms(ctx, base, token)
            if realm_names is not None:
                result["realms_partial"] = True
                result["realms_observation_phase"] = "auth"
            result["realms_error"] = observation["error"]
        if realm_names is not None:
            result["realms_access"] = "allowed"
            result.setdefault("realms_observation_phase", "data")
            result["visible_realms"] = realm_names[:1000]
            result["realms_truncated"] = len(realm_names) > 1000
            settings: list[dict[str, Any]] = []
            settings_access: dict[str, str] = {}
            settings_errors: dict[str, str] = {}
            for realm in realm_names[:1000]:
                detail = _get(client, f"{base}/admin/realms/{quote(realm, safe='')}", token)
                parsed = _realm_settings(_json_object(detail), realm)
                if parsed is not None:
                    settings.append(parsed)
                else:
                    scope = _scope(detail, False, "data")
                    settings_access[realm] = "denied" if scope["access"] is False else "unknown"
                    settings_errors[realm] = str(scope["error"])
            result["realm_settings"] = settings
            if settings_access:
                result["realm_settings_access"] = settings_access
                result["realm_settings_errors"] = settings_errors
        else:
            result.pop("visible_realms", None)
            result["realms_access"] = result["realms_latest_access"]
    if show_clients:
        for key in (
            "visible_clients",
            "client_settings",
            "clients_access",
            "clients_errors",
            "clients_error_details",
            "clients_partial",
            "clients_truncated",
            "clients_latest_access",
        ):
            result.pop(key, None)
        names: list[str] = []
        settings_by_name: dict[str, dict[str, Any]] = {}
        clients_access: dict[str, str] = {}
        clients_errors: dict[str, str] = {}
        clients_error_details: dict[str, str] = {}
        clients_latest_access: dict[str, str] = {}
        limit = getattr(ctx.args, "show_clients", None)
        max_count = int(limit) if isinstance(limit, int) and not isinstance(limit, bool) else 10_000
        any_access = False
        clients_truncated = False
        client_realms = (
            tuple(result["public_realms"])
            if enum_realms and isinstance(result.get("public_realms"), list)
            else _realms(ctx.args, str(getattr(ctx.target, "path", "") or ""))
        )
        for realm in client_realms:
            offset = 0
            seen_pages: set[tuple[str, ...]] = set()
            while offset < max_count:
                page_size = min(100, max_count - offset)
                response = _get(
                    client,
                    f"{base}/admin/realms/{quote(realm, safe='')}/clients?first={offset}&max={page_size}",
                    token,
                )
                if response.status != 200 or response.error:
                    scope = _scope(response, False, "data")
                    clients_latest_access[realm] = "denied" if scope["access"] is False else "unknown"
                    if offset == 0:
                        clients_access[realm] = clients_latest_access[realm]
                    clients_errors[realm] = "transport error" if response.error else f"HTTP {response.status}"
                    clients_error_details[realm] = str(scope["error"])
                    break
                data = _json_list(response)
                if data is None:
                    clients_latest_access[realm] = "unknown"
                    if offset == 0:
                        clients_access[realm] = "unknown"
                    clients_errors[realm] = "response truncated" if response.truncated else "invalid collection"
                    clients_error_details[realm] = str(_scope(response, False, "data")["error"])
                    break
                valid_rows = [
                    item
                    for item in data
                    if isinstance(item, dict) and isinstance(item.get("clientId"), str) and item["clientId"].strip()
                ]
                if len(valid_rows) != len(data):
                    clients_errors[realm] = "invalid client row in HTTP 200 collection"
                    if offset == 0:
                        clients_access[realm] = "unknown"
                clients_latest_access[realm] = "allowed" if len(valid_rows) == len(data) else "unknown"
                any_access |= bool(valid_rows) or not data
                page_names = tuple(str(item["clientId"]) for item in valid_rows)
                if page_names in seen_pages:
                    clients_errors[realm] = "pagination repeated a page"
                    break
                seen_pages.add(page_names)
                names.extend(f"{realm}/{name}" for name in page_names)
                for item in valid_rows:
                    parsed = _client_settings(item, realm)
                    if parsed is not None:
                        settings_by_name[f"{realm}/{parsed['client_id']}"] = parsed
                if len(data) < page_size:
                    break
                offset += page_size
            else:
                # A full last page is a lower bound; do not request beyond the
                # user's limit just to distinguish an exact fit from more rows.
                clients_truncated = True
        if any_access:
            selected_names = sorted(set(names))[:max_count]
            clients_truncated |= len(set(names)) > len(selected_names)
            result["visible_clients"] = selected_names
            result["client_settings"] = [settings_by_name[name] for name in selected_names if name in settings_by_name]
        if clients_access:
            result["clients_access"] = clients_access
        result["clients_partial"] = bool(clients_errors)
        result["clients_truncated"] = clients_truncated
        result["clients_latest_access"] = clients_latest_access
        if clients_errors:
            result["clients_errors"] = clients_errors
            result["clients_error_details"] = {
                realm: clients_error_details.get(realm, reason) for realm, reason in clients_errors.items()
            }
    if discovery:
        ready = getattr(ctx, "emit_ready_inventory", None)
        if callable(ready):
            ready(result)
        from .discover import discover

        result["content_discovery"] = discover(ctx, result)
    debug = getattr(ctx, "debug_emit", None)
    if callable(debug):
        if result.get("realms_error"):
            debug("keycloak realms verification unavailable reason=" + str(result["realms_error"]))
        for realm, reason in (result.get("realm_settings_errors") or {}).items():
            debug(f"keycloak realm settings realm={realm} verification unavailable reason={reason}")
        for realm, reason in (result.get("clients_error_details") or result.get("clients_errors") or {}).items():
            debug(f"keycloak clients realm={realm} verification unavailable reason={reason}")
    return result
