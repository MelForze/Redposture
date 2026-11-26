"""Jupyter Server/Notebook read-only discovery; never create a session or kernel."""

from __future__ import annotations

import re
from collections.abc import Callable
from contextlib import nullcontext
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from ...clients.http_api import HttpResponse, http_response_requires_https
from ...detection_steps import DetectionRequests, run_requests
from ...http_headers import HttpAuthHeaderContext, http_auth_header_context
from ...json_stream import JSONPath, JSONScalarStream
from ...storage_discovery import DiscoveryCollector
from ..token_api import ReadBudget, access, bases, json_value, request, safe_path, verdict
from .contents import ContentsFrontier, scan_file_model, stream_file_model
from .types import DetectionStatus

host_stage = None


def _get(ctx: Any, base: str, path: str, token: str | None = None, *, budget: ReadBudget | None = None) -> Any:
    return request(ctx, base, path, header="Authorization", token=token, budget=budget)


def _status(data: Any) -> bool:
    return (
        isinstance(data, dict)
        and all(type(data.get(key)) is int and data[key] >= 0 for key in ("connections", "kernels"))
        and all(isinstance(data.get(key), str) for key in ("started", "last_activity"))
    )


def _contents(data: Any) -> bool:
    return (
        isinstance(data, dict)
        and isinstance(data.get("type"), str)
        and data.get("type") in {"directory", "notebook", "file"}
        and isinstance(data.get("path"), str)
        and isinstance(data.get("name"), str)
    )


def _kernelspecs(data: Any) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("default"), str):
        return False
    specs = data.get("kernelspecs")
    if not isinstance(specs, dict) or not specs or data["default"] not in specs:
        return False
    for name, model in specs.items():
        if not isinstance(name, str) or not name or not isinstance(model, dict) or model.get("name") != name:
            return False
        spec = model.get("spec")
        if not isinstance(spec, dict) or not isinstance(model.get("resources"), dict):
            return False
        argv = spec.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(arg, str) for arg in argv):
            return False
        if not all(isinstance(spec.get(key), str) and spec[key] for key in ("language", "display_name")):
            return False
    return True


def _stream_directory(
    ctx: Any,
    base: str,
    path: str,
    token: str | None,
    budget: ReadBudget,
    discovery: DiscoveryCollector,
    rows: list[dict[str, Any]],
    pending: ContentsFrontier,
    on_status: Callable[[int], None] | None = None,
) -> tuple[bool, bool]:
    """Traverse a large Contents API listing without materializing the JSON body."""
    root: dict[str, str] = {}
    current: dict[str, Any] = {}
    current_index: int | None = None
    fragments: dict[JSONPath, str] = {}
    has_content_array = False
    inventory_truncated = False
    invalid_child = False

    def finish_child() -> None:
        nonlocal current, invalid_child, inventory_truncated
        if current_index is None:
            return
        child = current
        if (
            not _contents(child)
            or not safe_path(child["path"])
            or child["path"].startswith("/")
            or not child["path"].startswith(path + "/" if path else "")
        ):
            invalid_child = True
        else:
            if len(rows) < 5000:
                rows.append({key: child.get(key) for key in ("name", "path", "type", "size", "writable")})
            else:
                inventory_truncated = True
            pending.append(child["path"], child["type"])
        current = {}

    def field(path_parts: JSONPath, value: Any) -> None:
        nonlocal current_index
        if len(path_parts) == 1 and path_parts[0] in {"name", "path", "type"}:
            root[str(path_parts[0])] = value
        elif len(path_parts) == 3 and path_parts[0] == "content" and isinstance(path_parts[1], int):
            index = path_parts[1]
            if current_index != index:
                finish_child()
                current_index = index
            if path_parts[2] in {"name", "path", "type", "size", "writable"}:
                current[str(path_parts[2])] = value

    def on_string(path_parts: JSONPath, text: str, final: bool) -> None:
        if len(path_parts) == 2 and path_parts[0] == "content" and isinstance(path_parts[1], int):
            raise ValueError("Contents API directory entry is not an object")
        if not (
            len(path_parts) == 1
            and path_parts[0] in {"name", "path", "type"}
            or len(path_parts) == 3
            and path_parts[0] == "content"
            and isinstance(path_parts[1], int)
            and path_parts[2] in {"name", "path", "type"}
        ):
            return
        value = fragments.get(path_parts, "") + text
        if len(value) > 4096:
            raise ValueError("Contents API field exceeds path limit")
        if final:
            fragments.pop(path_parts, None)
            field(path_parts, value)
        else:
            fragments[path_parts] = value

    def on_container(path_parts: JSONPath, kind: str) -> None:
        nonlocal has_content_array, current_index
        if path_parts == ("content",):
            if kind != "array":
                raise ValueError("Contents API directory has no child array")
            has_content_array = True
        elif len(path_parts) == 2 and path_parts[0] == "content" and isinstance(path_parts[1], int):
            if kind != "object":
                raise ValueError("Contents API directory entry is not an object")
            if current_index != path_parts[1]:
                finish_child()
                current_index = path_parts[1]

    def on_primitive(item: tuple[JSONPath, Any]) -> None:
        path_parts, value = item
        if len(path_parts) == 2 and path_parts[0] == "content" and isinstance(path_parts[1], int):
            raise ValueError("Contents API directory entry is not an object")
        field(path_parts, value)

    parser = JSONScalarStream(on_string, on_primitive=on_primitive, on_container=on_container)
    request_path = "/api/contents" + ("/" + quote(path, safe="/") if path else "") + "?content=1"
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "token " + token

    def on_response(status: int, response_headers: Any) -> None:
        if on_status is not None:
            on_status(status)
        media_type = next(
            (str(value).lower() for key, value in response_headers.items() if str(key).lower() == "content-type"), ""
        )
        if status != 200 or "json" not in media_type:
            raise ValueError("unexpected Contents API response")

    def on_chunk(chunk: bytes) -> None:
        if not discovery.charge(len(chunk)):
            raise TimeoutError("discover_time")
        parser.feed(chunk)

    try:
        response = ctx.lifecycle_state.http.request_stream(
            "GET",
            base + request_path,
            on_chunk=on_chunk,
            on_response=on_response,
            chunk_size=64 * 1024,
            headers=headers,
            timeout=budget.timeout(),
            deadline=discovery.deadline,
        )
        if response.status != 200 or response.error or response.truncated:
            return False, inventory_truncated
        parser.finish()
        finish_child()
    except (OSError, TimeoutError, UnicodeError, ValueError):
        return False, inventory_truncated
    return (
        parser.root_kind == "object"
        and has_content_array
        and root.get("type") == "directory"
        and root.get("path") == path
        and isinstance(root.get("name"), str)
        and not invalid_child,
        inventory_truncated,
    )


def detect_record(ctx: Any) -> dict[str, Any]:
    return run_requests(detect_requests(ctx), lambda base, path: _get(ctx, base, path))


def _header_evidence(
    context: HttpAuthHeaderContext, response: HttpResponse, *, read_ok: bool, phase: str, path: str
) -> dict[str, Any]:
    if not context.custom_header_names:
        return {}
    reason = (
        "submitted token is replaced or confounded by custom HTTP authentication headers: "
        if phase == "auth" and not context.matches_intended_credentials
        else "anonymous control carries custom HTTP authentication headers: "
    ) + ", ".join(context.custom_header_names)
    reason += f"; {phase} GET {path} status={response.status}"
    if response.error:
        reason += f"; {response.error}"
    return {
        "http_auth_context": {
            "source": "custom_headers",
            "header_names": list(context.custom_header_names),
            "replaced_header_names": list(context.replaced_header_names),
            "request_access": "allowed" if read_ok else "denied" if response.status in {401, 403} else "unknown",
            "phase": phase,
            "path": path,
            "reason": reason,
        },
        "auth_inference_error": reason,
        "debug_events": [f"http_auth_context source=custom_headers {reason}"],
    }


def _anonymous_surface_access(
    response: HttpResponse | None, *, allowed: bool, context: HttpAuthHeaderContext
) -> bool | None:
    if context.custom_header_names or response is None or response.error or response.truncated:
        return None
    return True if allowed else False if response.status in {401, 403} else None


def _surface_rows(data: Any, name: str) -> bool:
    return isinstance(data, list) and all(
        isinstance(item, dict)
        and (isinstance(item.get("name"), str) if name == "terminals" else isinstance(item.get("id"), str))
        and (isinstance(item.get("kernel"), dict) if name == "sessions" else True)
        and (isinstance(item.get("name"), str) if name == "kernels" else True)
        for item in data
    )


def detect_requests(ctx: Any) -> DetectionRequests:
    reachable = False
    for base in bases(ctx):
        response = yield (base, "/api")
        reachable |= response.status > 0
        data = json_value(response)
        version = data.get("version") if isinstance(data, dict) and response.status == 200 else None
        if isinstance(version, str) and version and response.final_url:
            final = urlsplit(response.final_url)
            original = urlsplit(base)
            api_path = final.path.rstrip("/")
            if (final.scheme, final.netloc) == (original.scheme, original.netloc) and api_path.endswith("/api"):
                base = urlunsplit((final.scheme, final.netloc, api_path[:-4], "", ""))
        status_response = yield (base, "/api/status")
        status = json_value(status_response)
        status_shape = status_response.status == 200 and _status(status)
        signals = ["jupyter.api_version"] if isinstance(version, str) and version else []
        if status_shape:
            signals.append("jupyter.status")
        else:
            login = yield (base, "/login")
            text = login.text.lower()
            if (
                login.status == 200
                and not login.error
                and not login.truncated
                and "jupyter" in text
                and any(
                    marker in text for marker in ("login_form", 'name="_xsrf"', "jupyter-config-data", "jupyterhub")
                )
            ):
                signals.append("jupyter.login")
        if len(signals) < 2 and isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+[A-Za-z0-9.+_-]*", version):
            # A valid token may redirect /login while an Authorizer denies
            # /api/status. A full kernelspec model is an independent signal;
            # a version string or a generic kernelspecs dictionary alone is not.
            specs_response = yield (base, "/api/kernelspecs")
            if specs_response.status == 200 and _kernelspecs(json_value(specs_response)):
                signals.append("jupyter.kernelspecs")
        if len(signals) >= 2:
            required = (
                False
                if status_shape
                else True
                if not status_response.error
                and not status_response.truncated
                and (status_response.status in {401, 403} or "/login" in str(status_response.final_url))
                else None
            )
            kernels_response = (yield (base, "/api/kernels")) if status_shape else None
            kernels = json_value(kernels_response) if kernels_response is not None else None
            kernels_allowed = (
                kernels_response is not None and kernels_response.status == 200 and _surface_rows(kernels, "kernels")
            )
            terminals_response = yield (base, "/api/terminals")
            terminals = json_value(terminals_response)
            terminals_allowed = terminals_response.status == 200 and _surface_rows(terminals, "terminals")
            header_context = http_auth_header_context()
            if header_context.custom_header_names:
                required = None
            evidence = _header_evidence(
                header_context, status_response, read_ok=status_shape, phase="detect", path="/api/status"
            )
            if not evidence and required is None:
                reason = f"GET /api/status did not establish anonymous policy: status={status_response.status}"
                reason += (
                    f"; {status_response.error}" if status_response.error else "; no complete typed status response"
                )
                evidence = {"auth_inference_error": reason, "debug_events": [reason]}
            for name, rows, allowed in (
                ("kernels", kernels, kernels_allowed),
                ("terminals", terminals, terminals_allowed),
            ):
                if allowed and isinstance(rows, list) and getattr(ctx.args, "show_" + name, False):
                    source = "custom_headers" if header_context.custom_header_names else "anonymous"
                    evidence.update(
                        {
                            name: rows[:5000],
                            name + "_access": "allowed",
                            name + "_partial": len(rows) > 5000,
                            name + "_observation_phase": "detect",
                            name + "_observation_source": source,
                            "inventory_source": source,
                        }
                    )
            return {
                "host": ctx.host,
                "port": ctx.port,
                "service": "jupyter",
                "is_jupyter": True,
                "detection_status": "confirmed",
                "detection_signals": signals,
                "version": version,
                "api_endpoint": base,
                "auth_required": required,
                "anonymous_access": False
                if required is True
                else _anonymous_surface_access(status_response, allowed=status_shape, context=header_context),
                "anonymous_kernels_access": _anonymous_surface_access(
                    kernels_response, allowed=kernels_allowed, context=header_context
                ),
                "anonymous_terminals_access": _anonymous_surface_access(
                    terminals_response, allowed=terminals_allowed, context=header_context
                ),
                "rce_surfaces": [
                    name for name, allowed in (("kernel", kernels_allowed), ("terminal", terminals_allowed)) if allowed
                ],
                "rce_potential": kernels_allowed or terminals_allowed,
                "execute_verified": False,
                "status": "open_no_auth" if required is False else "auth_required" if required else "detected",
                **evidence,
            }
        if response.status > 0 and not http_response_requires_https(response.status, response.body):
            break
    state: DetectionStatus = "not_service" if reachable else "transport_failure"
    return {
        "host": ctx.host,
        "port": ctx.port,
        "service": "jupyter",
        "status": state,
        "detection_status": state,
        "is_jupyter": False,
    }


def auth_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    token = getattr(ctx.credential, "token", None)
    if not token:
        return dict(prior)
    response = _get(ctx, prior["api_endpoint"], "/api/status", token)
    data = json_value(response)
    header_context = http_auth_header_context({"Authorization": f"token {token}"})
    selected_path = "/api/status"
    verifiers = [(selected_path, response)]
    read_ok = response.status == 200 and _status(data)
    # The public /api version endpoint never verifies a token. A protected
    # status endpoint becoming readable does; an already open server does not.
    protected = prior.get("auth_required") is True
    valid = protected and header_context.matches_intended_credentials and read_ok
    invalid = False
    if prior.get("auth_required") is None and response.status != 429:
        # A missing/proxied status API must not prevent a real token proof.
        # First prove that the identity API denies anonymous access; a public
        # identity model cannot distinguish this token from an arbitrary one.
        anonymous_response = _get(ctx, prior["api_endpoint"], "/api/me")
        anonymous_identity = json_value(anonymous_response)
        verifiers.append(("anonymous /api/me", anonymous_response))
        protected = (
            not header_context.custom_header_names
            and anonymous_response.status in {401, 403}
            and isinstance(anonymous_identity, dict)
            and isinstance(anonymous_identity.get("message"), str)
            and anonymous_identity.get("message") in {"Forbidden", "Unauthorized"}
            and "reason" in anonymous_identity
            and anonymous_identity["reason"] is None
        )
    if protected and not valid and response.status != 429:
        identity_response = _get(ctx, prior["api_endpoint"], "/api/me", token)
        verifiers.append(("/api/me", identity_response))
        identity = json_value(identity_response)
        user = identity.get("identity") if isinstance(identity, dict) else None
        valid = (
            header_context.matches_intended_credentials
            and identity_response.status == 200
            and isinstance(user, dict)
            and isinstance(user.get("username"), str)
            and bool(user["username"])
        )
        # /api/me is an authenticated identity endpoint, not a resource ACL.
        invalid = (
            header_context.matches_intended_credentials
            and identity_response.status in {401, 403}
            and isinstance(identity, dict)
            and isinstance(identity.get("message"), str)
            and identity.get("message") in {"Forbidden", "Unauthorized"}
            and "reason" in identity
            and identity["reason"] is None
        )

        response = identity_response
        selected_path = "/api/me"
        read_ok = (
            response.status == 200
            and isinstance(user, dict)
            and isinstance(user.get("username"), str)
            and bool(user["username"])
        )

    result = verdict(prior, response, valid, invalid)
    evidence = _header_evidence(header_context, response, read_ok=read_ok, phase="auth", path=selected_path)
    if evidence:
        evidence["debug_events"] = list(prior.get("debug_events") or []) + evidence["debug_events"]
        result.update(evidence)
        if not valid and not invalid:
            result["credential_verification_reason"] = evidence["auth_inference_error"]
    if not valid and not invalid:
        details: list[str] = []
        for path, observed in verifiers:
            detail = f"GET {path} status={observed.status}"
            if observed.error:
                detail += f"; {observed.error}"
            elif observed.status >= 400:
                detail += f"; {observed.text}"
            else:
                detail += "; no complete independently protected token proof"
            if observed.truncated:
                detail += "; incomplete response"
            details.append(detail)
        reason = result["credential_verification_reason"] + "; " + "; ".join(details)
        result["credential_verification_reason"] = reason
        result["debug_events"] = list(result.get("debug_events") or []) + [reason]
        debug = getattr(ctx, "debug_emit", None)
        if callable(debug):
            debug("jupyter token verification unavailable reason=" + reason)
    return result


def data_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    result = dict(prior)
    if http_auth_header_context().custom_header_names:
        result["inventory_source"] = "custom_headers"
    token = getattr(ctx.credential, "token", None) if prior.get("token_valid") else None
    base = prior["api_endpoint"]
    budget = ReadBudget(ctx.args, started_at=getattr(ctx, "discovery_started_at", None))
    states: list[str] = []
    requested: list[str] = []
    inventory_truncated = False
    for name in ("sessions", "kernels", "terminals"):
        if not getattr(ctx.args, "show_" + name, False):
            continue
        requested.append(name)
        response = _get(ctx, base, "/api/" + name, token)
        data = json_value(response)
        valid = _surface_rows(data, name)
        state = access(response, valid) if not response.error and not response.truncated else "unknown"
        result[name + "_access"] = state
        if state == "allowed":
            result[name] = data[:5000]
            result[name + "_partial"] = len(data) > 5000
            if result[name + "_partial"]:
                result[name + "_error"] = "bounded snapshot item limit"
                budget.partial = True
            result[name + "_observation_phase"] = "data"
            result[name + "_observation_source"] = (
                "custom_headers"
                if http_auth_header_context().custom_header_names
                else "provided_token"
                if token
                else "anonymous"
            )
        elif (
            prior.get(name + "_observation_source", prior.get("inventory_source")) in {"custom_headers", "anonymous"}
            and prior.get(name + "_access") == "allowed"
            and isinstance(prior.get(name), list)
        ):
            result[name + "_latest_access"] = state
            result[name + "_access"] = "allowed"
            result[name + "_partial"] = True
            result[name + "_error"] = response.error or f"GET /api/{name} returned status={response.status}"
            inventory_truncated = True
            state = "allowed"
        states.append(state)
    discover = bool(getattr(ctx.args, "discover", False))
    discovery = DiscoveryCollector("jupyter", ctx, prior) if discover else None
    if discovery is not None:
        discovery.declare_sources("contents_models", "notebook_contents", "file_contents")
    if getattr(ctx.args, "show_contents", False) or discover:
        if getattr(ctx.args, "show_contents", False):
            requested.append("contents")
        selected_path = str(getattr(ctx.args, "path", "")).rstrip("/")
        visited = 0
        rows: list[dict[str, Any]] = []
        content_state = "unknown"
        content_partial = False
        try:
            with ContentsFrontier(selected_path, disk=discover) as pending:
                while pending and budget.allowed() and (discovery is None or discovery.allowed()):
                    path = pending.popleft()
                    visited += 1
                    if visited > 5000 and not discover:
                        content_partial = True
                        break
                    with (
                        discovery.source_attempt(
                            "jupyter.contents_models", scope="selected_Contents_API_metadata_and_directory_models"
                        )
                        if discovery is not None
                        else nullcontext() as evidence
                    ):
                        response = _get(
                            ctx,
                            base,
                            "/api/contents" + ("/" + quote(path, safe="/") if path else "") + "?content=1",
                            token,
                            budget=budget,
                        )
                        if evidence is not None:
                            evidence.status = response.status
                        if discover and response.truncated and discovery is not None:
                            metadata_response = _get(
                                ctx,
                                base,
                                "/api/contents" + ("/" + quote(path, safe="/") if path else "") + "?content=0",
                                token,
                                budget=budget,
                            )
                            assert evidence is not None
                            evidence.status = metadata_response.status
                            if not budget.consume(metadata_response):
                                content_partial = True
                                continue
                            metadata = json_value(metadata_response)
                            state = access(metadata_response, _contents(metadata))
                            if visited == 1:
                                content_state = state
                            if state != "allowed" or metadata.get("path") != path:
                                content_partial = True
                                continue
                            if metadata.get("type") == "directory":
                                complete, clipped_inventory = _stream_directory(
                                    ctx,
                                    base,
                                    path,
                                    token,
                                    budget,
                                    discovery,
                                    rows,
                                    pending,
                                    on_status=lambda status: setattr(evidence, "status", status),
                                )
                                if complete:
                                    evidence.accept()
                                inventory_truncated |= clipped_inventory
                                if not complete:
                                    content_partial = True
                                continue
                            if metadata.get("type") == "file":
                                evidence.accept()
                                if visited == 1:
                                    rows.append(
                                        {key: metadata.get(key) for key in ("name", "path", "type", "size", "writable")}
                                    )
                                content_partial |= not stream_file_model(ctx, base, path, token, budget, discovery)
                                continue
                            if metadata.get("type") != "notebook":
                                content_partial = True
                                continue
                            if visited == 1:
                                rows.append(
                                    {key: metadata.get(key) for key in ("name", "path", "type", "size", "writable")}
                                )
                            evidence.accept()
                            request_path = "/api/contents/" + quote(path, safe="/") + "?content=1"
                            headers = {"Accept": "application/json"}
                            if token:
                                headers["Authorization"] = "token " + token
                            with discovery.source_attempt(
                                "jupyter.notebook_contents", scope="selected_notebook_JSON_bodies"
                            ) as notebook_evidence:
                                if not discovery.stream_json_scalars(
                                    ctx.lifecycle_state.http,
                                    base + request_path,
                                    "jupyter/notebook/" + path,
                                    headers=headers,
                                    timeout=budget.timeout(),
                                    root_kind="object",
                                    on_status=lambda status: setattr(notebook_evidence, "status", status),
                                ):
                                    content_partial = True
                                else:
                                    notebook_evidence.accept()
                            continue
                        if not budget.consume(response):
                            content_partial = True
                            break
                        data = json_value(response)
                        state = access(response, _contents(data))
                        if visited == 1:
                            content_state = state
                        if state != "allowed" or data.get("path") != path:
                            if discovery is not None and pending.kind == "file":
                                scan_file_model(discovery, path, data, status=response.status, complete=False)
                            content_partial = True
                            continue
                        if evidence is not None:
                            evidence.accept()
                        if data["type"] == "directory":
                            children = data.get("content")
                            if not isinstance(children, list):
                                if evidence is not None:
                                    evidence.complete = False
                                content_partial = True
                                continue
                            for item in children:
                                if (
                                    not _contents(item)
                                    or not safe_path(item["path"])
                                    or item["path"].startswith("/")
                                    or not item["path"].startswith(path + "/" if path else "")
                                ):
                                    if evidence is not None:
                                        evidence.complete = False
                                    content_partial = True
                                    continue
                                if len(rows) < 5000:
                                    rows.append(
                                        {key: item.get(key) for key in ("name", "path", "type", "size", "writable")}
                                    )
                                else:
                                    inventory_truncated = True
                                    if not discover:
                                        content_partial = True
                                        break
                                if discover:
                                    pending.append(item["path"], item["type"])
                        elif data["type"] == "file" and discovery is not None:
                            content_partial |= not scan_file_model(discovery, path, data, status=response.status)
                            if visited == 1:
                                rows.append(
                                    {key: data.get(key) for key in ("name", "path", "type", "size", "writable")}
                                )
                        elif data["type"] == "notebook" and discover:
                            if isinstance(data.get("content"), dict):
                                if discovery is not None:
                                    with discovery.source_attempt(
                                        "jupyter.notebook_contents", scope="selected_notebook_JSON_bodies"
                                    ) as notebook_evidence:
                                        notebook_evidence.status = response.status
                                        discovery.add("jupyter/notebook/" + data["path"], data["content"], charge=False)
                                        notebook_evidence.accept()
                            else:
                                if evidence is not None:
                                    evidence.complete = False
                                content_partial = True
                        else:
                            if len(rows) < 5000:
                                rows.append(
                                    {key: data.get(key) for key in ("name", "path", "type", "size", "writable")}
                                )
                            else:
                                inventory_truncated = True
                content_partial |= bool(pending)
        except OSError as exc:
            content_partial = True
            if discovery is not None:
                discovery.partial("jupyter/contents", "storage_failure:" + str(exc))
        states.append(content_state)
        result["contents_access"] = content_state
        if content_state == "allowed":
            result["contents"] = rows
        result["contents_partial"] = content_partial or inventory_truncated
        budget.partial |= content_partial
        if content_partial:
            result["contents_error"] = "incomplete content inventory or discovery budget reached"
        if discover:
            if discovery is not None:
                if content_partial or budget.partial:
                    discovery.partial("jupyter/contents", budget.reason or "incomplete_content_traversal")
                result["content_discovery"] = discovery.result()
    result["inventory_requested"] = requested
    catalogue_sources = {
        result[name + "_observation_source"]
        for name in ("sessions", "kernels", "terminals")
        if result.get(name + "_access") == "allowed" and name + "_observation_source" in result
    }
    if catalogue_sources:
        result["inventory_source"] = next(iter(catalogue_sources)) if len(catalogue_sources) == 1 else "mixed"
    result["content_discovery_partial"] = budget.partial
    if discover and budget.reason is not None:
        result["discovery_budget_reason"] = budget.reason
    result["inventory_status"] = (
        "complete"
        if states and all(s == "allowed" for s in states) and not budget.partial and not inventory_truncated
        else "partial"
        if any(s == "allowed" for s in states)
        else "unavailable"
    )
    if getattr(ctx.args, "execute", None):
        from ..execution_api import finish
        from .execution import execute

        result["execution"] = finish(execute(ctx, prior), max_bytes=ctx.args.execute_max_bytes)
        result["execute_verified"] = result["execution"]["executed"]
        if result["execution"].get("status") == "partial":
            result["partial"] = True
        if not result["execute_verified"] or result["execution"].get("cleanup") == "failed":
            result["operational_failure"] = True
    return result


# Native adapters must not bypass an explicitly replaced synchronous detector.
_SYNC_DETECT_RECORD = detect_record
