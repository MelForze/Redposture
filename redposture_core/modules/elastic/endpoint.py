"""One explicitly requested Elastic API response, retained outside the heap."""

from __future__ import annotations

import base64
import codecs
import gzip
import hashlib
import json
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from ...clients.http_api import HttpResponse
from ...discovery_json import DiskJSONDocument
from ...discovery_values import DiskBackedText
from ...scheduler import NestedSchedulerCancelled
from .http_session import ElasticHttpSession


def validate_endpoint_path(value: Any) -> str:
    if not isinstance(value, str) or not value or not value.startswith("/") or value.startswith("//"):
        raise ValueError("--endpoint must be an origin-relative API path beginning with /")
    try:
        value.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError("--endpoint must contain valid UTF-8") from exc
    parsed = urlsplit(value)
    if parsed.scheme or parsed.netloc or parsed.fragment or "#" in value:
        raise ValueError("--endpoint must not contain a URL, authority or fragment")
    decoded = value
    for _ in range(8):
        if any(ord(c) < 32 or ord(c) == 127 for c in decoded) or "\\" in decoded:
            raise ValueError("--endpoint must not contain control characters or backslashes")
        if decoded.startswith("//"):
            raise ValueError("--endpoint must not contain an encoded authority")
        path = urlsplit(decoded).path
        if path.startswith("//") or any(part in {".", ".."} for part in path.split("/")):
            raise ValueError("--endpoint must not escape the selected API path")
        new = unquote(decoded)
        if new == decoded:
            return value
        decoded = new
    raise ValueError("--endpoint has excessive nested escaping")


def check_cancelled(ctx: Any) -> None:
    callback = getattr(ctx, "cancelled", None)
    if (callable(callback) and callback()) or getattr(
        getattr(ctx, "lifecycle_state", None), "_panel_http_closed", False
    ):
        raise NestedSchedulerCancelled("cancelled during Elastic API response")


def _body_text(raw: Any, content_encoding: str, deadline: float, ctx: Any) -> tuple[DiskBackedText, str, str | None]:
    def expired():
        check_cancelled(ctx)
        if time.monotonic() >= deadline:
            raise TimeoutError("Elastic API response processing deadline exceeded")

    text = DiskBackedText()
    reader = None
    try:
        raw.seek(0)
        reader = gzip.GzipFile(fileobj=raw) if content_encoding == "gzip" else raw
        if content_encoding not in {"", "identity", "gzip"}:
            raise ValueError("unsupported Content-Encoding: " + content_encoding)
        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        while chunk := reader.read(65536):
            expired()
            text.append_text(decoder.decode(chunk))
        text.append_text(decoder.decode(b"", final=True))
        text.finish()
        return text, "utf-8", None
    except TimeoutError:
        text.close()
        raise
    except (UnicodeError, ValueError, OSError, EOFError) as exc:
        text.close()
        text = DiskBackedText()
        raw.seek(0)
        try:
            while chunk := raw.read(65535):
                expired()
                text.append_text(base64.b64encode(chunk).decode("ascii"))
            text.finish()
        except BaseException:
            text.close()
            raise
        return text, "base64", str(exc)
    except BaseException:
        text.close()
        raise
    finally:
        if reader is not None and reader is not raw:
            reader.close()


def _complete_text_prefix(value: DiskBackedText, ctx: Any, deadline: float) -> DiskBackedText:
    size = last = 0
    for chunk in value.iter_text_chunks():
        check_cancelled(ctx)
        if time.monotonic() >= deadline:
            raise TimeoutError("Elastic API response processing deadline exceeded")
        end = chunk.rfind("\n")
        if end >= 0:
            last = size + end + 1
        size += len(chunk)
    prefix = DiskBackedText()
    try:
        for chunk in value.iter_text_chunks():
            check_cancelled(ctx)
            if time.monotonic() >= deadline:
                raise TimeoutError("Elastic API response processing deadline exceeded")
            if last <= 0:
                break
            prefix.append_text(chunk[:last])
            last -= len(chunk)
        prefix.finish()
        return prefix
    except BaseException:
        prefix.close()
        raise


@dataclass
class EndpointRead:
    metadata: dict[str, Any]
    payload: Any
    response: HttpResponse
    parse_error: str | None = None
    supported: bool = True


def read_endpoint(
    ctx: Any,
    pool: Any,
    url: str,
    path: str,
    *,
    headers: dict[str, str],
    deadline: float,
    method: str = "GET",
    body: bytes | None = None,
    parse_for_discovery: bool = True,
) -> EndpointRead:
    """Retain the actual raw response once; never parse a body in RAM."""
    validate_endpoint_path(path)
    check_cancelled(ctx)
    digest = hashlib.sha256()
    received = 0
    sink_error = None
    recovered_json = False
    recovered_payload: Any = None
    recovery_error: str | None = None
    with tempfile.TemporaryFile("w+b") as raw:

        def accept(chunk: bytes):
            nonlocal received, sink_error
            try:
                check_cancelled(ctx)
                if time.monotonic() >= deadline:
                    raise TimeoutError("Elastic API response deadline exceeded")
                raw.write(chunk)
                digest.update(chunk)
                received += len(chunk)
            except BaseException as exc:
                sink_error = str(exc)
                raise

        response = pool.request_stream(
            method,
            url,
            on_chunk=accept,
            headers=headers,
            body=body,
            deadline=deadline,
            stream_response_body=True,
            follow_redirects_enabled=False,
            allow_cross_origin_redirects=False,
            preserve_authorization_on_cross_origin=False,
        )
        check_cancelled(ctx)
        content_type = next((str(v) for k, v in response.headers.items() if k.lower() == "content-type"), "")
        content_encoding = next(
            (str(v).strip().lower() for k, v in response.headers.items() if k.lower() == "content-encoding"), ""
        )
        text, encoding, decode_error = _body_text(raw, content_encoding, deadline, ctx)
        media_type = content_type.partition(";")[0].strip().lower()
        declared_json = media_type.endswith("/json") or media_type.endswith("+json")
        if (
            parse_for_discovery
            and encoding != "utf-8"
            and declared_json
            and content_encoding in {"", "identity", "gzip"}
        ):
            # A strict decoder can reject an entire chunk before the JSON
            # reader sees a closed field earlier in that chunk. Recover only
            # complete Unicode characters up to the first corrupt byte. The
            # dump remains the exact base64 spelling of the original wire.
            recovered_json = True
            recovery_document = DiskJSONDocument(deadline=deadline)
            recovery_reader: Any = None
            try:
                raw.seek(0)
                recovery_reader = gzip.GzipFile(fileobj=raw) if content_encoding == "gzip" else raw
                decoder = codecs.getincrementaldecoder("utf-8")("strict")
                try:
                    while True:
                        check_cancelled(ctx)
                        if time.monotonic() >= deadline:
                            raise TimeoutError("Elastic API response processing deadline exceeded")
                        piece = (
                            recovery_reader.read1(65_536)
                            if content_encoding == "gzip"
                            else recovery_reader.read(65_536)
                        )
                        try:
                            decoded = decoder.decode(piece, final=not piece)
                        except UnicodeDecodeError as exc:
                            # exc.object includes a decoder's un-emitted pending
                            # bytes. No byte from that prefix reached the JSON
                            # reader yet, so feeding complete characters once is safe.
                            valid = exc.object[: exc.start].decode("utf-8")
                            if valid:
                                recovery_document.feed(valid.encode("utf-8"))
                            raise
                        if decoded:
                            recovery_document.feed(decoded.encode("utf-8"))
                        if not piece:
                            break
                    recovered_payload = recovery_document.finish()
                except (ValueError, OSError, EOFError) as exc:
                    check_cancelled(ctx)
                    recovery_error = str(exc)
                    recovered_payload = recovery_document.partial_value()
            except BaseException:
                text.close()
                raise
            finally:
                recovery_document.close()
                if recovery_reader is not None and recovery_reader is not raw:
                    recovery_reader.close()
    error = "; ".join(dict.fromkeys(str(x) for x in (response.error, sink_error) if x)) or None
    complete = not error and not response.truncated
    metadata = {
        "path": path,
        "http_status": response.status,
        "received_bytes": received,
        "wire_sha256": digest.hexdigest(),
        "body_bytes": text.byte_length,
        "body_sha256": text.digest,
        "body_encoding": encoding,
        "content_type": content_type,
        "content_encoding": content_encoding,
        "body_complete": complete,
        "body": text,
        "error": error,
        "decode_error": decode_error,
    }
    if error and callable(getattr(ctx, "debug_emit", None)):
        ctx.debug_emit(
            "Elastic API response: "
            + json.dumps({k: v for k, v in metadata.items() if k != "body"}, ensure_ascii=False)
        )
    if not parse_for_discovery:
        return EndpointRead(metadata, None, response, supported=encoding == "utf-8")
    if encoding != "utf-8":
        if recovered_json:
            return EndpointRead(metadata, recovered_payload, response, recovery_error or decode_error, True)
        return EndpointRead(metadata, None, response, decode_error, False)
    document = DiskJSONDocument(deadline=deadline)
    parse_error = None
    try:
        for chunk in text.iter_text_chunks():
            check_cancelled(ctx)
            document.feed(chunk.encode("utf-8"))
        parsed = document.finish()
    except (ValueError, OSError, TimeoutError) as exc:
        try:
            partial = document.partial_value()
            is_json = "json" in content_type.lower()
            if partial is not None or is_json:
                parsed = partial
                parse_error = str(exc)
            else:
                parsed = text if complete else _complete_text_prefix(text, ctx, deadline)
        except BaseException:
            text.close()
            raise
    except BaseException:
        text.close()
        raise
    finally:
        document.close()
    return EndpointRead(metadata, parsed, response, parse_error)


def scan_endpoint(
    read: EndpointRead,
    path: str,
    *,
    vendor: str,
    options: Any,
    started_at: float,
    on_finding: Callable[..., Any] | None = None,
) -> Any:
    """Use the shared scanner only on this already-received API response."""
    from .discover import DiscoverEngine, DiscoverResponse

    def forbidden(_request):
        raise AssertionError("manual endpoint scan attempted another API request")

    engine = DiscoverEngine(forbidden, vendor=vendor, options=options, started_at=started_at, on_finding=on_finding)
    engine.coverage.scope = {
        "documents": "not_requested",
        "configuration": ["api_endpoint"],
        "api_endpoint": path,
        "scope": "only_selected_API_response",
    }
    reason = read.parse_error or read.metadata["error"]
    with engine._source_scope("api_endpoint"):
        surface = engine.coverage.surfaces["api_endpoint"]
        if read.supported and read.payload is not None:
            engine._scan_configuration("api_endpoint", read.payload, object_name=path, source_kind="api_endpoint")
        elif read.supported and not reason:
            engine._scan_configuration("api_endpoint", None, object_name=path, source_kind="api_endpoint")
        else:
            surface.objects_attempted += 1
        if not read.supported:
            surface.status = "unsupported"
            surface.error = reason or "unsupported API body encoding"
            surface.error_detail = {
                "status": read.response.status,
                "type": "proxy_unavailable" if read.metadata.get("proxy_error") else "unsupported_encoding",
                "reason": surface.error,
            }
        elif reason or read.response.truncated or not 200 <= read.response.status < 300:
            response = DiscoverResponse(
                status=read.response.status,
                payload=b"",
                error=reason,
                truncated=not read.metadata["body_complete"] or bool(read.parse_error),
            )
            engine._set_surface_failure("api_endpoint", response, None, attempted=0)
            if read.parse_error and not read.metadata["error"]:
                surface.error_detail = {
                    "status": read.response.status,
                    "type": "invalid_json",
                    "reason": read.parse_error,
                }
    report = engine._finalize()
    surface = engine.coverage.surfaces["api_endpoint"]
    if surface.status != "complete":
        report.error = surface.error
        report.error_detail = surface.error_detail
    return report


def dump_text_lines(prefix: str, metadata: dict[str, Any]) -> Iterator[str]:
    yield f"{prefix} [*] API Response (path:{metadata['path']}) (status:{metadata['http_status']})\n"
    yield f"{prefix} Response="
    yield from metadata["body"].iter_json_chunks()
    yield "\n"


def _request_context(ctx: Any, payload: dict[str, Any]) -> dict[str, Any]:
    credential = ctx.credential
    supplied = any(v is not None for v in (credential.username, credential.password, credential.token))
    ui = payload.get("surface") == "ui"
    valid = payload.get("credential_state") == "valid" if ui else payload.get("auth_valid") is True
    rejected = payload.get("credential_state") == "invalid" if ui else payload.get("auth_valid") is False
    return {
        "auth_context": ("verified" if valid else "provided_rejected" if rejected else "provided_unverified")
        if supplied
        else "anonymous",
        "username": credential.username,
        "effective_username": payload.get("effective_username") if valid and not ui else None,
        "ui_authenticated_username": payload.get("auth_username") if valid and ui else None,
        "credentials_source": credential.source,
        "surface": "ui_console_proxy" if payload.get("surface") == "ui" else "backend",
        "credential_verdict_changed": False,
    }


def _own_headers(ctx: Any, payload: dict[str, Any]) -> dict[str, str]:
    from . import actions

    credential = ctx.credential
    headers = actions._elastic_headers(
        username=credential.username, password=credential.password, api_token=credential.token
    )
    if payload.get("surface") == "ui":
        ui = payload.get("ui") or {}
        # The runtime restores these only for this exact selected actor/endpoint.
        if ui.get("session_cookie"):
            headers.pop("Authorization", None)
            headers["Cookie"] = str(ui["session_cookie"])
        for field, name, prefix in (
            ("session_token", "Authorization", "Bearer "),
            ("session_authorization", "Authorization", ""),
            ("session_api_key", "X-API-Key", ""),
        ):
            if ui.get(field):
                headers[name] = prefix + str(ui[field])
    return headers


def _ui_base(ctx: Any, payload: dict[str, Any]) -> str:
    base = str((payload.get("ui") or {}).get("endpoint") or "")
    parsed = urlsplit(base)
    if parsed.hostname != str(ctx.host).strip("[]") or (
        parsed.port or (443 if parsed.scheme == "https" else 80)
    ) != int(ctx.port):
        raise ValueError("UI Console origin differs from the selected target; request credentials were not forwarded")
    return base


def _proxy_url(base: str, path: str, method: str) -> str:
    from urllib.parse import urlencode

    validate_endpoint_path(path)
    parsed = urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("UI Console endpoint must have an HTTP origin without URL credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("UI Console endpoint must not contain a query or fragment")
    # Encode the entire backend path as one query value. Its query cannot change
    # the fixed backend method or select a different data source.
    return base.rstrip("/") + "/api/console/proxy?" + urlencode({"path": path, "method": method})


def _proxy_unavailable(response: HttpResponse, parsed_body: Any = None) -> str | None:
    content_type = next((str(v).lower() for k, v in response.headers.items() if k.lower() == "content-type"), "")
    leading = response.body.lstrip()[:32].lower()
    if response.error:
        return response.error
    if "html" in content_type or leading.startswith((b"<!doctype", b"<html", b"<head", b"<form")):
        return "UI Console proxy returned HTML instead of a backend API response"
    if response.status in {401, 403}:
        value = parsed_body
        if value is None:
            try:
                value = json.loads(response.body)
            except (ValueError, UnicodeError):
                value = None
        error = value.get("error") if isinstance(value, Mapping) else None
        if not isinstance(error, Mapping) or not isinstance(error.get("type"), str):
            return "UI Console route denied access; backend operation permission is unverified"
    if response.status in {301, 302, 303, 307, 308, 429, 502, 503, 504}:
        return f"UI Console proxy unavailable status={response.status}"
    return None


@contextmanager
def _request_pool(ctx: Any, payload: dict[str, Any]) -> Iterator[Any]:
    from ... import web_panels
    from ...clients.http_session import HttpSessionPool

    state = getattr(ctx, "lifecycle_state", None)
    check_cancelled(ctx)
    ca_file = getattr(ctx.args, "ca_file", None)
    insecure = (
        False
        if ca_file
        else (not bool(getattr(ctx.args, "secure", False)))
        if payload.get("surface") == "ui"
        else bool(payload.get("insecure_effective"))
    )
    proxy = getattr(ctx.args, "_proxy_config", None)
    # A detection/previous-auth pool does not belong to this explicit request
    # context. Retire it even when TLS options match. Cookies and verified UI
    # identity live in the exact-actor session map, independently of sockets.
    with web_panels._PANEL_POOL_LOCK:
        stale = getattr(state, "_panel_http", None)
        if state is not None:
            state._panel_http = None
    if stale is not None:
        stale.close()
    check_cancelled(ctx)
    owned = state is not None
    created = HttpSessionPool(
        timeout=float(getattr(ctx.args, "timeout", 5.0)),
        insecure=insecure,
        ca_file=ca_file,
        proxy=proxy,
        retries=0,
        max_idle_per_origin=2,
    )
    displaced = None
    with web_panels._PANEL_POOL_LOCK:
        closed = bool(getattr(state, "_panel_http_closed", False))
        pool = None if closed else created
        if state is not None and not closed:
            displaced = getattr(state, "_panel_http", None)
            state._panel_http = created
    if displaced is not None:
        displaced.close()
    if closed:
        created.close()
    try:
        check_cancelled(ctx)
        yield pool
    finally:
        if not owned and pool is not None:
            pool.close()


class _RequestSession(ElasticHttpSession):
    """Existing owned capability probes, transported by the selected UI actor."""

    def __init__(self, ctx: Any, payload: dict[str, Any], pool: Any, headers: dict[str, str]) -> None:
        super().__init__(str(ctx.host), int(ctx.port), timeout=float(getattr(ctx.args, "timeout", 5.0)))
        self.ctx, self.payload, self.pool, self.headers = ctx, payload, pool, headers

    def request(
        self,
        scheme: str,
        method: str,
        path: str,
        headers: Mapping[str, str] | None = None,
        data: bytes | str | None = None,
        response_size_cap: int | None = None,
    ) -> HttpResponse:
        check_cancelled(self.ctx)
        if not getattr(self.ctx.args, "show_capabilities", False):
            raise ValueError("UI capability actions require --show-capabilities")
        if self.payload.get("surface") == "ui":
            product = self.payload["ui_product"]
            auth = {
                **self.headers,
                "Content-Type": "application/json",
                "kbn-xsrf" if product == "kibana" else "osd-xsrf": "redposture",
            }
            base = _ui_base(self.ctx, self.payload)
            url = _proxy_url(base, path, method)
            outer_method = "POST"
        else:
            from ...clients.http_api import build_http_target_url

            url = build_http_target_url(
                str(self.ctx.host), int(self.ctx.port), path, default_scheme=str(self.payload.get("scheme") or "http")
            )
            auth = dict(self.headers)
            if headers:
                auth.update({key: value for key, value in headers.items() if key.lower() != "authorization"})
            outer_method = method
        result = self.pool.request_once(
            outer_method,
            url,
            headers=auth,
            body=data.encode() if isinstance(data, str) else data,
            response_size_cap=self.response_cap if response_size_cap is None else response_size_cap,
        )
        check_cancelled(self.ctx)
        error = _proxy_unavailable(result) if self.payload.get("surface") == "ui" else result.error
        if error:
            return HttpResponse(result.status, result.body, result.headers, error=error, truncated=result.truncated)
        return result


def _capabilities(
    ctx: Any, payload: dict[str, Any], pool: Any, headers: dict[str, str], context: dict[str, Any]
) -> dict[str, Any]:
    from . import actions

    ui = payload.get("surface") == "ui"
    verified = context["auth_context"] == "verified" and not ui
    evidence: dict[str, Any] = {}
    kwargs: dict[str, Any] = dict(
        scheme=str(payload.get("scheme") or "http"),
        insecure=bool(payload.get("insecure_effective")),
        ca_file=getattr(ctx.args, "ca_file", None),
        auth_headers=headers,
    )
    adapter = _RequestSession(ctx, payload, pool, headers)
    with actions._elastic_session_scope(
        adapter,
        None,
    ):
        if verified and payload.get("credential_resource_access_checked") is True:
            evidence.update(
                {
                    k: v
                    for k, v in payload.items()
                    if k.startswith("credential_") and k not in {"credential_verification"}
                }
            )
        else:
            evidence.update(
                actions._probe_credential_resource_access(
                    str(ctx.host),
                    int(ctx.port),
                    float(getattr(ctx.args, "timeout", 5.0)),
                    vendor="opensearch"
                    if payload.get("ui_product") == "opensearch_dashboards"
                    else payload.get("vendor"),
                    **kwargs,
                )
            )
        if not (verified and "credential_write_access" in payload and "credential_delete_access" in payload):
            check_cancelled(ctx)
            evidence.update(
                actions._probe_credential_write_delete_access(
                    str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0)), **kwargs
                )
            )
    check_cancelled(ctx)
    resources = {}
    for resource in ("indices", "documents", "cluster", "nodes", "users"):
        count = evidence.get(f"credential_{resource}_count")
        resources[resource] = {
            "access": evidence.get(f"credential_{resource}_access", "unknown"),
            "count": count if type(count) is int and count >= 0 else None,
        }
    return {
        **context,
        "resources": resources,
        "documents_scope": evidence.get("credential_documents_scope"),
        "users_partial": evidence.get("credential_users_partial")
        if type(evidence.get("credential_users_partial")) is bool
        else None,
        "write": evidence.get("credential_write_access", "unknown"),
        "delete": evidence.get("credential_delete_access", "unknown"),
        "cleanup": evidence.get("credential_probe_cleanup", "unknown"),
        "cleanup_error": evidence.get("credential_probe_cleanup_error"),
        "owned_probe_index": evidence.get("credential_probe_index"),
        "diagnostics": evidence.get("credential_resource_diagnostics"),
        "backend_identity_verified": verified and payload.get("identity_verified") is True,
    }


def _capability_lines(prefix: str, value: dict[str, Any]) -> Iterator[str]:
    yield f"{prefix} [*] Request Capabilities (context:{value['auth_context']}) (surface:{value['surface']})\n"
    fields = []
    for name in ("indices", "write", "delete", "documents", "cluster", "nodes", "users"):
        if name in {"write", "delete"}:
            label = {"allowed": "Allowed", "denied": "Access Denied"}.get(value[name], "Unknown")
        else:
            item = value["resources"][name]
            access = item["access"]
            label = (
                str(item["count"])
                if access == "allowed" and item["count"] is not None
                else {"allowed": "Read", "denied": "Access Denied"}.get(access, "Unknown")
            )
        fields.append(f"({name.title()}:{label})")
    yield f"{prefix} [*] " + " ".join(fields) + "\n"
    if value["cleanup"] not in {"not_needed", "deleted", "complete"}:
        yield f"{prefix} [*] Probe Cleanup (status:{value['cleanup']})\n"


def collect_requested_api(ctx: Any, record: dict[str, Any]) -> dict[str, Any]:
    """Explicit request evidence never changes service or credential identity."""
    from ...clients.http_api import build_http_target_url
    from ...discovery_options import DEFAULT_DISCOVER_TIME
    from . import actions
    from .discover import DiscoverOptions

    payload = dict(record)
    path = getattr(ctx.args, "endpoint", None)
    show = bool(getattr(ctx.args, "show_capabilities", False))
    if path is None and not show:
        return payload
    if path is not None:
        validate_endpoint_path(path)
    context = _request_context(ctx, payload)
    headers = _own_headers(ctx, payload)
    want_discover = bool(getattr(ctx.args, "discover", False)) and path is not None
    want_dump = bool(getattr(ctx.args, "dump", False)) and path is not None
    started = getattr(ctx, "discovery_started_at", None) or time.monotonic()
    deadline = started + float(getattr(ctx.args, "discover_time", None) or DEFAULT_DISCOVER_TIME)
    stream = None
    try:
        with _request_pool(ctx, payload) as pool:
            if show:
                payload["request_capabilities"] = _capabilities(ctx, payload, pool, headers, context)
            read = None
            if path is not None:
                ui = payload.get("surface") == "ui"
                if ui:
                    product = payload.get("ui_product")
                    if product not in {"kibana", "opensearch_dashboards"}:
                        raise ValueError("manual Elastic endpoint requires Kibana or OpenSearch Dashboards")
                    url = _proxy_url(_ui_base(ctx, payload), path, "GET")
                    headers = {
                        **headers,
                        "Content-Type": "application/json",
                        "kbn-xsrf" if product == "kibana" else "osd-xsrf": "redposture",
                    }
                else:
                    url = build_http_target_url(
                        str(ctx.host), int(ctx.port), path, default_scheme=str(payload.get("scheme") or "http")
                    )
                read = read_endpoint(
                    ctx,
                    pool,
                    url,
                    path,
                    headers=headers,
                    deadline=deadline,
                    method="POST" if ui else "GET",
                    body=b"" if ui else None,
                    parse_for_discovery=want_discover,
                )
                read.metadata.update(context)
                read.metadata["scope"] = "UI Console proxy response" if ui else "selected backend API response"
                if ui:
                    # Inspect a bounded prefix without copying a large complete body.
                    prefix = (
                        next(read.metadata["body"].iter_text_chunks(max_chars=4096), "")
                        if read.metadata["body_encoding"] == "utf-8"
                        else ""
                    )
                    unavailable = _proxy_unavailable(
                        HttpResponse(
                            read.response.status, prefix.encode(), read.response.headers, error=read.response.error
                        ),
                        read.payload,
                    )
                    if unavailable:
                        read.metadata["proxy_error"] = unavailable
                        read.supported = False
                        read.parse_error = unavailable
                debug = getattr(ctx, "debug_emit", None)
                if callable(debug) and (
                    read.metadata.get("error") or read.metadata.get("proxy_error") or read.response.status >= 400
                ):
                    debug(
                        "Elastic API response details: "
                        + json.dumps(
                            {key: value for key, value in read.metadata.items() if key != "body"}, ensure_ascii=False
                        )
                    )
                    for chunk in read.metadata["body"].iter_text_chunks():
                        check_cancelled(ctx)
                        debug("Elastic API response body: " + json.dumps(chunk, ensure_ascii=False))
                metadata = dict(read.metadata)
                if not want_dump:
                    metadata.pop("body", None)
                payload["endpoint_response"] = metadata
            if str(getattr(ctx.args, "output_format", "txt")) == "txt" and (show or want_dump):
                stream = tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", prefix="redposture-elastic-api-", suffix=".txt", delete=False
                )
                with stream:
                    if show:
                        stream.writelines(
                            _capability_lines(actions._nxc_prefix(payload), payload["request_capabilities"])
                        )
                    if want_dump and read is not None:
                        stream.writelines(dump_text_lines(actions._nxc_prefix(payload), read.metadata))
                payload["_stream_lines_file"] = stream.name
            if want_discover and read is not None and path is not None:
                ready = getattr(ctx, "emit_ready_inventory", None)
                if callable(ready) and str(getattr(ctx.args, "output_format", "txt")) == "txt":
                    ready(payload)
                    payload.pop("_stream_lines_file", None)
                live = getattr(ctx, "live_emit", None)
                disk_live = getattr(ctx, "live_discovery_value", None)

                disk_live_emitted = False

                def finding(item: Any) -> None:
                    nonlocal disk_live_emitted
                    check_cancelled(ctx)
                    if isinstance(item.value, DiskBackedText) and callable(disk_live):
                        disk_live(
                            "ELASTIC",
                            ctx.host,
                            ctx.port,
                            finding_type=item.secret_type,
                            value=item.value,
                            place=actions._elastic_discovery_place(item.to_dict()),
                        )
                        disk_live_emitted = True
                    elif callable(live):
                        live([actions._format_elastic_discovery_finding(ctx.host, ctx.port, item.to_dict())])

                check_cancelled(ctx)
                report = scan_endpoint(
                    read,
                    path,
                    vendor=str(payload.get("vendor") or "compatible"),
                    options=DiscoverOptions(
                        max_seconds=deadline - started, max_source_bytes=getattr(ctx.args, "discover_max_bytes", None)
                    ),
                    started_at=started,
                    on_finding=finding if callable(live) else None,
                )
                check_cancelled(ctx)
                payload.update(report.to_dict())
                payload["discover"] = True
                payload["discover_error"] = report.error
                payload["discover_error_detail"] = report.error_detail
                if callable(live):
                    payload["_discover_findings_streamed"] = True
                if disk_live_emitted:
                    payload["_elastic_disk_live_emitted"] = True
        return payload
    except BaseException:
        if stream is not None:
            from pathlib import Path

            Path(stream.name).unlink(missing_ok=True)
        raise
