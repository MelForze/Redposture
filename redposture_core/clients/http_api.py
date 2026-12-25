"""Shared HTTP/API client used by stage modules."""

from __future__ import annotations

import http.client
import json
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from typing import Any

from ..http_headers import merge_custom_http_headers
from ..network_proxy import ProxyConfig, open_connection_via_proxy, parse_proxy_config
from . import transport
from .http_redirects import NoAutomaticRedirects, follow_redirects
from .http_tls import STANDARD_HTTPS_CONNECTION, FragmentingHTTPSConnection
from .tls_cache import shared_client_ssl_context

_STANDARD_HTTPS_HANDLER = urllib.request.HTTPSHandler
_STANDARD_HTTPS_OPEN = _STANDARD_HTTPS_HANDLER.https_open
_STANDARD_HTTP_CONNECT = http.client.HTTPConnection.connect
_STANDARD_HTTPS_CONNECT = http.client.HTTPSConnection.connect


class _FragmentingHTTPSHandler(_STANDARD_HTTPS_HANDLER):
    """Keep urllib's HTTP policy while sharing the existing target TLS framing."""

    _context: ssl.SSLContext

    def https_open(self, request: urllib.request.Request) -> Any:
        if (
            http.client.HTTPSConnection is not STANDARD_HTTPS_CONNECTION
            or _STANDARD_HTTPS_HANDLER.https_open is not _STANDARD_HTTPS_OPEN
            or getattr(http.client.HTTPConnection, "connect", None) is not _STANDARD_HTTP_CONNECT
            or getattr(http.client.HTTPSConnection, "connect", None) is not _STANDARD_HTTPS_CONNECT
        ):
            return super().https_open(request)
        return self.do_open(FragmentingHTTPSConnection, request, context=self._context)


@dataclass(frozen=True)
class HttpClientConfig:
    timeout: float = 3.0
    retries: int = 0
    backoff: float = 0.15
    insecure: bool = False
    ca_file: str | None = None
    client_cert: str | None = None
    client_key: str | None = None
    proxy: ProxyConfig | str | None = None
    response_size_cap: int = 10 * 1024 * 1024
    default_headers: Mapping[str, str] = field(default_factory=dict)
    allow_cross_origin_redirects: bool = True
    ssl_context: ssl.SSLContext | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class HttpRequest:
    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes | str | None = None
    json_body: Any = None


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes
    headers: dict[str, str]
    error: str | None = None
    truncated: bool = False
    request_url: str | None = None
    final_url: str | None = None
    redirect_history: tuple[str, ...] = ()
    foreign_protocol: str | None = None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.body)

    @property
    def redirected(self) -> bool:
        return bool(self.redirect_history)


def decode_http_content(response: HttpResponse, *, max_bytes: int) -> HttpResponse:
    """Decode a gzip HTTP body within the same limit as an uncompressed body."""
    encoding = next((value for key, value in response.headers.items() if key.lower() == "content-encoding"), "")
    if response.error or response.truncated or encoding.strip().lower() != "gzip":
        return response
    limit = max(0, int(max_bytes))
    body = bytearray()
    try:
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        compressed = memoryview(response.body)
        # Bound each unused_data copy even when the response has many small members.
        for offset in range(0, len(compressed), 4096):
            segment: memoryview | bytes = compressed[offset : offset + 4096]
            while segment:
                if decoder.eof:
                    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
                body.extend(decoder.decompress(segment, limit + 1 - len(body)))
                if len(body) > limit:
                    return replace(response, body=b"", truncated=True, error="decompressed HTTP response exceeds limit")
                segment = decoder.unused_data
        if not decoder.eof:
            return replace(response, body=b"", error="invalid gzip HTTP response")
    except zlib.error:
        return replace(response, body=b"", error="invalid gzip HTTP response")
    headers = {
        key: value
        for key, value in response.headers.items()
        if key.lower() not in {"content-encoding", "content-length"}
    }
    return replace(response, body=bytes(body), headers=headers)


@dataclass(frozen=True)
class HttpTargetBinding:
    """URL information preserved from a parsed CLI target for one audit hook."""

    scheme: str | None = None
    base_path: str = ""
    route_state: Any | None = field(default=None, compare=False, repr=False)


_HTTP_TARGET_BINDING: ContextVar[HttpTargetBinding | None] = ContextVar(
    "redposture_http_target_binding",
    default=None,
)


def _normalize_url_path(path: str) -> str:
    raw = str(path or "").strip()
    if not raw or raw == "/":
        return ""
    return "/" + raw.strip("/")


def infer_http_base_path(path: str, api_prefixes: tuple[str, ...] = ()) -> str:
    """Infer a reverse-proxy prefix from a target URL path.

    A target such as ``/prefix/api/v4/version`` denotes the same service base
    as ``/prefix``.  Known API prefixes let modules accept either spelling
    without duplicating the endpoint path on subsequent requests.
    """

    normalized = _normalize_url_path(path)
    if not normalized:
        return ""
    for raw_prefix in api_prefixes:
        prefix = _normalize_url_path(raw_prefix)
        if not prefix:
            continue
        index = normalized.find(prefix)
        if index < 0:
            continue
        # ``prefix`` is normalized with a leading slash, so a match already
        # starts on a path-segment boundary.
        before_ok = index == 0 or prefix.startswith("/")
        after_index = index + len(prefix)
        after_ok = after_index == len(normalized) or normalized[after_index] in {"/", "?"}
        if before_ok and after_ok:
            return _normalize_url_path(normalized[:index])
    return normalized


@contextmanager
def http_target_context(
    target: Any, *, api_prefixes: tuple[str, ...] = (), route_state: Any | None = None
) -> Iterator[None]:
    """Bind a parsed target's scheme/base path for synchronous module calls."""

    scheme_raw = str(getattr(target, "scheme", "") or "").strip().lower()
    scheme = scheme_raw if scheme_raw in {"http", "https"} else None
    base_path = infer_http_base_path(str(getattr(target, "path", "") or ""), api_prefixes)
    if route_state is not None:
        base_path = str(getattr(route_state, "_http_effective_base_path", base_path))
        # Retain the module-specific mount interpretation for the confirmed
        # target identity, including modules whose record has no endpoint URL.
        route_state._http_target_base_path = base_path
    token = _HTTP_TARGET_BINDING.set(HttpTargetBinding(scheme=scheme, base_path=base_path, route_state=route_state))
    try:
        yield
    finally:
        _HTTP_TARGET_BINDING.reset(token)


def current_http_target_binding() -> HttpTargetBinding:
    return _HTTP_TARGET_BINDING.get() or HttpTargetBinding()


def pin_http_redirect_path(response: HttpResponse, *, method: str) -> None:
    """Remember a safe probe's redirected API mount for later lifecycle hooks.

    A login/IdP redirect cannot change the mount unless its final URL retains
    the exact endpoint suffix. This is provisional until the product detector
    confirms the response; unconfirmed services never enter auth/data stages.
    """

    binding = _HTTP_TARGET_BINDING.get()
    if binding is None or method.upper() not in {"GET", "HEAD"} or response.error or not response.redirected:
        return
    original_path = urllib.parse.urlsplit(str(response.request_url or "")).path or "/"
    final_path = urllib.parse.urlsplit(str(response.final_url or "")).path or "/"
    prefix = binding.base_path
    if prefix and original_path.startswith(prefix + "/"):
        endpoint = original_path[len(prefix) :]
    elif original_path == prefix:
        endpoint = "/"
    else:
        endpoint = original_path
    if endpoint == "/":
        if not final_path.endswith("/"):
            return
        effective = final_path.rstrip("/")
    elif final_path.endswith(endpoint):
        effective = final_path[: -len(endpoint)].rstrip("/")
    else:
        return
    effective = _normalize_url_path(effective)
    route_state = binding.route_state
    if route_state is not None:
        route_state._http_effective_base_path = effective
    _HTTP_TARGET_BINDING.set(HttpTargetBinding(scheme=binding.scheme, base_path=effective, route_state=route_state))


def join_http_target_path(path: str) -> str:
    endpoint = str(path or "/")
    parsed = urllib.parse.urlsplit(endpoint)
    endpoint_path = parsed.path or "/"
    if not endpoint_path.startswith("/"):
        endpoint_path = "/" + endpoint_path
    base_path = current_http_target_binding().base_path
    if base_path and endpoint_path != base_path and not endpoint_path.startswith(base_path + "/"):
        endpoint_path = base_path + endpoint_path
    return urllib.parse.urlunsplit(("", "", endpoint_path, parsed.query, ""))


def format_http_authority(host: str, port: int) -> str:
    normalized = str(host or "").strip()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    rendered_host = f"[{normalized}]" if ":" in normalized else normalized
    return f"{rendered_host}:{int(port)}"


def build_http_target_url(
    host: str,
    port: int,
    path: str,
    *,
    default_scheme: str,
    override_bound_scheme: bool = False,
) -> str:
    binding = current_http_target_binding()
    scheme = (
        str(default_scheme or "http").strip().lower()
        if override_bound_scheme
        else binding.scheme or str(default_scheme or "http").strip().lower()
    )
    if scheme not in {"http", "https"}:
        raise ValueError(f"unsupported HTTP scheme: {scheme or '-'}")
    parsed_path = urllib.parse.urlsplit(join_http_target_path(path))
    return urllib.parse.urlunsplit((scheme, format_http_authority(host, port), parsed_path.path, parsed_path.query, ""))


def http_scheme_candidates(preferred_scheme: str | None, port: int, *, tls_ports: frozenset[int]) -> tuple[str, str]:
    """Return the preferred HTTP transport followed by its one-shot alternate.

    A scheme supplied in a target URL controls the first attempt. It is not a
    transport lock: audit modules may cross schemes by architecture decision.
    """

    normalized = str(preferred_scheme or "").strip().lower()
    first = normalized if normalized in {"http", "https"} else "https" if int(port) in tls_ports else "http"
    return first, "http" if first == "https" else "https"


def http_response_origin(
    response: Any,
    *,
    fallback_scheme: str,
    fallback_host: str,
    fallback_port: int,
) -> tuple[str, str, int]:
    """Return the final HTTP origin recorded by a transport response."""

    final_url = str(getattr(response, "final_url", "") or "")
    if final_url:
        try:
            parsed = urllib.parse.urlsplit(final_url)
            scheme = parsed.scheme.lower()
            host = parsed.hostname
            if scheme in {"http", "https"} and host:
                return scheme, host, parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            pass
    return str(fallback_scheme), str(fallback_host), int(fallback_port)


_HTTPS_REQUIRED_RESPONSE = "client sent an http request to an https server"
_NGINX_HTTPS_REQUIRED_RESPONSE = "the plain http request was sent to https port"


def http_response_requires_https(status: int, body: bytes | str | None) -> bool:
    """Return whether a plaintext HTTP 400 response explicitly requires HTTPS."""

    if int(status) != 400:
        return False
    if isinstance(body, bytes):
        text = body.decode("utf-8", errors="replace")
    else:
        text = str(body or "")
    normalized = text.strip().removesuffix(".").strip().casefold()
    return normalized in {_HTTPS_REQUIRED_RESPONSE, _NGINX_HTTPS_REQUIRED_RESPONSE} or (
        f"<title>400 {_NGINX_HTTPS_REQUIRED_RESPONSE}</title>" in normalized
    )


def _url_origin(url: str) -> tuple[str, str, int | None]:
    parsed = urllib.parse.urlsplit(str(url or ""))
    scheme = parsed.scheme.lower()
    default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
    try:
        port = parsed.port or default_port
    except ValueError:
        port = None
    return scheme, str(parsed.hostname or "").lower(), port


def _open_http_request(
    request: urllib.request.Request, *, timeout: float, context: ssl.SSLContext | None = None
) -> Any:
    handler = (
        _FragmentingHTTPSHandler
        if urllib.request.HTTPSHandler is _STANDARD_HTTPS_HANDLER
        and urllib.request.HTTPSHandler.https_open is _STANDARD_HTTPS_OPEN
        and http.client.HTTPSConnection is STANDARD_HTTPS_CONNECTION
        and getattr(http.client.HTTPConnection, "connect", None) is _STANDARD_HTTP_CONNECT
        and getattr(http.client.HTTPSConnection, "connect", None) is _STANDARD_HTTPS_CONNECT
        else urllib.request.HTTPSHandler
    )
    opener = urllib.request.build_opener(NoAutomaticRedirects(), handler(context=context))
    return opener.open(request, timeout=timeout)


def open_following_http_request(
    request: urllib.request.Request,
    *,
    timeout: float,
    context: ssl.SSLContext | None = None,
    allow_cross_origin: bool = True,
) -> Any:
    """Return an open final response for streaming consumers; close every hop."""
    final_response: Any = None

    def send(method: str, url: str, headers: dict[str, str], body: bytes | None) -> HttpResponse:
        nonlocal final_response
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            resp = _open_http_request(req, timeout=timeout, context=context)
        except urllib.error.HTTPError as exc:
            resp = exc
        status = int(getattr(resp, "status", 0) or resp.getcode())
        response_headers = {str(k): str(v) for k, v in getattr(resp, "headers", {}).items()}
        if status in {301, 302, 303, 307, 308} and any(
            k.lower() == "location" and v for k, v in response_headers.items()
        ):
            resp.close()
        else:
            final_response = resp
        return HttpResponse(status, b"", response_headers)

    if request.data is not None and not isinstance(request.data, bytes):
        raise TypeError("HTTP redirect requests require a buffered bytes body")
    response = follow_redirects(
        send,
        request.get_method(),
        request.full_url,
        headers=dict(request.header_items()),
        body=request.data,
        allow_cross_origin=allow_cross_origin,
    )
    if response.error:
        if final_response is not None:
            final_response.close()
        raise urllib.error.URLError(response.error)
    if isinstance(final_response, urllib.error.HTTPError):
        raise final_response
    return final_response


def _response_final_url(response: Any, request_url: str) -> str:
    getter = getattr(response, "geturl", None)
    if callable(getter):
        try:
            return str(getter() or request_url)
        except Exception:
            pass
    return request_url


def _redirect_metadata(request_url: str, final_url: str) -> tuple[str, ...]:
    return (request_url,) if final_url != request_url else ()


def check_http_body_complete(response: Any, received: int) -> None:
    """Sized HTTPResponse.read silently accepts EOF; check its remaining framing."""
    remaining = getattr(response, "length", None)
    if isinstance(remaining, int) and remaining > 0:
        raise ConnectionError(
            f"unexpected EOF: incomplete HTTP response body ({received} bytes received, {remaining} more expected)"
        )


def normalize_http_error(exc: BaseException) -> str:
    text = str(exc).strip()
    if text.startswith("<urlopen error ") and text.endswith(">"):
        text = text[len("<urlopen error ") : -1].strip()
    return text or exc.__class__.__name__


def _bound_response_read_timeout(response: Any, deadline: float) -> None:
    """Bound the next urllib body read by the remaining total request time."""

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("HTTP response timeout budget exhausted")
    stream = getattr(response, "fp", None)
    for _ in range(4):
        if stream is None:
            return
        sock = getattr(stream, "_sock", None)
        if sock is not None and callable(getattr(sock, "settimeout", None)):
            sock.settimeout(remaining)
            return
        nested = getattr(stream, "fp", None)
        stream = nested if nested is not None else getattr(stream, "raw", None)


def _ssl_context(
    insecure: bool,
    ca_file: str | None = None,
    client_cert: str | None = None,
    client_key: str | None = None,
) -> ssl.SSLContext:
    return shared_client_ssl_context(
        insecure=insecure,
        ca_file=ca_file,
        cert_file=client_cert,
        key_file=client_key,
    )


def _flush_tls_outgoing(sock: Any, outgoing: ssl.MemoryBIO, *, deadline: float | None = None) -> None:
    while True:
        chunk = outgoing.read()
        if not chunk:
            return
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("HTTP request timeout budget exhausted in TLS tunnel")
            sock.settimeout(remaining)
        sock.sendall(chunk)


def _tls_over_tls_exchange(
    sock: Any,
    context: ssl.SSLContext,
    *,
    server_hostname: str,
    request_payload: bytes,
    response_cap: int,
    deadline: float | None = None,
) -> tuple[bytes, bool]:
    incoming = ssl.MemoryBIO()
    outgoing = ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_side=False, server_hostname=server_hostname)

    def apply_deadline() -> None:
        if deadline is None:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("HTTP request timeout budget exhausted in TLS tunnel")
        sock.settimeout(remaining)

    def receive() -> bytes:
        apply_deadline()
        return sock.recv(65536)

    def flush() -> None:
        _flush_tls_outgoing(sock, outgoing, deadline=deadline)

    while True:
        apply_deadline()
        try:
            tls.do_handshake()
            flush()
            break
        except ssl.SSLWantReadError:
            flush()
            chunk = receive()
            if not chunk:
                raise OSError("target TLS handshake closed") from None
            incoming.write(chunk)
        except ssl.SSLWantWriteError:
            flush()

    view = memoryview(request_payload)
    while view:
        apply_deadline()
        try:
            written = tls.write(view)
            view = view[written:]
            flush()
        except ssl.SSLWantReadError:
            flush()
            chunk = receive()
            if not chunk:
                raise OSError("target TLS write closed") from None
            incoming.write(chunk)
        except ssl.SSLWantWriteError:
            flush()

    chunks: list[bytes] = []
    total = 0
    truncated = False
    # Headroom over the body cap for status line + headers + chunk framing.
    max_bytes = max(0, int(response_cap)) + 65536
    while True:
        if total > max_bytes:
            truncated = True
            break
        try:
            apply_deadline()
        except TimeoutError:
            if not chunks:
                raise
            truncated = True
            break
        try:
            chunk = tls.read(65536)
            if chunk:
                chunks.append(chunk)
                total += len(chunk)
            else:
                break
        except ssl.SSLWantReadError:
            try:
                flush()
                outer = receive()
            except TimeoutError:
                if not chunks:
                    raise
                truncated = True
                break
            if not outer:
                break
            incoming.write(outer)
        except ssl.SSLEOFError:
            break
    return b"".join(chunks), truncated


def _decode_chunked_body(body: bytes, *, allow_partial: bool = False) -> bytes:
    """Decode an HTTP/1.1 chunked body.

    Raises ``ValueError`` on malformed framing so a corrupt response is not
    silently returned as a (partial) valid body. When ``allow_partial`` is True —
    used only when the upstream read was cut short by the response cap — partial
    decoding is tolerated instead of raising.
    """

    output = bytearray()
    remaining = body
    completed = False
    while remaining:
        line, sep, rest = remaining.partition(b"\r\n")
        if not sep:
            if allow_partial:
                break
            raise ValueError("malformed chunked body: incomplete chunk header")
        size_token, extension_sep, _extension = line.partition(b";")
        if extension_sep:
            # Chunk extensions permit SP/HTAB before their semicolon, but
            # the size itself is one or more hexadecimal digits.
            size_token = size_token.rstrip(b" \t")
        if not size_token or any(char not in b"0123456789abcdefABCDEF" for char in size_token):
            if allow_partial:
                return bytes(output)
            raise ValueError("malformed chunked body: invalid chunk size")
        size = int(size_token, 16)
        if size == 0:
            # The last chunk still requires an empty trailer line, including
            # when a nonempty trailer section follows it.
            completed = rest.startswith(b"\r\n") or b"\r\n\r\n" in rest
            if not completed and not allow_partial:
                raise ValueError("malformed chunked body: incomplete trailers")
            break
        if len(rest) < size:
            if allow_partial:
                output.extend(rest)
                break
            raise ValueError("malformed chunked body: truncated chunk")
        output.extend(rest[:size])
        if rest[size : size + 2] != b"\r\n":
            if allow_partial:
                break
            raise ValueError("malformed chunked body: invalid chunk delimiter")
        remaining = rest[size + 2 :]
    if not completed and not allow_partial:
        raise ValueError("malformed chunked body: missing terminator")
    return bytes(output)


def _parse_http_response_bytes_detailed(
    raw: bytes, *, response_cap: int, truncated: bool = False, method: str = "GET"
) -> tuple[int, dict[str, str], bytes, bool]:
    # Informational responses have no body and precede the final response.
    # 101 is terminal: it switches the connection away from HTTP semantics.
    while True:
        header_bytes, separator, body = raw.partition(b"\r\n\r\n")
        if not separator:
            raise OSError("invalid or incomplete HTTP response from target")
        lines = header_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
        status_line = lines[0] if lines else ""
        parts = status_line.split(None, 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise OSError("invalid HTTP status from target")
        if not 100 <= int(parts[1]) < 200 or int(parts[1]) == 101:
            break
        raw = body
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip()] = value.strip()
    header_lookup = {key.lower(): value for key, value in headers.items()}
    cap = max(0, int(response_cap))
    if method.upper() == "HEAD" or int(parts[1]) in {204, 304}:
        body = b""
    elif header_lookup.get("transfer-encoding", "").strip().lower() == "chunked":
        body = _decode_chunked_body(body, allow_partial=truncated)
    elif "content-length" in header_lookup:
        expected = int(header_lookup["content-length"])
        if expected < 0:
            raise ValueError("invalid Content-Length")
        if not truncated and len(body) <= cap and len(body) < expected:
            raise ConnectionError(
                f"unexpected EOF: incomplete HTTP response body ({len(body)} bytes received, {expected} expected)"
            )
        body = body[:expected]
    if len(body) > cap:
        body = body[:cap]
        truncated = True
    return int(parts[1]), headers, body, truncated


def _parse_http_response_bytes(
    raw: bytes, *, response_cap: int, truncated: bool = False
) -> tuple[int, dict[str, str], bytes]:
    status, headers, body, _body_truncated = _parse_http_response_bytes_detailed(
        raw,
        response_cap=response_cap,
        truncated=truncated,
    )
    return status, headers, body


class HttpApiClient:
    """Small stdlib HTTP client with normalized errors and shared config.

    Proxying uses two cooperating paths, both driven by the same parsed
    `ProxyConfig`: the plain urllib path is routed by the ambient
    `proxy_socket_context` (a global `socket.create_connection` patch installed
    by `cli.py`), while `config.proxy` directly drives the manual
    HTTPS-target-over-HTTPS-proxy tunnel. `config.proxy` already accepts a parsed
    `ProxyConfig`, so the runtime hands one through and no re-parsing occurs.
    """

    def __init__(self, config: HttpClientConfig | None = None) -> None:
        self.config = config or HttpClientConfig()
        self._context = self.config.ssl_context or (
            _ssl_context(
                self.config.insecure,
                self.config.ca_file,
                self.config.client_cert,
                self.config.client_key,
            )
            if self.config.insecure or self.config.ca_file or self.config.client_cert or self.config.client_key
            else None
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | str | None = None,
        json_body: Any = None,
        timeout: float | None = None,
    ) -> HttpResponse:
        request = HttpRequest(
            method=method,
            url=url,
            headers=headers or {},
            body=body,
            json_body=json_body,
        )
        return self.send(request, timeout=timeout)

    def get(self, url: str, *, headers: Mapping[str, str] | None = None, timeout: float | None = None) -> HttpResponse:
        return self.request("GET", url, headers=headers, timeout=timeout)

    def post(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | str | None = None,
        json_body: Any = None,
        timeout: float | None = None,
    ) -> HttpResponse:
        return self.request("POST", url, headers=headers, body=body, json_body=json_body, timeout=timeout)

    def download_to_file(
        self,
        url: str,
        out_path: str,
        *,
        headers: Mapping[str, str] | None = None,
        response_headers: dict[str, str] | None = None,
        timeout: float | None = None,
        chunk_size: int = 1024 * 64,
    ) -> tuple[int, int, str | None]:
        size = 0
        request_headers = merge_custom_http_headers({**dict(self.config.default_headers), **dict(headers or {})})

        def download_hop(method: str, url: str, headers: dict[str, str], body: bytes | None) -> HttpResponse:
            nonlocal size
            req = urllib.request.Request(url, method=method, headers=headers)
            timeout_value = float(timeout if timeout is not None else self.config.timeout)
            try:
                resp = _open_http_request(req, timeout=timeout_value, context=self._context)
            except urllib.error.HTTPError as exc:
                resp = exc
            with resp:
                status = int(getattr(resp, "status", 0) or resp.getcode())
                response_headers = {str(k): str(v) for k, v in getattr(resp, "headers", {}).items()}
                if 200 <= status < 300:
                    with open(out_path, "wb") as fh:
                        while True:
                            chunk = resp.read(max(1, int(chunk_size)))
                            if not chunk:
                                break
                            fh.write(chunk)
                            size += len(chunk)
                        check_http_body_complete(resp, size)
                return HttpResponse(status, b"", response_headers)

        response = follow_redirects(
            download_hop,
            "GET",
            url,
            headers=request_headers,
            allow_cross_origin=self.config.allow_cross_origin_redirects,
        )
        if response_headers is not None:
            response_headers.clear()
            response_headers.update(response.headers)
        return response.status, size, response.error

    def send(self, request: HttpRequest, *, timeout: float | None = None) -> HttpResponse:
        headers = {str(k): str(v) for k, v in self.config.default_headers.items()}
        headers.update({str(k): str(v) for k, v in request.headers.items()})
        headers = merge_custom_http_headers(headers)
        body = request.body
        if request.json_body is not None:
            body = json.dumps(request.json_body, separators=(",", ":")).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        deadline = time.monotonic() + max(0.001, float(timeout)) if timeout is not None else None

        def send_hop(method: str, url: str, headers: dict[str, str], body: bytes | None) -> HttpResponse:
            if deadline is not None and deadline <= time.monotonic():
                raise TimeoutError("HTTP request timeout budget exhausted before redirect")
            return self._send_with_retries(HttpRequest(method, url, headers, body), timeout=timeout, deadline=deadline)

        response = follow_redirects(
            send_hop,
            request.method,
            request.url,
            headers=headers,
            body=body,
            allow_cross_origin=self.config.allow_cross_origin_redirects,
        )
        response = decode_http_content(response, max_bytes=self.config.response_size_cap)
        pin_http_redirect_path(response, method=request.method)
        return response

    def _send_with_retries(
        self, request: HttpRequest, *, timeout: float | None = None, deadline: float | None = None
    ) -> HttpResponse:
        # A transport failure does not tell us whether the peer applied a
        # request before the connection disappeared.  Replaying GET/HEAD is
        # safe; replaying a mutating request may execute an operator-approved
        # action twice. Redirect handling remains separate and follows the
        # explicit HTTP redirect policy.
        replay_safe = str(request.method or "GET").upper() in {"GET", "HEAD"}
        attempts = max(1, int(self.config.retries) + 1) if replay_safe else 1
        base_timeout = self.config.timeout if timeout is None else float(timeout)
        last_error = ""
        for attempt in range(1, attempts + 1):
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                attempt_timeout = min(base_timeout, remaining)
            else:
                attempt_timeout = transport.escalating_timeout(base_timeout, attempt - 1)
            response = self._send_once(
                request,
                timeout=attempt_timeout,
                **({"deadline": deadline} if deadline is not None else {}),
            )
            if response.error is None:
                return response
            if response.body:
                return response
            last_error = response.error
            if response.error.startswith("cross-origin redirect blocked:"):
                return response
            reason = transport.classify_failure_reason(response.error)
            if attempt < attempts and transport.is_escalating_reason(reason):
                delay = max(0.0, float(self.config.backoff)) * attempt
                if deadline is not None:
                    delay = min(delay, max(0.0, deadline - time.monotonic()))
                time.sleep(delay)
                continue
            break
        return HttpResponse(
            status=0,
            body=b"",
            headers={},
            error=last_error or "request failed",
            request_url=request.url,
            final_url=request.url,
        )

    def _send_once(
        self, request: HttpRequest, *, timeout: float | None = None, deadline: float | None = None
    ) -> HttpResponse:
        headers = {str(key): str(value) for key, value in request.headers.items()}
        body = request.body
        if request.json_body is not None:
            body = json.dumps(request.json_body, separators=(",", ":")).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            body = body.encode("utf-8")

        req = urllib.request.Request(
            request.url,
            data=body,
            method=str(request.method or "GET").upper(),
            headers=headers,
        )
        if self._requires_manual_https_proxy_tunnel(request.url):
            return self._send_https_target_via_https_proxy(
                req,
                body=body,
                timeout=timeout,
                deadline=deadline,
            )
        try:
            timeout_value = float(timeout if timeout is not None else self.config.timeout)
            request_kwargs: dict[str, Any] = {"timeout": timeout_value}
            if self._context is not None:
                request_kwargs["context"] = self._context
            open_response = _open_http_request(req, **request_kwargs)
            with open_response as resp:
                response_cap = max(0, int(self.config.response_size_cap))
                read_size = response_cap + 1
                timed_out = False
                if deadline is not None and callable(getattr(resp, "read1", None)):
                    chunks: list[bytes] = []
                    received = 0
                    while received < read_size:
                        if time.monotonic() >= deadline:
                            if getattr(resp, "length", None) == 0:
                                break
                            timed_out = True
                            break
                        try:
                            _bound_response_read_timeout(resp, deadline)
                            chunk = resp.read1(min(64 * 1024, read_size - received))
                        except (TimeoutError, OSError) as exc:
                            if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower():
                                timed_out = True
                                break
                            raise
                        if not chunk:
                            break
                        chunks.append(chunk)
                        received += len(chunk)
                    payload = b"".join(chunks)
                else:
                    try:
                        payload = resp.read(read_size)
                    except TypeError:
                        payload = resp.read()
                truncated = len(payload) > response_cap or timed_out
                if not truncated and request.method.upper() != "HEAD":
                    check_http_body_complete(resp, len(payload))
                if truncated:
                    payload = payload[:response_cap]
                final_url = _response_final_url(resp, request.url)
                redirect_history = _redirect_metadata(request.url, final_url)
                redirect_error = None
                if (
                    redirect_history
                    and not self.config.allow_cross_origin_redirects
                    and _url_origin(request.url) != _url_origin(final_url)
                ):
                    redirect_error = f"cross-origin redirect blocked: {request.url} -> {final_url}"
                return HttpResponse(
                    status=int(getattr(resp, "status", 0) or resp.getcode()),
                    body=payload,
                    headers={str(key): str(value) for key, value in getattr(resp, "headers", {}).items()},
                    error=redirect_error or ("HTTP response timeout budget exhausted" if timed_out else None),
                    truncated=truncated,
                    request_url=request.url,
                    final_url=final_url,
                    redirect_history=redirect_history,
                )
        except urllib.error.HTTPError as exc:
            response_cap = max(0, int(self.config.response_size_cap))
            timed_out = False
            try:
                read_size = response_cap + 1
                if deadline is not None and callable(getattr(exc, "read1", None)):
                    chunks = []
                    received = 0
                    while received < read_size:
                        if time.monotonic() >= deadline:
                            timed_out = True
                            break
                        try:
                            _bound_response_read_timeout(exc, deadline)
                            chunk = exc.read1(min(64 * 1024, read_size - received))
                        except (TimeoutError, OSError) as read_error:
                            if isinstance(read_error, TimeoutError) or "timed out" in str(read_error).lower():
                                timed_out = True
                                break
                            raise
                        if not chunk:
                            break
                        chunks.append(chunk)
                        received += len(chunk)
                    payload = b"".join(chunks)
                else:
                    try:
                        payload = exc.read(read_size)
                    except TypeError:
                        payload = exc.read()
                if not timed_out and len(payload) <= response_cap and request.method.upper() != "HEAD":
                    check_http_body_complete(exc, len(payload))
            except Exception as read_error:
                exc.close()
                return HttpResponse(
                    status=0,
                    body=b"",
                    headers={},
                    error=normalize_http_error(read_error),
                    request_url=request.url,
                    final_url=request.url,
                )
            exc.close()
            truncated = len(payload) > response_cap or timed_out
            if truncated:
                payload = payload[:response_cap]
            # urllib's HTTPError URL is not a redirect history: adapters and
            # tests may normalize it independently (for example dropping an
            # explicit port).  Without a successful response there is no
            # reliable chain to report, so retain the original request URL.
            final_url = request.url
            redirect_history = ()
            return HttpResponse(
                status=int(exc.code),
                body=payload,
                headers={str(key): str(value) for key, value in exc.headers.items()},
                error="HTTP response timeout budget exhausted" if timed_out else None,
                truncated=truncated,
                request_url=request.url,
                final_url=final_url,
                redirect_history=redirect_history,
            )
        except Exception as exc:
            return HttpResponse(
                status=0,
                body=b"",
                headers={},
                error=normalize_http_error(exc),
                request_url=request.url,
                final_url=request.url,
            )

    def _requires_manual_https_proxy_tunnel(self, url: str) -> bool:
        proxy = self._proxy_config()
        if proxy is None or proxy.scheme != "https":
            return False
        parsed = urllib.parse.urlsplit(str(url or ""))
        return parsed.scheme.lower() == "https"

    def _proxy_config(self) -> ProxyConfig | None:
        proxy = self.config.proxy
        if proxy is None or isinstance(proxy, ProxyConfig):
            return proxy
        parsed, error = parse_proxy_config(str(proxy))
        if error:
            return None
        return parsed

    def _send_https_target_via_https_proxy(
        self,
        req: urllib.request.Request,
        *,
        body: bytes | None,
        timeout: float | None,
        deadline: float | None = None,
    ) -> HttpResponse:
        proxy = self._proxy_config()
        if proxy is None:
            return HttpResponse(
                status=0,
                body=b"",
                headers={},
                error="missing https proxy config",
                request_url=req.full_url,
                final_url=req.full_url,
            )
        parsed = urllib.parse.urlsplit(req.full_url)
        host = str(parsed.hostname or "").strip()
        if not host:
            return HttpResponse(
                status=0,
                body=b"",
                headers={},
                error="invalid target host",
                request_url=req.full_url,
                final_url=req.full_url,
            )
        port = int(parsed.port or 443)
        path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        timeout_value = float(timeout if timeout is not None else self.config.timeout)
        if deadline is not None:
            timeout_value = min(timeout_value, max(0.001, deadline - time.monotonic()))
        host_header = f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"
        if port == 443:
            host_header = f"[{host}]" if ":" in host and not host.startswith("[") else host

        headers = {str(k): str(v) for k, v in req.header_items()}
        present_keys = {key.lower() for key in headers}
        if "host" not in present_keys:
            headers["Host"] = host_header
        if "connection" not in present_keys:
            headers["Connection"] = "close"
        if body is not None and "content-length" not in present_keys:
            headers["Content-Length"] = str(len(body))

        request_head = [f"{req.get_method()} {path} HTTP/1.1"]
        request_head.extend(f"{key}: {value}" for key, value in headers.items())
        payload = ("\r\n".join(request_head) + "\r\n\r\n").encode("iso-8859-1", errors="replace") + (body or b"")

        outer = None
        try:
            outer = open_connection_via_proxy(proxy, (host, port), timeout=timeout_value)
            if deadline is not None and deadline <= time.monotonic():
                raise TimeoutError("HTTP request timeout budget exhausted in proxy connection")
            outer.settimeout(
                min(timeout_value, max(0.001, deadline - time.monotonic())) if deadline is not None else timeout_value
            )
            tls_context = self._context or _ssl_context(
                False,
                self.config.ca_file,
                self.config.client_cert,
                self.config.client_key,
            )
            response_raw, response_truncated = _tls_over_tls_exchange(
                outer,
                tls_context,
                server_hostname=host,
                request_payload=payload,
                response_cap=max(0, int(self.config.response_size_cap)),
                **({"deadline": deadline} if deadline is not None else {}),
            )
            status, response_headers, response_body, response_truncated = _parse_http_response_bytes_detailed(
                response_raw,
                response_cap=max(0, int(self.config.response_size_cap)),
                truncated=response_truncated,
                method=req.get_method(),
            )
            return HttpResponse(
                status=status,
                body=response_body,
                headers=response_headers,
                error=None,
                truncated=response_truncated,
                request_url=req.full_url,
                final_url=req.full_url,
            )
        except Exception as exc:
            return HttpResponse(
                status=0,
                body=b"",
                headers={},
                error=normalize_http_error(exc),
                request_url=req.full_url,
                final_url=req.full_url,
            )
        finally:
            if outer is not None:
                try:
                    outer.close()
                except OSError:
                    pass


__all__ = [
    "HttpApiClient",
    "HttpClientConfig",
    "HttpRequest",
    "HttpResponse",
    "HttpTargetBinding",
    "build_http_target_url",
    "current_http_target_binding",
    "format_http_authority",
    "http_response_origin",
    "http_response_requires_https",
    "http_scheme_candidates",
    "http_target_context",
    "infer_http_base_path",
    "join_http_target_path",
    "normalize_http_error",
    "resolve_http_scheme",
]


_SCHEME_CACHE: dict[tuple[str, int], str] = {}
_SCHEME_CACHE_LOCK = threading.Lock()

# Ports where TLS is the strong default. Others start with plain HTTP and fall
# back to HTTPS only when the plain probe reports a transport error.
_TLS_HINT_PORTS: frozenset[int] = frozenset({443, 4443, 6443, 8443, 8501, 9243})


def _looks_like_tls_error(text: str) -> bool:
    """Heuristics for 'plain HTTP hit a TLS listener' vs a real connection failure."""
    lowered = text.lower()
    tls_markers = (
        "wrong version number",
        "bad record type",
        "record layer failure",
        "http request",
        "ssl",
        "tls",
        "unknown protocol",
    )
    return any(marker in lowered for marker in tls_markers)


def resolve_http_scheme(
    host: str,
    port: int,
    timeout: float,
    *,
    probe_path: str = "/",
    force_scheme: str | None = None,
    insecure: bool = True,
) -> str:
    """Return 'http' or 'https' for (host, port), memoized per process.

    When force_scheme is given we honor it. Otherwise for ports commonly served
    over TLS we start with HTTPS; for the rest we try HTTP first and fall back
    to HTTPS if the probe error looks TLS-shaped or the connection was refused.
    Results are cached so a scan of many hosts pays the probe cost at most once
    per host:port.

    `insecure=True` disables TLS verification for the probe only; downstream
    calls choose their own verification policy.
    """
    if force_scheme in ("http", "https"):
        return force_scheme

    bound_scheme = current_http_target_binding().scheme
    if bound_scheme in {"http", "https"}:
        return bound_scheme

    key = (host, int(port))
    with _SCHEME_CACHE_LOCK:
        cached = _SCHEME_CACHE.get(key)
    if cached is not None:
        return cached

    order = ("https", "http") if int(port) in _TLS_HINT_PORTS else ("http", "https")
    client_https = HttpApiClient(HttpClientConfig(timeout=timeout, insecure=insecure))
    client_http = HttpApiClient(HttpClientConfig(timeout=timeout))
    resolved = order[0]

    def _probe(scheme: str) -> tuple[bool, str]:
        client = client_https if scheme == "https" else client_http
        url = build_http_target_url(host, port, probe_path, default_scheme=scheme)
        try:
            response = client.request("GET", url, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - probe swallows every transport error
            return False, str(exc)
        if response.error:
            return False, response.error
        if scheme == "http" and http_response_requires_https(response.status, response.body):
            return False, _HTTPS_REQUIRED_RESPONSE
        return True, ""

    for scheme in order:
        ok, err = _probe(scheme)
        if ok:
            resolved = scheme
            break
        # Fall back to the other scheme when the failure looks scheme-related.
        if scheme == "http" and _looks_like_tls_error(err):
            continue
        if scheme == "http" and "refused" in err.lower():
            continue
        # HTTPS-first: fall back to plain HTTP if verification/handshake failed.
        if scheme == "https":
            continue
        # Other errors — keep the first scheme's outcome and cache it so we do
        # not re-probe on every host during a scan.
        resolved = scheme
        break

    with _SCHEME_CACHE_LOCK:
        _SCHEME_CACHE[key] = resolved
    return resolved
