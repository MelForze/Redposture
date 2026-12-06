"""Read-only Scan inspectors over native I/O, without replaying network calls.

Inspectors keep their original decision trees. CPU-only continuation reuses an
exact positional transcript; repeated logical requests still go to the server.
A native framing fallback parses the same socket and captured response through
stdlib HTTPResponse, never by sending the request again.
"""

from __future__ import annotations

import asyncio
import http.client
import io
import json
import os
import ssl
import struct
import tempfile
import threading
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Any, BinaryIO, cast
from urllib.parse import unquote, urlsplit

from ..async_detection import async_detection_allowed
from ..http_headers import merge_custom_http_headers
from ..scan_trace import scan_span
from .async_http_detect import AsyncDetectionHttp, AsyncHttpFallback
from .foreign_protocol import TargetTlsForeignResponse, exception_protocol_evidence
from .http_api import HttpResponse, decode_http_content, normalize_http_error
from .http_session import _response_headers
from .native_http_tls import NativeHttpIO

API_MODULES = frozenset({"zabbix", "veeam", "ksc", "awx", "splunk", "graylog", "netbox", "fleetdm", "vmware", "wazuh"})
# A socket and, only for large/unsupported responses, one temporary capture FD.
NATIVE_API_FD_COST = 2
_CAPTURE_MEMORY = 64 * 1024
_TRANSCRIPT_MEMORY = 128 * 1024
_MAX_NATIVE_REQUESTS = 64
# Keep large catalog/specification readers on the existing bounded sync workers.
# This is a scheduling boundary, never a response truncation or source limit.
_MAX_NATIVE_RESPONSE_CAP = 512 * 1024


class ApiTranscriptDiverged(RuntimeError):
    """An inspector changed a previously completed logical request."""


class ApiUnsafeRequest(RuntimeError):
    """The read-only Scan adapter does not authorize this operation."""


class ApiBeforeExchangeFallback(AsyncHttpFallback):
    """The current request was not sent; its existing prefix may continue sync."""


@dataclass(frozen=True)
class ApiRequest:
    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    body: bytes | None
    timeout: float | None
    response_size_cap: int

    @classmethod
    def from_call(cls, method: str, url: str, options: Mapping[str, Any]) -> ApiRequest:
        unknown = set(options) - {"headers", "body", "timeout", "response_size_cap"}
        if unknown:
            raise ApiBeforeExchangeFallback("unsupported Scan request_once option")
        body = options.get("body")
        if body is not None and not isinstance(body, bytes):
            raise ApiBeforeExchangeFallback("non-byte Scan request body requires original reader")
        headers = merge_custom_http_headers(options.get("headers"))
        timeout = options.get("timeout")
        return cls(
            str(method).upper(),
            str(url),
            tuple((str(k), str(v)) for k, v in headers.items()),
            body,
            None if timeout is None else float(timeout),
            max(0, int(options.get("response_size_cap", 256 * 1024))),
        )

    def options(self) -> dict[str, Any]:
        return {
            "headers": dict(self.headers),
            "body": self.body,
            "timeout": self.timeout,
            "response_size_cap": self.response_size_cap,
        }


def _origin(url: str) -> tuple[str, str | None, int]:
    p = urlsplit(url)
    return (
        p.scheme.lower(),
        p.hostname.lower() if p.hostname else None,
        p.port or (443 if p.scheme.lower() == "https" else 80),
    )


def read_only_request(module: str, base: str, request: ApiRequest) -> bool:
    if module not in API_MODULES or _origin(request.url) != _origin(base):
        return False
    p = urlsplit(request.url)
    if p.scheme.lower() not in {"http", "https"} or p.username is not None or p.password is not None:
        return False
    base_path = urlsplit(base).path.rstrip("/")
    if base_path and not (p.path == base_path or p.path.startswith(base_path + "/")):
        if module != "veeam" or request.method != "GET":
            return False
        # The original Swagger producer validates a repeatedly decoded,
        # normalized mount, then returns the original URL unchanged. Match
        # exactly that existing rule after the strict origin checks above.
        from ..inventory_adapters.veeam_identity import _scope_url

        if _scope_url(base, base.rstrip("/") + "/", request.url) != request.url:
            return False
    route = p.path[len(base_path) :]
    if request.method in {"GET", "HEAD"}:
        # A login *form* is an ordinary identity read. Session teardown is
        # state-changing even when a legacy endpoint exposes it through GET.
        decoded = route
        for _ in range(3):
            newer = unquote(decoded)
            if newer == decoded:
                break
            decoded = newer
        return decoded.rstrip("/").rsplit("/", 1)[-1].lower() not in {"logout", "endsession"}
    if request.method != "POST" or request.body is None:
        return False
    try:
        if module == "zabbix" and route == "/api_jsonrpc.php":
            doc = json.loads(request.body)
            if not isinstance(doc, dict) or set(doc) != {"jsonrpc", "method", "params", "id"}:
                return False
            if doc["jsonrpc"] != "2.0" or type(doc["id"]) is not int:
                return False
            return (doc["method"] == "apiinfo.version" and doc["params"] == []) or (
                doc["method"] in {"host.get", "template.get", "hostgroup.get"}
                and doc["params"] == {"countOutput": True}
            )
        if module == "ksc" and route == "/api/v1.0/HostGroup.GetStaticInfo":
            return json.loads(request.body) == {"pValues": None}
        if module == "vmware" and route == "/sdk":
            envelope = ET.fromstring(request.body)
            body = envelope.find("{http://schemas.xmlsoap.org/soap/envelope/}Body")
            if envelope.tag != "{http://schemas.xmlsoap.org/soap/envelope/}Envelope" or body is None or len(body) != 1:
                return False
            method = body[0]
            return (
                method.tag == "{urn:vim25}RetrieveServiceContent"
                and len(method) == 1
                and method[0].tag == "{urn:vim25}_this"
                and method[0].attrib == {"type": "ServiceInstance"}
                and method[0].text == "ServiceInstance"
            )
    except (ValueError, TypeError, ET.ParseError):
        return False
    return False


@dataclass
class _Entry:
    request: ApiRequest
    response: HttpResponse | None
    offset: int = 0
    size: int = 0


class _Transcript:
    def __init__(self) -> None:
        self.entries: list[_Entry] = []
        self.memory = 0
        self._directory: tempfile.TemporaryDirectory[str] | None = None
        self._path: Path | None = None

    def add(self, request: ApiRequest, response: HttpResponse) -> None:
        snapshot = replace(response, headers=dict(response.headers))
        size = (
            len(snapshot.body) + sum(len(k) + len(v) for k, v in snapshot.headers.items()) + len(snapshot.error or "")
        )
        if self.memory + size <= _TRANSCRIPT_MEMORY and self._directory is None:
            self.entries.append(_Entry(request, snapshot))
            self.memory += size
            return
        if self._directory is None:
            self._directory = tempfile.TemporaryDirectory(prefix="redposture-api-transcript-")
            self._path = Path(self._directory.name) / "responses.bin"
            fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        assert self._path is not None
        metadata = {field.name: getattr(snapshot, field.name) for field in fields(snapshot) if field.name != "body"}
        encoded = json.dumps(metadata, ensure_ascii=True).encode("utf-8")
        data = struct.pack("<I", len(encoded)) + encoded + snapshot.body
        with self._path.open("ab") as stream:
            offset = stream.tell()
            stream.write(data)
        self.entries.append(_Entry(request, None, offset, len(data)))

    def response(self, index: int) -> HttpResponse:
        entry = self.entries[index]
        if entry.response is not None:
            return replace(entry.response, headers=dict(entry.response.headers))
        assert self._path is not None
        with self._path.open("rb") as stream:
            stream.seek(entry.offset)
            metadata_size = struct.unpack("<I", stream.read(4))[0]
            metadata = json.loads(stream.read(metadata_size))
            metadata["redirect_history"] = tuple(metadata["redirect_history"])
            body = stream.read(entry.size - 4 - metadata_size)
        return HttpResponse(body=body, **metadata)

    def close(self) -> None:
        if self._directory is not None:
            self._directory.cleanup()
            self._directory = None
        self.entries.clear()
        self.memory = 0


class _NeedRequest(BaseException):
    def __init__(self, request: ApiRequest) -> None:
        self.request = request


class _NeedSync(BaseException):
    """Escape inspectors' broad Exception handlers before any network write."""


class _InspectorPool:
    def __init__(
        self,
        module: str,
        base: str,
        transcript: _Transcript,
        *,
        timeout: float,
        remaining: Any = None,
        allowed_bases: tuple[str, ...] | None = None,
        cancelled: threading.Event | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.module, self.base, self.transcript = module, base, transcript
        self.timeout, self.remaining = timeout, remaining
        self.allowed_bases = allowed_bases or (base,)
        self.cancelled = cancelled
        self.cancel_event = cancel_event
        self.position = 0

    def request_once(self, method: str, url: str, **options: Any) -> HttpResponse:
        if (self.cancelled is not None and self.cancelled.is_set()) or (
            self.cancel_event is not None and self.cancel_event.is_set()
        ):
            raise RuntimeError("Scan API continuation cancelled")
        try:
            request = ApiRequest.from_call(method, url, options)
        except ApiBeforeExchangeFallback as error:
            if self.position < len(self.transcript.entries):
                raise ApiTranscriptDiverged("Scan API inspector changed a completed request's options") from error
            if self.remaining is None:
                raise _NeedSync(str(error)) from error
            # Only the unsent suffix reaches the original pool. Validate its
            # method/scope/body without rewriting its actual options. This also
            # preserves the original pool's error for unsupported keywords.
            policy_options = {k: v for k, v in options.items() if k in {"headers", "body"}}
            if str(method).upper() in {"GET", "HEAD"}:
                policy_options.pop("body", None)
            try:
                request = ApiRequest.from_call(method, url, policy_options)
            except ApiBeforeExchangeFallback as unsupported:
                raise ApiUnsafeRequest("unrepresentable read-only API operation") from unsupported
        if not any(read_only_request(self.module, candidate, request) for candidate in self.allowed_bases):
            raise ApiUnsafeRequest("Scan native API inspector attempted an unauthorized operation")
        if self.position < len(self.transcript.entries):
            entry = self.transcript.entries[self.position]
            if request != entry.request:
                raise ApiTranscriptDiverged(f"Scan API inspector changed completed request {self.position + 1}")
            response = self.transcript.response(self.position)
            self.position += 1
            return response
        if self.remaining is None:
            raise _NeedRequest(request)
        self.position += 1
        return self.remaining.request_once(method, url, **options)


def _plan(function: Callable[[Any], Any], pool: _InspectorPool) -> tuple[bool, Any]:
    with scan_span("inspector_parse"):
        try:
            value = function(pool)
        except _NeedRequest as request:
            # Pausing a CPU continuation for its next HTTP response is normal,
            # rather than a parser failure in opt-in debug measurements.
            return False, request.request
        if pool.position != len(pool.transcript.entries) and pool.remaining is None:
            raise ApiTranscriptDiverged("Scan API inspector stopped before consuming its completed prefix")
        return True, value


class ApiSyncContinuation:
    """Resume on the scheduler's bounded sync worker, keeping completed POSTs."""

    def __init__(
        self,
        module: str,
        base: str,
        function: Callable[[Any], Any],
        transcript: _Transcript,
        timeout: float,
        reason: str,
        *,
        allowed_bases: tuple[str, ...] | None = None,
    ) -> None:
        self.module, self.base, self.function = module, base, function
        self.transcript, self.timeout, self.reason = transcript, timeout, reason
        self.allowed_bases = allowed_bases or (base,)
        self._closed = False
        self._running = False
        self._lock = threading.RLock()
        self._cancelled = threading.Event()
        self._pool: Any = None
        self._scan_trace_number: int | None = None

    def finish(self, pool: Any, *, cancel_event: threading.Event | None = None) -> Any:
        with self._lock:
            if self._closed:
                raise RuntimeError("Scan API continuation has already been consumed or cancelled")
            self._closed = True
            self._running = True
            self._pool = pool
        try:
            view = _InspectorPool(
                self.module,
                self.base,
                self.transcript,
                timeout=self.timeout,
                remaining=pool,
                allowed_bases=self.allowed_bases,
                cancelled=self._cancelled,
                cancel_event=cancel_event,
            )
            result = self.function(view)
            if self._cancelled.is_set() or (cancel_event is not None and cancel_event.is_set()):
                raise RuntimeError("Scan API continuation cancelled")
            if view.position < len(self.transcript.entries):
                raise ApiTranscriptDiverged("Scan API sync continuation ignored its completed prefix")
            return result
        finally:
            with self._lock:
                self._running = False
                self._pool = None
                self.transcript.close()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._cancelled.set()
            if not self._running:
                self.transcript.close()
                return
            # Do not destroy a transcript being replayed by a worker: an empty
            # prefix would falsely turn completed POSTs into unsent requests.
            # Closing the original pool interrupts its active socket, and the
            # request-boundary guard prevents the remaining suffix from starting.
            pool = self._pool
        close = getattr(pool, "close", None)
        if close is not None:
            close()


async def inspect_native_api(
    module: str,
    base: str,
    function: Callable[[Any], Any],
    http: NativeApiHttp,
    *,
    allowed_bases: tuple[str, ...] | None = None,
) -> Any:
    """Run an anonymous inspector; CPU restarts never replay an HTTP exchange."""
    transcript = _Transcript()
    handed_off = False

    async def handoff(reason: str) -> ApiSyncContinuation:
        nonlocal handed_off
        await http.close()
        handed_off = True
        return ApiSyncContinuation(
            module, base, function, transcript, http.timeout, reason, allowed_bases=allowed_bases
        )

    def planning_pool() -> _InspectorPool:
        return _InspectorPool(module, base, transcript, timeout=http.timeout, allowed_bases=allowed_bases)

    try:
        while True:
            complete, planned = _plan(function, planning_pool())
            if complete:
                return planned
            # Detect changing IDs/body/options before the next network write.
            second_complete, second = _plan(function, planning_pool())
            if second_complete or second != planned:
                return await handoff("nondeterministic next API request")
            if len(transcript.entries) >= _MAX_NATIVE_REQUESTS:
                return await handoff("large API request sequence")
            if planned.response_size_cap > _MAX_NATIVE_RESPONSE_CAP:
                return await handoff("large API response requires original bounded sync reader")
            try:
                response = await http.request_once(planned.method, planned.url, **planned.options())
            except ApiBeforeExchangeFallback as error:
                return await handoff(str(error))
            transcript.add(planned, response)
    except (_NeedSync, ApiBeforeExchangeFallback) as error:
        return await handoff(str(error))
    except BaseException:
        await http.close()
        raise
    finally:
        if not handed_off:
            transcript.close()


class _NeedBytes(BaseException):
    pass


class _PrefixFile:
    """A stdlib parser view over received bytes; no socket I/O in parser code."""

    def __init__(self, stream: BinaryIO, *, eof: bool) -> None:
        self.stream, self.eof, self.position = stream, eof, 0

    def read(self, size: int = -1) -> bytes:
        self.stream.seek(self.position)
        data = self.stream.read(size)
        if not self.eof and (size < 0 or len(data) < size):
            raise _NeedBytes()
        self.position += len(data)
        return data

    def readline(self, limit: int = -1) -> bytes:
        self.stream.seek(self.position)
        data = self.stream.readline(limit)
        if not self.eof and not data.endswith(b"\n") and (limit < 0 or len(data) < limit):
            raise _NeedBytes()
        self.position += len(data)
        return data

    def close(self) -> None:
        pass

    def flush(self) -> None:
        # HTTPResponse.close() delegates through IOBase.flush() even when a
        # partial header/body is waiting for more bytes from this read-only view.
        pass


class _PrefixSocket:
    def __init__(self, file: _PrefixFile) -> None:
        self.file = file

    def makefile(self, *_: Any) -> _PrefixFile:
        return self.file


class _RecordingStream:
    def __init__(self, client: NativeApiHttp, sock: Any) -> None:
        self.client, self.sock = client, sock
        self.pending = b""

    @property
    def transport(self) -> _RecordingStream:
        return self

    async def read(self, size: int) -> bytes:
        chunk = await self.client._io.recv(self.sock, size)
        if self.client._capture is not None:
            self.client._capture.seek(0, io.SEEK_END)
            self.client._capture.write(chunk)
        self.client._response_eof |= not bool(chunk)
        return chunk

    def write(self, data: bytes) -> None:
        self.pending += data

    async def drain(self) -> None:
        self.client._request_started = True
        await self.client._io.sendall(self.sock, self.pending)
        self.pending = b""

    def is_closing(self) -> bool:
        return self.sock.fileno() < 0

    def close(self) -> None:
        self.client._io.sockets.pop(self.sock, None)
        self.sock.close()

    abort = close

    async def wait_closed(self) -> None:
        pass


class NativeApiHttp(AsyncDetectionHttp):
    """Exact once/no-redirect API exchange with same-socket stdlib fallback."""

    def __init__(self, *, args: object, timeout: float, ssl_context: ssl.SSLContext | None = None) -> None:
        if not async_detection_allowed(args):
            raise ApiBeforeExchangeFallback("Scan API native runtime/proxy guard")
        super().__init__(
            timeout=max(0.1, float(timeout)),
            retries=0,
            max_bytes=256 * 1024,
            ssl_context=ssl_context,
            escalate_timeouts=False,
        )
        self._io = NativeHttpIO()
        self._io.check_supported()
        self._capture: BinaryIO | None = None
        self._stream: _RecordingStream | None = None
        self._request_started = False
        self._response_eof = False
        self.stdlib_fallbacks = 0

    async def _open_address(
        self, address: str, port: int, tls: ssl.SSLContext | None, timeout: float, *, server_hostname: str
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        sock = await self._io.open((address, port), timeout)
        if tls is not None:
            sock = await self._io.wrap(tls, sock, server_hostname=server_hostname)
        self._stream = _RecordingStream(self, sock)
        return cast(asyncio.StreamReader, self._stream), cast(asyncio.StreamWriter, self._stream)

    async def _stdlib_response(self, request: ApiRequest, timeout: float) -> HttpResponse:
        assert self._capture is not None and self._stream is not None
        self._buffer.clear()
        self.stdlib_fallbacks += 1
        while True:
            await asyncio.sleep(0)
            message = http.client.HTTPResponse(
                cast(Any, _PrefixSocket(_PrefixFile(self._capture, eof=self._response_eof))), method=request.method
            )
            try:
                message.begin()
                payload = message.read(request.response_size_cap + 1)
                remaining = message.length
                if len(payload) <= request.response_size_cap and remaining is not None and remaining > 0:
                    raise ConnectionError(
                        f"unexpected EOF: incomplete HTTP response body ({len(payload)} bytes received, {remaining} more expected)"
                    )
                response = HttpResponse(
                    message.status,
                    payload[: request.response_size_cap],
                    _response_headers(message.getheaders()),
                    truncated=len(payload) > request.response_size_cap,
                    request_url=request.url,
                    final_url=request.url,
                )
                return decode_http_content(response, max_bytes=request.response_size_cap)
            except _NeedBytes:
                if self._stream.is_closing():
                    self._response_eof = True
                else:
                    self._io.sockets[self._stream.sock] = timeout
                    await self._stream.read(65536)
            finally:
                message.close()

    async def request_once(self, method: str, url: str, **options: Any) -> HttpResponse:
        request = ApiRequest.from_call(method, url, options)
        timeout = self.timeout if request.timeout is None else max(0.001, request.timeout)
        if request.method == "POST" and self._connection is not None:
            # A peer can retire an idle connection just after a liveness peek.
            # Read-only RPC/SOAP POSTs must never be replayed, so give each POST
            # fresh transport ownership before sending its original bytes once.
            await self.close()
        if self._connection is not None:
            # Match the synchronous retained-socket preflight before sending a
            # new request, especially a non-replayable read-only POST. recv(1)
            # never waits: EOF or unsolicited bytes invalidate reuse; TLS may
            # consume control records and report WANT_READ for a healthy socket.
            assert self._stream is not None
            alive = False
            if not self._buffer and self._connection[0] == _origin(request.url):
                try:
                    self._stream.sock.recv(1)
                except (BlockingIOError, ssl.SSLWantReadError):
                    alive = True
                except OSError:
                    pass
            if not alive:
                await self.close()
            else:
                self._io.sockets[self._stream.sock] = timeout
        self._request_started, self._response_eof = False, False
        previous_cap, self.max_bytes = self.max_bytes, request.response_size_cap
        capture = cast(BinaryIO, tempfile.SpooledTemporaryFile(max_size=_CAPTURE_MEMORY, mode="w+b"))
        self._capture = capture
        capture.write(self._buffer)
        retained_read = self._connection is not None and request.method in {"GET", "HEAD"}
        connection_count = self._stats["connections"]
        try:

            async def send_once() -> HttpResponse:
                try:
                    return await self._once(
                        request.url, timeout, dict(request.headers), method=request.method, body=request.body
                    )
                except AsyncHttpFallback as error:
                    if not self._request_started:
                        raise ApiBeforeExchangeFallback(str(error)) from error
                    try:
                        return await self._stdlib_response(request, timeout)
                    finally:
                        # The stdlib parser consumed the same response. Closing
                        # this rare path avoids any uncertain read-ahead reuse.
                        await self.close()
                except asyncio.IncompleteReadError:
                    if self._request_started and self._response_eof:
                        try:
                            return await self._stdlib_response(request, timeout)
                        finally:
                            await self.close()
                    raise

            async def attempt() -> HttpResponse:
                with scan_span("http_exchange") as trace:
                    response = await send_once()
                    if trace is not None:
                        trace.observe_response(response)
                    return response

            async def exchange() -> HttpResponse:
                try:
                    return await attempt()
                except (
                    ConnectionResetError,
                    ConnectionAbortedError,
                    BrokenPipeError,
                    http.client.RemoteDisconnected,
                    asyncio.IncompleteReadError,
                    ssl.SSLEOFError,
                    ssl.SSLZeroReturnError,
                ):
                    # Preserve the existing safe retained-read reconnect rule.
                    # New connections, timeouts, partial responses and every
                    # POST remain single-send. The caller's one wait_for below
                    # covers both attempts under the same explicit deadline.
                    if not (
                        retained_read
                        and self._request_started
                        and self._stats["connections"] == connection_count
                        and capture.seek(0, io.SEEK_END) == 0
                    ):
                        raise
                    await self.close()
                    self._request_started, self._response_eof = False, False
                    self._stats["retries"] += 1
                    return await attempt()

            if request.timeout is None:
                return await exchange()
            return await asyncio.wait_for(exchange(), timeout)
        except asyncio.CancelledError:
            await self.close()
            raise
        except ApiBeforeExchangeFallback:
            await self.close()
            raise
        except (OSError, ValueError, http.client.HTTPException, asyncio.IncompleteReadError) as error:
            await self.close()
            return HttpResponse(
                0,
                b"",
                {},
                error=normalize_http_error(error),
                foreign_protocol=exception_protocol_evidence(error)
                if self._request_started or isinstance(error, TargetTlsForeignResponse)
                else None,
            )
        except BaseException:
            await self.close()
            raise
        finally:
            self.max_bytes = previous_cap
            capture.close()
            self._capture = None

    async def close(self) -> None:
        try:
            await super().close()
        finally:
            self._io.close()
