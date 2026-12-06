"""QA-only SOCKS native transport; deliberately not wired into production Scan.

This changes where I/O waits, not admission, retry policy or the HTTP reader.
It is safe to benchmark only with a shared whole-probe budget across native
and synchronous jobs. A separate native pool would multiply proxy pressure.
"""

from __future__ import annotations

import asyncio
import http.client
import io
import ipaddress
import os
import socket
import ssl
import tempfile
from collections.abc import Callable
from dataclasses import replace
from typing import Any, BinaryIO, cast

from ..network_proxy import ProxyConfig, ProxySocketPatch
from .async_http_detect import AsyncDetectionHttp, AsyncHttpFallback, _HeaderSocket
from .async_retained_socket import RetainedSocketIO
from .foreign_protocol import ForeignProtocolResponse, foreign_resp_line
from .http_api import HttpResponse, decode_http_content
from .http_handoff import _SocketStream
from .http_session import _response_headers
from .numeric_host import numeric_host_family


def proxy_candidate_supported(proxy: ProxyConfig) -> bool:
    """Decline unsupported routes before any DNS, socket or proxy exchange."""
    if proxy.scheme not in {"socks4", "socks4a", "socks5", "socks5h"}:
        return False
    if any(os.environ.get(name) for name in ("DYLD_INSERT_LIBRARIES", "LD_PRELOAD")):
        return False
    try:
        numeric_host_family(proxy.host)
    except ValueError:
        return False
    with ProxySocketPatch._lock:
        active = ProxySocketPatch._active_proxy
    return active is None or active == proxy


class CandidateProxySocketIO(RetainedSocketIO):
    """Use exactly the existing SOCKS request bytes over raw readiness I/O.

    Numeric proxy addresses only. Target hostnames keep the synchronous
    transport's remote-DNS wire format, including unsuffixed socks4/socks5.
    No direct connection to a target is ever attempted.
    """

    def __init__(self, proxy: ProxyConfig) -> None:
        if not proxy_candidate_supported(proxy):
            raise AsyncHttpFallback("QA proxy candidate does not support this route")
        super().__init__()
        self.proxy = proxy
        self.network_attempts = 0

    async def open(self, address: tuple[str, int], timeout: float | None = None, **options: Any) -> socket.socket:
        if options:
            raise AsyncHttpFallback("QA proxy candidate does not support socket options")
        if not proxy_candidate_supported(self.proxy):
            raise AsyncHttpFallback("QA proxy candidate route changed before connection")
        host, port = str(address[0] or "").strip(), int(address[1])
        if not host or not 1 <= port <= 65535:
            raise OSError("invalid target host or port")
        self.network_attempts += 1
        sock = await super().open((self.proxy.host, self.proxy.port), timeout)
        try:
            if self.proxy.scheme in {"socks5", "socks5h"}:
                await self._socks5(sock, host, port)
            else:
                await self._socks4(sock, host, port)
            return sock
        except BaseException:
            self.sockets.pop(sock, None)
            sock.close()
            raise

    async def _socks5(self, sock: socket.socket, host: str, port: int) -> None:
        methods = [0x00]
        if self.proxy.username is not None:
            methods.append(0x02)
        await self.sendall(sock, bytes([0x05, len(methods), *methods]))
        hello = await self.recv_exact(sock, 2)
        if hello[0] != 0x05 or hello[1] == 0xFF:
            raise OSError("socks5 proxy authentication method negotiation failed")
        if hello[1] == 0x02:
            user = str(self.proxy.username or "").encode("utf-8", errors="replace")
            password = str(self.proxy.password or "").encode("utf-8", errors="replace")
            if len(user) > 255 or len(password) > 255:
                raise OSError("socks5 credentials are too long")
            await self.sendall(sock, bytes([0x01, len(user)]) + user + bytes([len(password)]) + password)
            reply = await self.recv_exact(sock, 2)
            if reply[1] != 0x00:
                raise OSError("socks5 proxy authentication failed")
        if self.proxy.scheme == "socks5h":
            encoded = host.encode("idna")
            if not encoded or len(encoded) > 255:
                raise OSError("invalid target host for socks5h proxy")
            kind, target = 0x03, bytes([len(encoded)]) + encoded
        else:
            try:
                ip = ipaddress.ip_address(host)
            except ValueError as exc:
                encoded = host.encode("idna")
                if not encoded or len(encoded) > 255:
                    raise OSError("invalid target host for socks5 proxy") from exc
                kind, target = 0x03, bytes([len(encoded)]) + encoded
            else:
                kind, target = (0x01 if ip.version == 4 else 0x04), ip.packed
        await self.sendall(sock, bytes([0x05, 0x01, 0x00, kind]) + target + port.to_bytes(2, "big"))
        reply = await self.recv_exact(sock, 4)
        if reply[0] != 0x05:
            raise OSError("socks5 proxy returned invalid response")
        if reply[1] != 0:
            raise OSError(f"socks5 proxy connect failed (code={reply[1]})")
        if reply[3] == 0x01:
            await self.recv_exact(sock, 4)
        elif reply[3] == 0x04:
            await self.recv_exact(sock, 16)
        elif reply[3] == 0x03:
            await self.recv_exact(sock, (await self.recv_exact(sock, 1))[0])
        else:
            raise OSError("socks5 proxy returned invalid address type")
        await self.recv_exact(sock, 2)

    async def _socks4(self, sock: socket.socket, host: str, port: int) -> None:
        domain = b""
        try:
            ip = ipaddress.ip_address(host)
            if ip.version != 4:
                raise OSError("socks4 proxy requires IPv4 target or socks4a hostname")
            address = ip.packed
        except ValueError:
            encoded = host.encode("idna")
            if not encoded or len(encoded) > 255:
                raise OSError("invalid target host for socks4a proxy") from None
            address, domain = b"\x00\x00\x00\x01", encoded + b"\x00"
        if self.proxy.scheme == "socks4a":
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                pass
            else:
                address, domain = b"\x00\x00\x00\x01", str(ip).encode("ascii") + b"\x00"
        user = str(self.proxy.username or "").encode("utf-8", errors="replace")
        if b"\x00" in user:
            raise OSError("socks4 userid cannot contain NUL")
        await self.sendall(sock, b"\x04\x01" + port.to_bytes(2, "big") + address + user + b"\x00" + domain)
        reply = await self.recv_exact(sock, 8)
        if reply[0] not in {0x00, 0x04}:
            raise OSError("socks4 proxy returned invalid response")
        if reply[1] != 0x5A:
            raise OSError(f"socks4 proxy connect failed (code={reply[1]})")


class _NeedCaptureBytes(BaseException):
    def __init__(self, offset: int, size: int, *, line: bool = False) -> None:
        self.offset, self.size, self.line = offset, size, line


class _CaptureFile:
    """Restartable stdlib parser view; it never performs blocking socket I/O."""

    def __init__(self, stream: BinaryIO, *, eof: bool, on_read: Callable[[int], None]) -> None:
        self.stream, self.eof, self.position = stream, eof, 0
        self.on_read = on_read

    def read(self, size: int = -1) -> bytes:
        self.stream.seek(self.position)
        data = self.stream.read(size)
        self.on_read(len(data))
        if not self.eof and (size < 0 or len(data) < size):
            raise _NeedCaptureBytes(self.position, size)
        self.position += len(data)
        return data

    def readline(self, limit: int = -1) -> bytes:
        self.stream.seek(self.position)
        data = self.stream.readline(limit)
        self.on_read(len(data))
        if not self.eof and not data.endswith(b"\n") and (limit < 0 or len(data) < limit):
            raise _NeedCaptureBytes(self.position, limit, line=True)
        self.position += len(data)
        return data

    def close(self) -> None:
        pass

    def flush(self) -> None:
        pass


class _CaptureSocket:
    def __init__(self, file: _CaptureFile) -> None:
        self.file = file

    def makefile(self, *_args: Any, **_kwargs: Any) -> _CaptureFile:
        return self.file


class _CandidateRecordingStream(_SocketStream):
    def __init__(self, client: CandidateProxyHttp, io: RetainedSocketIO, sock: socket.socket) -> None:
        super().__init__(io, sock)
        self.client = client

    async def read(self, size: int) -> bytes:
        chunk = await super().read(size)
        if self.client._capture is not None:
            self.client._capture.seek(0, io.SEEK_END)
            self.client._capture.write(chunk)
        self.client._response_eof |= not bool(chunk)
        return chunk

    async def drain(self) -> None:
        if self.client._capture is not None and self.client._capture_stream is not self:
            # Base _once may have changed origin or replaced a closed stream
            # after capture began. Its old buffered response has no ownership
            # of the newly selected socket and cannot prefix that response.
            self.client._capture.seek(0)
            self.client._capture.truncate(0)
            self.client._capture_stream = self
        self.client._request_started = True
        await super().drain()


class CandidateProxyHttp(AsyncDetectionHttp):
    """QA SOCKS HTTP with exact-once same-socket stdlib framing continuation.

    Identical repeated Content-Length gets a narrow native fast path. Other
    native parser limitations replay only received bytes into the current
    interpreter's HTTPResponse, then read the unsent socket suffix. No HTTP
    request is resent by that continuation. Rare fallback connections close
    after framing, rather than reusing uncertain read-ahead state.
    """

    def __init__(self, *, proxy: ProxyConfig, **options: Any) -> None:
        if not proxy_candidate_supported(proxy):
            raise AsyncHttpFallback("QA proxy candidate does not support this route")
        super().__init__(**options)
        self.proxy = proxy
        self._proxy_io: CandidateProxySocketIO | None = None
        self._stream: _CandidateRecordingStream | None = None
        self._capture: BinaryIO | None = None
        self._capture_stream: _CandidateRecordingStream | None = None
        self._request_started = False
        self._response_eof = False
        self._original_headers: dict[str, str] | None = None
        self.stdlib_fallbacks = 0
        self.stdlib_parser_resumes = 0
        self.stdlib_header_parses = 0
        self.stdlib_parser_bytes = 0

    @property
    def network_attempts(self) -> int:
        return self._proxy_io.network_attempts if self._proxy_io is not None else 0

    def socket_free(self) -> bool:
        return super().socket_free() and (
            self._proxy_io is None or all(sock.fileno() < 0 for sock in self._proxy_io.sockets)
        )

    async def _open(
        self, host: str, port: int, tls: ssl.SSLContext | None, timeout: float
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self._proxy_io is None:
            self._proxy_io = CandidateProxySocketIO(self.proxy)
            self._proxy_io.check_supported()
        sock = await self._proxy_io.open((host, port), timeout)
        if tls is not None:
            sock = await self._proxy_io.wrap(tls, sock, server_hostname=host)
        stream = _CandidateRecordingStream(self, self._proxy_io, sock)
        self._stream = stream
        return cast(asyncio.StreamReader, stream), cast(asyncio.StreamWriter, stream)

    async def _until(
        self, reader: asyncio.StreamReader, separator: bytes, timeout: float, cap: int, *, status_line: bool = False
    ) -> bytes:
        if separator != b"\r\n\r\n":
            return await super()._until(reader, separator, timeout, cap, status_line=status_line)
        scan_from = 0
        while True:
            if status_line:
                line_end = self._buffer.find(b"\r\n")
                if 0 <= line_end <= 4096:
                    line = bytes(self._buffer[: line_end + 2])
                    if foreign_resp_line(line):
                        raise ForeignProtocolResponse(line)
            # HTTPResponse accepts LF as well as CRLF line endings. Recognize
            # its complete blank line BEFORE waiting out the original timeout.
            ends = [
                index + len(marker)
                for marker in (b"\r\n\r\n", b"\n\n", b"\r\n\n", b"\n\r\n")
                if (index := self._buffer.find(marker, scan_from)) >= 0
            ]
            if ends:
                end = min(ends)
                if end > cap:
                    raise AsyncHttpFallback("large HTTP headers or framing")
                raw = bytes(self._buffer[:end])
                del self._buffer[:end]
                break
            if len(self._buffer) >= cap:
                raise AsyncHttpFallback("large HTTP headers or framing")
            scan_from = max(0, len(self._buffer) - 3)
            chunk = await asyncio.wait_for(reader.read(min(65536, cap + 1 - len(self._buffer))), timeout)
            if not chunk:
                raise asyncio.IncompleteReadError(bytes(self._buffer), None)
            self._buffer.extend(chunk)
        if raw.lower().count(b"\ncontent-length:") < 2:
            return raw
        try:
            # HTTPResponse.begin skips 100 and needs the next header block;
            # leave interim status handling to the unchanged native parser.
            status = int(raw.split(b"\n", 1)[0].split()[1])
            if status < 200:
                return raw
            message = http.client.HTTPResponse(cast(Any, _HeaderSocket(raw)))
            try:
                message.begin()
                items = message.getheaders()
            finally:
                message.close()
        except (http.client.HTTPException, ValueError, IndexError):
            return raw
        lengths = [value for name, value in items if name.lower() == "content-length"]
        if (
            len(lengths) < 2
            or any(name.lower() == "transfer-encoding" for name, _ in items)
            or len(set(lengths)) != 1
            or not lengths[0].isascii()
            or not lengths[0].isdigit()
        ):
            return raw
        self._original_headers = _response_headers(items)
        # Preserve the original public header mapping (including spelling and
        # duplicate case variants) after the native parser consumes one length.
        kept_length = False
        lines = [raw.split(b"\n", 1)[0].rstrip(b"\r")]
        for name, value in items:
            if name.lower() == "content-length":
                if kept_length:
                    continue
                kept_length = True
            lines.append(f"{name}: {value}".encode("latin1"))
        return b"\r\n".join([*lines, b"", b""])

    async def _fill_capture(self, needed: _NeedCaptureBytes, timeout: float) -> None:
        assert self._capture is not None and self._stream is not None and self._proxy_io is not None
        self._capture.seek(needed.offset)
        available = bytearray(self._capture.read(needed.size))
        line_complete = b"\n" in available
        # Batch to the stdlib parser's requested amount or line terminator.
        # A byte-split body must not cause a full prefix parse per received byte.
        while not self._response_eof:
            if needed.line and (line_complete or needed.size >= 0 and len(available) >= needed.size):
                return
            if not needed.line and needed.size >= 0 and len(available) >= needed.size:
                return
            amount = 65536 if needed.size < 0 else min(65536, max(1, needed.size - len(available)))
            self._proxy_io.sockets[self._stream.sock] = timeout
            chunk = await self._stream.read(amount)
            if not chunk:
                return
            available.extend(chunk)
            line_complete |= b"\n" in chunk

    async def _stdlib_response(self, url: str, method: str, timeout: float) -> HttpResponse:
        assert self._capture is not None
        self._buffer.clear()
        self.stdlib_fallbacks += 1

        def count(size: int) -> None:
            self.stdlib_parser_bytes += size

        file = _CaptureFile(self._capture, eof=self._response_eof, on_read=count)
        message = http.client.HTTPResponse(cast(Any, _CaptureSocket(file)), method=method)

        async def invoke(operation: Callable[[], Any]) -> Any:
            while True:
                await asyncio.sleep(0)
                self.stdlib_parser_resumes += 1
                checkpoint = file.position
                file.eof = self._response_eof
                try:
                    return operation()
                except _NeedCaptureBytes as needed:
                    # Preserve HTTPResponse and all completed body chunks.
                    # Only the current atomic read is retried after more I/O.
                    file.position = checkpoint
                    await self._fill_capture(needed, timeout)

        def begin() -> None:
            self.stdlib_header_parses += 1
            message.begin()

        try:
            await invoke(begin)
            self.last_reason = str(message.reason)
            if message.chunked and method.upper() != "HEAD":
                payload = bytearray()
                parser = cast(Any, message)
                try:
                    while (left := await invoke(parser._get_chunk_left)) is not None:
                        if left < 0:
                            # Do not let a malformed size become read(-1) and
                            # then a seemingly successful capped response.
                            raise http.client.IncompleteRead(bytes(payload))
                        take = min(left, self.max_bytes + 1 - len(payload))

                        def read_chunk(amount: int = take) -> bytes:
                            return cast(bytes, parser._safe_read(amount))

                        payload.extend(await invoke(read_chunk))
                        message.chunk_left = left - take
                        if len(payload) >= self.max_bytes + 1:
                            break
                except http.client.IncompleteRead as error:
                    raise http.client.IncompleteRead(bytes(payload)) from error
            else:
                payload = bytearray(await invoke(lambda: message.read(self.max_bytes + 1)))
            remaining = message.length
            if len(payload) <= self.max_bytes and remaining is not None and remaining > 0:
                raise ConnectionError(
                    f"unexpected EOF: incomplete HTTP response body ({len(payload)} bytes received, {remaining} more expected)"
                )
            response = HttpResponse(
                message.status,
                bytes(payload[: self.max_bytes]),
                _response_headers(message.getheaders()),
                truncated=len(payload) > self.max_bytes,
                request_url=url,
                final_url=url,
            )
            return decode_http_content(response, max_bytes=self.max_bytes) if self.decode_content else response
        finally:
            message.close()

    async def _once(
        self, url: str, timeout: float, headers: dict[str, str], *, method: str = "GET", body: bytes | None = None
    ) -> HttpResponse:
        capture = cast(BinaryIO, tempfile.SpooledTemporaryFile(max_size=64 * 1024, mode="w+b"))
        self._capture = capture
        self._capture_stream = self._stream if self._connection is not None else None
        self._request_started, self._response_eof = False, False
        self._original_headers = None
        try:
            capture.write(self._buffer)
            try:
                response = await super()._once(url, timeout, headers, method=method, body=body)
            except AsyncHttpFallback:
                if not self._request_started:
                    raise
                try:
                    return await self._stdlib_response(url, method, timeout)
                finally:
                    await self.close()
            except asyncio.IncompleteReadError:
                if not self._request_started or not self._response_eof:
                    raise
                try:
                    return await self._stdlib_response(url, method, timeout)
                finally:
                    await self.close()
            if self._original_headers is not None:
                restored = self._original_headers
                encoding = next((v for k, v in restored.items() if k.lower() == "content-encoding"), "")
                if (
                    self.decode_content
                    and not response.error
                    and not response.truncated
                    and encoding.strip().lower() == "gzip"
                ):
                    # The normal decoder removes encoded representation headers.
                    # Restoring duplicate spelling must not undo that decision.
                    restored = {
                        k: v for k, v in restored.items() if k.lower() not in {"content-length", "content-encoding"}
                    }
                return replace(response, headers=restored)
            return response
        finally:
            self._capture = None
            self._capture_stream = None
            capture.close()

    async def close(self) -> None:
        try:
            await super().close()
        finally:
            if self._proxy_io is not None:
                self._proxy_io.close()
