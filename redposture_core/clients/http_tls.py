"""Bounded HTTP TLS ClientHello framing, without global SSL patches.

Only record boundaries change; handshake bytes and the supplied SSLContext do
not. Unsupported first flights delegate before TLS I/O. After any sent bytes
there is no alternate handshake/reconnect here. The native HTTP adapter uses
the same engine through selector readiness. Explicit Scan-only binary adapters
may opt in; other binary native/SDK and layered HTTPS proxy transports retain
their established TLS implementations.
"""

from __future__ import annotations

import http.client
import io
import os
import socket
import ssl
import time
from typing import Any, cast

from .foreign_protocol import TargetTlsForeignResponse, tls_resp_echo

FIRST_FRAGMENT = 266
TLS_PLAINTEXT_MAX = 1 << 14
MAX_BIO_READ = 64 * 1024
PROOF_CAP = 4096
_STANDARD_WRAP = ssl.SSLContext.wrap_socket
STANDARD_HTTPS_CONNECTION = http.client.HTTPSConnection
_HTTP_CONNECT = http.client.HTTPConnection.connect


class HelloNotFragmented(ValueError):
    """Generated flight cannot be split; no TLS bytes have been sent."""


def fragment_client_hello(data: bytes) -> bytes:
    if len(data) < 9 or data[0] != 22 or data[1] != 3 or data[2] not in {1, 2, 3}:
        raise HelloNotFragmented("not an initial ClientHello record")
    length = int.from_bytes(data[3:5], "big")
    if not FIRST_FRAGMENT < length <= TLS_PLAINTEXT_MAX or len(data) < length + 5:
        raise HelloNotFragmented("short or incomplete ClientHello")
    if data[5] != 1 or int.from_bytes(data[6:9], "big") + 4 != length:
        raise HelloNotFragmented("record does not contain exactly one ClientHello")
    prefix = data[:3]
    return (
        prefix
        + FIRST_FRAGMENT.to_bytes(2, "big")
        + data[5 : 5 + FIRST_FRAGMENT]
        + prefix
        + (length - FIRST_FRAGMENT).to_bytes(2, "big")
        + data[5 + FIRST_FRAGMENT : 5 + length]
        + data[5 + length :]
    )


class _RawReader(io.RawIOBase):
    def __init__(self, owner: BlockingHttpTlsSocket) -> None:
        self.owner = owner
        owner._file_refs += 1

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        data = self.owner.recv(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def close(self) -> None:
        if not self.closed:
            self.owner._file_refs -= 1
            try:
                if self.owner._closed and not self.owner._file_refs:
                    self.owner._close_raw()
            finally:
                super().close()


class BlockingHttpTlsSocket:
    """Bounded HTTP socket facade with a transferable SSLObject engine."""

    def __init__(
        self,
        raw: socket.socket,
        context: ssl.SSLContext,
        *,
        server_hostname: str | None,
        suppress_ragged_eofs: bool = True,
    ) -> None:
        self._initialize(raw, context, server_hostname=server_hostname, suppress_ragged_eofs=suppress_ragged_eofs)
        try:
            self._handshake()
        except HelloNotFragmented:
            # No shaped bytes have been written yet; the caller can use its
            # original wrap_socket on the still-owned TCP socket.
            raw.settimeout(self._timeout)
            raise
        except BaseException:
            self.close()
            raise

    def _initialize(
        self,
        raw: socket.socket,
        context: ssl.SSLContext,
        *,
        server_hostname: str | None,
        suppress_ragged_eofs: bool = True,
        native: bool = False,
    ) -> None:
        self._raw = raw
        self.context = context
        self._timeout = raw.gettimeout()
        if self._timeout == 0 and not native:
            raise HelloNotFragmented("nonblocking_socket")
        self._incoming = ssl.MemoryBIO()
        self._outgoing = ssl.MemoryBIO()
        self._ssl = context.wrap_bio(self._incoming, self._outgoing, server_side=False, server_hostname=server_hostname)
        self._suppress_ragged_eofs = suppress_ragged_eofs
        self._closed = False
        self._file_refs = 0
        self._handshaking = True
        self._peer_prefix = bytearray()
        self._hello_prefix = b""
        self._eof = False
        self._first = True
        self._wire_pending = b""
        self._wire_offset = 0

    @classmethod
    def prepare_native(
        cls, raw: socket.socket, context: ssl.SSLContext, *, server_hostname: str
    ) -> BlockingHttpTlsSocket:
        result = cls.__new__(cls)
        result._initialize(raw, context, server_hostname=server_hostname, native=True)
        return result

    @property
    def server_hostname(self) -> str | None:
        return self._ssl.server_hostname

    @property
    def session_reused(self) -> bool:
        return self._ssl.session_reused

    def _deadline(self) -> float | None:
        return time.monotonic() + self._timeout if self._timeout not in (None, 0) else None

    def _apply_timeout(self, deadline: float | None) -> None:
        if deadline is None:
            remaining = self._timeout
        else:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("TLS operation timed out")
        self._raw.settimeout(remaining)

    def _restore_timeout(self) -> None:
        if not self._closed:
            try:
                self._raw.settimeout(self._timeout)
            except OSError:
                if self._raw.fileno() >= 0:
                    raise

    def _flush(self, deadline: float | None) -> None:
        while True:
            if not self._wire_pending:
                data = self._outgoing.read(MAX_BIO_READ)
                if not data:
                    return
                if self._first:
                    data = fragment_client_hello(data)
                    self._first = False
                    self._hello_prefix = data[:4]
                self._wire_pending = data
                self._wire_offset = 0
            self._apply_timeout(deadline)
            # Keep the exact unsent suffix if a send is partial or raises.
            # MemoryBIO bytes are never discarded and re-created after I/O.
            sent = self._raw.send(memoryview(self._wire_pending)[self._wire_offset :])
            if sent <= 0:
                raise ConnectionError("TLS transport closed while sending")
            self._wire_offset += sent
            if self._wire_offset == len(self._wire_pending):
                self._wire_pending = b""
                self._wire_offset = 0

    def _feed(self, deadline: float | None) -> None:
        if self._eof:
            return
        self._apply_timeout(deadline)
        try:
            data = self._raw.recv(MAX_BIO_READ)
        except BlockingIOError as error:
            raise ssl.SSLWantReadError(ssl.SSL_ERROR_WANT_READ, "TLS input not ready") from error
        if data:
            if self._handshaking:
                self._peer_prefix.extend(data[: max(0, PROOF_CAP + 1 - len(self._peer_prefix))])
            self._incoming.write(data)
        else:
            self._eof = True
            self._incoming.write_eof()

    def _handshake(self) -> None:
        deadline = self._deadline()
        try:
            while True:
                try:
                    self._ssl.do_handshake()
                    self._flush(deadline)
                    self._handshaking = False
                    self._peer_prefix.clear()
                    return
                except ssl.SSLWantReadError:
                    self._flush(deadline)
                    self._feed(deadline)
                except ssl.SSLWantWriteError:
                    self._flush(deadline)
                except ssl.SSLError as error:
                    proof = self._foreign_proof(deadline)
                    if proof is not None:
                        raise proof from error
                    # Preserve alerts produced by this same engine. A failed
                    # alert write must not replace the verification/protocol
                    # error or cause another handshake on this connection.
                    try:
                        self._flush(deadline)
                    except Exception:
                        pass
                    raise
        finally:
            self._restore_timeout()

    def _foreign_proof(self, deadline: float | None) -> TargetTlsForeignResponse | None:
        # Read only a possible completed RESP line, within this same handshake
        # deadline. Never treat a generic SSL exception or an HTTP body as proof.
        prefix = self._peer_prefix
        if not prefix.startswith(b"-ERR "):
            return None
        while b"\n" not in prefix and len(prefix) <= PROOF_CAP:
            try:
                self._apply_timeout(deadline)
                data = self._raw.recv(PROOF_CAP + 1 - len(prefix))
            except OSError:
                return None
            if not data:
                break
            prefix.extend(data)
        line = bytes(prefix)
        if not tls_resp_echo(line, self._hello_prefix):
            return None
        return TargetTlsForeignResponse(line, self._hello_prefix)

    def sendall(self, data: Any, flags: int = 0) -> None:
        if flags:
            raise ValueError("non-zero flags not allowed on TLS sendall")
        deadline = self._deadline()
        view = memoryview(data)
        offset = 0
        try:
            self._flush(deadline)
            while offset < len(view):
                try:
                    # Bound both SSLObject output and the plaintext slice.
                    offset += self._ssl.write(view[offset : offset + TLS_PLAINTEXT_MAX])
                    self._flush(deadline)
                except ssl.SSLWantReadError:
                    self._flush(deadline)
                    self._feed(deadline)
                except ssl.SSLWantWriteError:
                    self._flush(deadline)
        finally:
            self._restore_timeout()

    def recv(self, size: int = 1024, flags: int = 0) -> bytes:
        if flags:
            raise ValueError("non-zero flags not allowed on TLS recv")
        if size == 0:
            return b""
        deadline = self._deadline()
        try:
            self._flush(deadline)
            while True:
                try:
                    return self._ssl.read(size)
                except ssl.SSLWantReadError:
                    self._flush(deadline)
                    self._feed(deadline)
                except ssl.SSLWantWriteError:
                    self._flush(deadline)
                except ssl.SSLZeroReturnError:
                    return b""
                except ssl.SSLEOFError:
                    if self._suppress_ragged_eofs:
                        return b""
                    raise
        finally:
            self._restore_timeout()

    def makefile(self, mode: str = "r", buffering: int | None = None, **_kwargs: Any) -> Any:
        if mode not in {"r", "rb"}:
            raise ValueError("HTTP TLS transport supports only response read files")
        reader = _RawReader(self)
        return (
            reader
            if buffering == 0
            else io.BufferedReader(reader, buffer_size=max(1, int(buffering or io.DEFAULT_BUFFER_SIZE)))
        )

    def fileno(self) -> int:
        return self._raw.fileno()

    def gettimeout(self) -> float | None:
        return self._timeout

    def settimeout(self, value: float | None) -> None:
        self._raw.settimeout(value)
        self._timeout = value

    def setblocking(self, flag: bool) -> None:
        self.settimeout(None if flag else 0.0)

    def getpeername(self) -> Any:
        return self._raw.getpeername()

    def getsockname(self) -> Any:
        return self._raw.getsockname()

    def setsockopt(self, *args: Any) -> None:
        self._raw.setsockopt(*args)

    def getsockopt(self, *args: Any) -> Any:
        return self._raw.getsockopt(*args)

    def getpeercert(self, binary_form: bool = False) -> Any:
        return self._ssl.getpeercert(binary_form)

    def cipher(self) -> Any:
        return self._ssl.cipher()

    def version(self) -> str | None:
        return self._ssl.version()

    def selected_alpn_protocol(self) -> str | None:
        return self._ssl.selected_alpn_protocol()

    def pending(self) -> int:
        return self._ssl.pending()

    def shutdown(self, how: int) -> None:
        self._raw.shutdown(how)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            if not self._file_refs:
                self._close_raw()

    def _close_raw(self) -> None:
        self._peer_prefix.clear()
        self._wire_pending = b""
        self._raw.close()


def wrap_http_tls(raw: socket.socket, context: ssl.SSLContext, hostname: str) -> Any:
    if (
        type(context) is not ssl.SSLContext
        or getattr(context.wrap_socket, "__func__", None) is not _STANDARD_WRAP
        or context.sslsocket_class is not ssl.SSLSocket
        or context.sslobject_class is not ssl.SSLObject
        or raw.gettimeout() == 0
        or any(os.environ.get(key) for key in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES"))
    ):
        return context.wrap_socket(raw, server_hostname=hostname)
    try:
        return BlockingHttpTlsSocket(raw, context, server_hostname=hostname)
    except HelloNotFragmented:
        return context.wrap_socket(raw, server_hostname=hostname)


class FragmentingHTTPSConnection(STANDARD_HTTPS_CONNECTION):
    """Normal HTTPSConnection with explicitly scoped target TLS wrapping."""

    _context: ssl.SSLContext

    def connect(self) -> None:
        _HTTP_CONNECT(self)
        raw = self.sock
        assert raw is not None
        hostname = str(getattr(self, "_tunnel_host", None) or self.host)
        try:
            self.sock = cast(socket.socket, wrap_http_tls(raw, self._context, hostname))
        except BaseException:
            raw.close()
            self.sock = None
            raise


def https_connection(host: str, port: int, *, timeout: float, context: ssl.SSLContext) -> http.client.HTTPConnection:
    """Preserve explicit connection factories and confine shaping to our HTTP clients."""
    constructor = (
        FragmentingHTTPSConnection
        if http.client.HTTPSConnection is STANDARD_HTTPS_CONNECTION
        else http.client.HTTPSConnection
    )
    return constructor(host, port, timeout=timeout, context=context)
