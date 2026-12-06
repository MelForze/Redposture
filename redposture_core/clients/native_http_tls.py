"""Selector-driven HTTP TLS framing; the same engine can transfer to sync HTTP.

Ordinary binary clients retain RetainedSocketIO's original SSLSocket policy;
the explicit Scan-only ZooKeeper/Keeper scope may opt into this engine too.
There is no executor, second connection, or replay after a changed first flight.
"""

from __future__ import annotations

import asyncio
import os
import socket
import ssl
from functools import partial
from typing import Any, cast

from .async_retained_socket import RetainedSocketIO, _socket_timeout
from .foreign_protocol import TargetTlsForeignResponse, tls_resp_echo
from .http_tls import _STANDARD_WRAP, PROOF_CAP, TLS_PLAINTEXT_MAX, BlockingHttpTlsSocket, HelloNotFragmented


def supported_context(context: ssl.SSLContext) -> bool:
    return (
        type(context) is ssl.SSLContext
        and getattr(context.wrap_socket, "__func__", None) is _STANDARD_WRAP
        and context.sslsocket_class is ssl.SSLSocket
        and context.sslobject_class is ssl.SSLObject
        and not any(os.environ.get(k) for k in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES"))
    )


class NativeHttpIO(RetainedSocketIO):
    def __init__(self) -> None:
        super().__init__()
        self._waits: dict[tuple[int, bool], asyncio.Future[None]] = {}

    async def _ready(self, sock: socket.socket, *, write: bool = False) -> None:
        descriptor = sock.fileno()
        if descriptor < 0:
            raise ConnectionError("native HTTP transport closed")
        key = descriptor, write
        if key in self._waits:
            raise RuntimeError("concurrent native HTTP readiness ownership")
        future: asyncio.Future[None] = self.loop.create_future()
        self._waits[key] = future
        add = self.loop.add_writer if write else self.loop.add_reader
        remove = self.loop.remove_writer if write else self.loop.remove_reader

        def ready() -> None:
            if not future.done():
                future.set_result(None)

        try:
            add(descriptor, ready)
            await future
        finally:
            if self._waits.get(key) is future:
                self._waits.pop(key)
                remove(descriptor)

    def close(self) -> None:
        # A closed FD need not produce another selector event (notably epoll).
        # Remove registration before close/reuse, and wake its original owner.
        for (descriptor, write), future in tuple(self._waits.items()):
            self._waits.pop((descriptor, write))
            if not self.loop.is_closed():
                (self.loop.remove_writer if write else self.loop.remove_reader)(descriptor)
                if not future.done():
                    future.set_exception(ConnectionError("native HTTP transport closed"))
                    future.exception()
        super().close()

    async def _flush_tls(self, sock: BlockingHttpTlsSocket) -> None:
        await self._operation(cast(socket.socket, sock), lambda: sock._flush(None), write=True)

    async def _feed_tls(self, sock: BlockingHttpTlsSocket) -> None:
        await self._operation(cast(socket.socket, sock), lambda: sock._feed(None))

    async def wrap(self, context: ssl.SSLContext, sock: socket.socket, **options: Any) -> Any:
        if set(options) != {"server_hostname"} or not supported_context(context):
            return await super().wrap(context, sock, **options)
        timeout = self.sockets.pop(sock)
        try:
            wrapped = BlockingHttpTlsSocket.prepare_native(sock, context, server_hostname=options["server_hostname"])
        except BaseException:
            sock.close()
            raise
        key = cast(socket.socket, wrapped)
        self.sockets[key] = timeout
        try:
            async with _socket_timeout(timeout):
                while True:
                    try:
                        wrapped._ssl.do_handshake()
                        await self._flush_tls(wrapped)
                        wrapped._handshaking = False
                        wrapped._peer_prefix.clear()
                        return wrapped
                    except ssl.SSLWantReadError:
                        await self._flush_tls(wrapped)
                        await self._feed_tls(wrapped)
                    except ssl.SSLWantWriteError:
                        await self._flush_tls(wrapped)
                    except ssl.SSLError as error:
                        prefix = wrapped._peer_prefix
                        if prefix.startswith(b"-ERR "):
                            while b"\n" not in prefix and len(prefix) <= PROOF_CAP:
                                size = PROOF_CAP + 1 - len(prefix)
                                data = await self._operation(key, partial(sock.recv, size))
                                if not data:
                                    break
                                prefix.extend(data)
                            if tls_resp_echo(bytes(prefix), wrapped._hello_prefix):
                                raise TargetTlsForeignResponse(bytes(prefix), wrapped._hello_prefix) from error
                        raise
        except HelloNotFragmented:
            # The first flight was rejected before send; retain this raw TCP
            # socket and the exact original native TLS implementation.
            self.sockets.pop(key, None)
            self.sockets[sock] = timeout
            return await super().wrap(context, sock, **options)
        except BaseException:
            self.sockets.pop(key, None)
            wrapped.close()
            raise

    async def recv(self, sock: socket.socket, count: int, *options: Any) -> bytes:
        if type(sock) is not BlockingHttpTlsSocket:
            return await super().recv(sock, count, *options)
        if options:
            raise ValueError("native HTTP TLS recv flags unsupported")
        tls = cast(BlockingHttpTlsSocket, sock)
        async with _socket_timeout(self.sockets[sock]):
            while True:
                try:
                    return tls._ssl.read(count)
                except ssl.SSLWantReadError:
                    await self._flush_tls(tls)
                    await self._feed_tls(tls)
                except ssl.SSLWantWriteError:
                    await self._flush_tls(tls)
                except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                    return b""

    async def sendall(self, sock: socket.socket, data: bytes, *options: Any) -> None:
        if type(sock) is not BlockingHttpTlsSocket:
            return await super().sendall(sock, data, *options)
        if options:
            raise ValueError("native HTTP TLS send flags unsupported")
        tls = cast(BlockingHttpTlsSocket, sock)
        view = memoryview(data)
        offset = 0
        async with _socket_timeout(self.sockets[sock]):
            await self._flush_tls(tls)
            while offset < len(view):
                try:
                    offset += tls._ssl.write(view[offset : offset + TLS_PLAINTEXT_MAX])
                except ssl.SSLWantReadError:
                    await self._flush_tls(tls)
                    await self._feed_tls(tls)
                    continue
                except ssl.SSLWantWriteError:
                    await self._flush_tls(tls)
                    continue
                # The accepted plaintext offset survives any number of waits
                # while the exact pending ciphertext suffix is flushed.
                await self._flush_tls(tls)


class NativeHttpStream:
    def __init__(self, io: NativeHttpIO, sock: socket.socket, *, graceful: bool = False) -> None:
        self.io = io
        self.sock = sock
        self.pending = b""
        self._graceful = graceful
        self._closing = False

    @property
    def transport(self) -> NativeHttpStream:
        return self

    async def read(self, size: int) -> bytes:
        return await self.io.recv(self.sock, size)

    def write(self, data: bytes) -> None:
        self.pending += data

    async def drain(self) -> None:
        await self.io.sendall(self.sock, self.pending)
        self.pending = b""

    def is_closing(self) -> bool:
        return self._closing or self.sock.fileno() < 0

    def close(self) -> None:
        if self._closing:
            return
        self._closing = True
        if self._graceful and type(self.sock) is BlockingHttpTlsSocket:
            try:
                self.sock._ssl.unwrap()
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError, OSError):
                pass
        else:
            self.abort()

    def abort(self) -> None:
        self._closing = True
        self.io.sockets.pop(self.sock, None)
        self.sock.close()

    async def wait_closed(self) -> None:
        try:
            if self._graceful and type(self.sock) is BlockingHttpTlsSocket and self.sock.fileno() >= 0:
                await self.io._flush_tls(self.sock)
        finally:
            self.abort()
