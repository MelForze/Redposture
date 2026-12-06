"""Scope SDK TCP factories to scan's existing explicit proxy transport.

These synchronous SDKs do not call socket.create_connection. Redirect only
their TCP creation, preserving their own TLS, framing, timeouts and decisions.
No DNS substitution, direct fallback, or async proxy transport is introduced.
"""

from __future__ import annotations

import importlib
import inspect
import socket
import ssl
import threading
import weakref
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from typing import Any

from ..network_proxy import ProxyConfig, open_connection_via_proxy


def _mongo_factories(stack: ExitStack, proxy: ProxyConfig) -> None:
    patched = False
    closed = threading.Event()
    pool_types: set[Any] = set()

    class ScopedAddress(tuple[Any, ...]):
        # The original SDK raw factory unpacks this immediately before DNS/TCP.
        # Equality/hash remain ordinary tuple semantics for driver registries.
        def __iter__(self) -> Iterator[Any]:
            if closed.is_set():
                raise OSError("scan proxy scope closed")
            return super().__iter__()

        def __getitem__(self, key: Any) -> Any:
            if closed.is_set():
                raise OSError("scan proxy scope closed")
            return super().__getitem__(key)

    def bind_pool_init(original_init: Any) -> Any:
        def initialize(pool: Any, *args: Any, **kwargs: Any) -> None:
            if closed.is_set():
                raise OSError("scan proxy scope closed")
            original_init(pool, *args, **kwargs)
            pool.address = ScopedAddress(pool.address)

        return initialize

    for name in ("pymongo.pool_shared", "pymongo.synchronous.pool", "pymongo.pool"):
        try:
            module = importlib.import_module(name)
        except ImportError:
            continue
        pool_type = getattr(module, "Pool", None)
        if pool_type is not None and pool_type not in pool_types:
            original_init = pool_type.__init__
            stack.callback(setattr, pool_type, "__init__", original_init)
            pool_type.__init__ = bind_pool_init(original_init)
            pool_types.add(pool_type)
        original = getattr(module, "_create_connection", None)
        if not callable(original):
            continue

        def create(address: Any, options: Any) -> socket.socket:
            from pymongo import _csot

            if closed.is_set():
                raise OSError("scan proxy scope closed")
            remaining = _csot.remaining()
            if remaining is not None and remaining <= 0:
                raise TimeoutError("MongoDB connection timeout")
            timeout = options.connect_timeout if remaining is None else remaining
            sock = open_connection_via_proxy(proxy, address, timeout=timeout)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                if closed.is_set():
                    raise OSError("scan proxy scope closed")
                return sock
            except BaseException:
                sock.close()
                raise

        stack.callback(setattr, module, "_create_connection", original)
        setattr(module, "_create_connection", create)  # noqa: B010 - dynamically imported SDK hook
        patched = True
    if not patched or not pool_types:
        raise ValueError("scan cannot route this PyMongo version through --proxy; use proxychains4")
    stack.callback(closed.set)


def _clickhouse_factory(stack: ExitStack, proxy: ProxyConfig) -> None:
    from clickhouse_driver.connection import Connection

    original = Connection._create_socket
    original_init = Connection.__init__
    closed = threading.Event()

    def bind(connection: Any) -> None:
        reference = weakref.ref(connection)

        def bound(host: str, port: int) -> socket.socket:
            owner = reference()
            if owner is None:
                raise OSError("scan proxy connection owner closed")
            return create(owner, host, port)

        connection._create_socket = bound

    def create(connection: Any, host: str, port: int) -> socket.socket:
        if closed.is_set():
            raise OSError("scan proxy scope closed")
        if isinstance(connection, Connection):
            bind(connection)
        context = None
        if connection.secure_socket:
            options = dict(connection.ssl_options)
            options["cert_reqs"] = ssl.CERT_REQUIRED if connection.verify_cert else ssl.CERT_NONE
            context = connection._create_ssl_context(options)
        sock = open_connection_via_proxy(proxy, (host, port), timeout=connection.connect_timeout)
        try:
            if context is not None:
                sock = context.wrap_socket(sock, server_hostname=connection.server_hostname or host)
            if closed.is_set():
                raise OSError("scan proxy scope closed")
            return sock
        except BaseException:
            sock.close()
            raise

    def initialize(connection: Any, *args: Any, **kwargs: Any) -> None:
        if closed.is_set():
            raise OSError("scan proxy scope closed")
        original_init(connection, *args, **kwargs)
        bind(connection)

    stack.callback(setattr, Connection, "_create_socket", original)
    stack.callback(setattr, Connection, "__init__", original_init)
    stack.callback(closed.set)
    Connection._create_socket = create
    Connection.__init__ = initialize


def _clickhouse_http_factory(stack: ExitStack, proxy: ProxyConfig) -> None:
    # Connect's ProxyManager treats a socks URL as an HTTP hostname. Keep its
    # HTTP/TLS pools and parsing, but route TCP through the existing tunnel.
    from clickhouse_connect.driver import httpclient, httputil
    from urllib3 import exceptions as urllib_errors
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
    from urllib3.exceptions import ConnectTimeoutError, NewConnectionError

    original_pool = httpclient.get_pool_manager
    original_proxy_pool = httpclient.get_proxy_manager
    pool_signature = inspect.signature(original_pool)
    shared_http: Any = None
    shared_lock = threading.Lock()
    closed = threading.Event()

    def close_owned(manager: Any) -> None:
        closer = getattr(httputil, "_close_pool_manager", None)
        if callable(closer):
            closer(manager)
        else:
            manager.clear()
            registry = getattr(httputil, "all_managers", None)
            if registry is not None:
                registry.pop(manager, None)

    def connect(connection: Any) -> socket.socket:
        if closed.is_set():
            raise OSError("scan proxy scope closed")
        sock = None
        try:
            sock = open_connection_via_proxy(
                proxy,
                (connection._dns_host, connection.port),
                timeout=connection.timeout,
                source_address=connection.source_address,
            )
            for option in connection.socket_options or ():
                sock.setsockopt(*option)
            if closed.is_set():
                sock.close()
                raise OSError("scan proxy scope closed")
            return sock
        except socket.gaierror as error:
            if sock is not None:
                sock.close()
            name_error = getattr(urllib_errors, "NameResolutionError", None)
            if name_error is not None:
                raise name_error(connection.host, connection, error) from error
            raise NewConnectionError(connection, f"Proxy DNS lookup failed: {error}") from error
        except TimeoutError as error:
            if sock is not None:
                sock.close()
            raise ConnectTimeoutError(connection, f"Connection to {connection.host} timed out") from error
        except OSError as error:
            if sock is not None:
                sock.close()
            raise NewConnectionError(connection, f"Failed to establish a new connection: {error}") from error

    class TunnelHTTPConnection(HTTPConnection):
        def _new_conn(self) -> socket.socket:
            return connect(self)

    class TunnelHTTPSConnection(HTTPSConnection):
        def _new_conn(self) -> socket.socket:
            return connect(self)

    class TunnelHTTPPool(HTTPConnectionPool):
        ConnectionCls = TunnelHTTPConnection

    class TunnelHTTPSPool(HTTPSConnectionPool):
        ConnectionCls = TunnelHTTPSConnection

    def pool(*args: Any, **kwargs: Any) -> Any:
        if closed.is_set():
            raise OSError("scan proxy scope closed")
        if args:
            # Bind old positional SDK callers so only proxy options change.
            bound = pool_signature.bind_partial(*args, **kwargs)
            bound.arguments["http_proxy"] = None
            bound.arguments["https_proxy"] = None
            manager = original_pool(*bound.args, **bound.kwargs)
        else:
            options = dict(kwargs)
            options.pop("http_proxy", None)
            options.pop("https_proxy", None)
            manager = original_pool(**options)
        # Per-pool classes capture their proxy permanently. A cancelled daemon
        # worker cannot reconnect directly after the global SDK hooks restore.
        manager.pool_classes_by_scheme = {"http": TunnelHTTPPool, "https": TunnelHTTPSPool}
        if closed.is_set():
            close_owned(manager)
            raise OSError("scan proxy scope closed")
        return manager

    def proxy_pool(host: Any, http_proxy: Any) -> Any:
        nonlocal shared_http
        with shared_lock:
            if closed.is_set():
                raise OSError("scan proxy scope closed")
            if shared_http is None:
                # One bounded plaintext pool for this command, rather than a
                # retained ProxyManager for every scanned hostname.
                shared_http = pool(num_pools=4, maxsize=4)
                stack.callback(close_owned, shared_http)
                if closed.is_set():
                    close_owned(shared_http)
                    raise OSError("scan proxy scope closed")
            return shared_http

    stack.callback(setattr, httpclient, "get_pool_manager", original_pool)
    stack.callback(setattr, httpclient, "get_proxy_manager", original_proxy_pool)
    stack.callback(closed.set)
    httpclient.get_pool_manager = pool
    httpclient.get_proxy_manager = proxy_pool


@contextmanager
def scan_driver_proxy_context(modules: tuple[str, ...], proxy: ProxyConfig | None) -> Iterator[None]:
    # One scan owns its schedulers and closes clients before leaving this scope.
    # proxychains4 needs no SDK hooks: it intercepts connect in the OS layer.
    with ExitStack() as stack:
        if proxy is not None:
            if "mongodb" in modules:
                _mongo_factories(stack, proxy)
            if "clickhouse" in modules:
                _clickhouse_factory(stack, proxy)
                _clickhouse_http_factory(stack, proxy)
        yield
