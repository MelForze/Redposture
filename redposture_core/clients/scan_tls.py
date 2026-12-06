"""Explicit Scan-only binary TLS policy; no global socket/SSL interception."""

from __future__ import annotations

import ssl
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from .http_tls import wrap_http_tls

_ENABLED: ContextVar[bool] = ContextVar("scan_binary_tls_record_framing", default=False)


def scan_tls_enabled() -> bool:
    return _ENABLED.get()


@contextmanager
def scan_tls_scope(args: Any, module: str) -> Iterator[None]:
    token = _ENABLED.set(module in {"zookeeper", "keeper"} and getattr(args, "_scan_target_count", None) is not None)
    try:
        yield
    finally:
        _ENABLED.reset(token)


def wrap_scan_tls(context: ssl.SSLContext, sock: Any, *, server_hostname: str) -> Any:
    if scan_tls_enabled():
        return wrap_http_tls(sock, context, server_hostname)
    return context.wrap_socket(sock, server_hostname=server_hostname)
