"""Preserve fractional Connect HTTP timeouts before its first metadata request.

Connect's synchronous constructors coerce timeouts to integers, even though
urllib3 accepts fractions. Keep the driver's TLS, proxy and pool setup, but
restore the exact timeout before either legacy or current initialization I/O.
"""

from __future__ import annotations

from collections.abc import Mapping
from inspect import signature
from math import ceil, isfinite
from typing import Any

from .clickhouse_http import _overlay, constructor_headers


def needs_precise_http_timeout(options: Mapping[str, Any]) -> bool:
    return any(
        isinstance(value, (float, int)) and isfinite(value) and value > 0 and value != int(value)
        for value in (options.get("connect_timeout"), options.get("send_receive_timeout"))
    )


def create_http_client_precise_timeouts(options: Mapping[str, Any]) -> Any:
    from clickhouse_connect.driver.httpclient import HttpClient
    from urllib3.util import Timeout

    # Both internal callers pass both limits explicitly. Do not silently turn
    # an absent SDK default into an unlimited (None) timeout.
    connect_timeout = options["connect_timeout"]
    read_timeout = options["send_receive_timeout"]
    operator_headers = dict(options.get("headers") or {})

    class PreciseTimeoutClient(HttpClient):
        def _exact_timeout(self) -> None:
            self.timeout = Timeout(connect=connect_timeout, read=read_timeout)

        def _init_common_settings(self, *args: Any, **kwargs: Any) -> Any:
            # Connect 1.x dispatches initialization through this hook before
            # issuing its first request, including backend-direct requests.
            self._exact_timeout()
            return super()._init_common_settings(*args, **kwargs)

        def _raw_request(
            self,
            data: Any,
            params: dict[str, str],
            headers: Mapping[str, str] | None = None,
            *args: Any,
            **kwargs: Any,
        ) -> Any:
            # Connect 0.8 has no initialization hook; its first metadata
            # command and every later request pass through _raw_request.
            self._exact_timeout()
            if operator_headers:
                merged = _overlay(self.headers, operator_headers)
                self.headers.clear()
                self.headers.update(merged)
                headers = _overlay(headers, operator_headers)
            request_headers = None if headers is None else dict(headers)
            return super()._raw_request(data, params, request_headers, *args, **kwargs)

    # Callers have already resolved factory-only options (interface, database,
    # credentials and ports). Ceil only lets the SDK construct its temporary
    # Timeout object; neither that object nor its rounded values reach I/O.
    kwargs = {key: value for key, value in options.items() if key not in {"headers", "secure"}}
    for key in ("connect_timeout", "send_receive_timeout"):
        value = kwargs.get(key)
        if isinstance(value, (float, int)) and isfinite(value) and value > 0:
            kwargs[key] = ceil(value)
    if operator_headers and "headers" in signature(HttpClient.__init__).parameters:
        kwargs["headers"] = constructor_headers(operator_headers)
    return PreciseTimeoutClient(**kwargs)
