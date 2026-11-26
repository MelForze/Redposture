"""Scan server-returned MongoDB startup options on the selected SDK client."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from typing import Any

from ...clients.mongodb import MongoAuthError, normalize_mongodb_error
from ...scheduler import NestedSchedulerCancelled
from ...storage_discovery import DiscoveryCollector


def scan_server_options(collector: DiscoveryCollector, client: Any) -> str | None:
    """Run one read-only admin command; never reinterpret an error as values."""
    collector.declare_sources("returned_server_options")
    source = "mongodb.returned_server_options"
    manifest = collector.source_manifest
    assert manifest is not None
    if not collector.allowed():
        return None
    manifest.request(source, scope="selected_identity_admin_getCmdLineOpts")
    complete = denied = unsupported = False
    error_detail: str | None = None
    with collector.source_guard(manifest, source):
        try:
            import pymongo

            remaining = collector.deadline - time.monotonic()
            request_timeout = getattr(collector.ctx.args, "timeout", None)
            if isinstance(request_timeout, (int, float)) and request_timeout > 0:
                remaining = min(remaining, request_timeout)
            # A CSOT context overrides driver timeoutMS/socketTimeoutMS. Keep
            # any shorter budget already configured on the selected client.
            options = getattr(getattr(client, "client", None), "options", None)
            for configured in (
                getattr(options, "timeout", None),
                getattr(getattr(options, "pool_options", None), "socket_timeout", None),
            ):
                if isinstance(configured, (int, float)) and configured > 0:
                    remaining = min(remaining, configured)
            if remaining <= 0:
                raise TimeoutError("discover_time")
            # CSOT covers selection, checkout and response IO. A shorter
            # surrounding scope remains authoritative; no reconnect/retry here.
            with pymongo.timeout(remaining):
                values = client.run_command("admin", {"getCmdLineOpts": 1})
            if not collector.allowed():
                collector.partial(source, "discover_time")
            elif (
                not isinstance(values, Mapping)
                or values.get("ok") != 1
                or not isinstance(values.get("parsed"), Mapping)
                or not isinstance(values.get("argv"), list)
                or not all(isinstance(value, str) for value in values["argv"])
            ):
                collector.partial(source, "invalid_server_options_response")
            else:
                before = collector.partial_events
                location = {"source_kind": "server_options", "object": "admin.getCmdLineOpts"}
                collector.add(
                    "server.options.parsed", values["parsed"], charge=False, prefer_specific=True, location=location
                )
                previous_option: str | None = None
                for index, argument in enumerate(values["argv"]):
                    if not collector.allowed():
                        break
                    if argument.startswith("--"):
                        option, separator, inline_value = argument.partition("=")
                        previous_option = option.removeprefix("--") if not separator else None
                        if not separator:
                            continue
                        value, field_name = inline_value, option.removeprefix("--")
                    else:
                        value, field_name = argument, previous_option
                        previous_option = None
                    collector.add(
                        f"server.options.argv[{index}]",
                        value,
                        charge=False,
                        prefer_specific=True,
                        location=location,
                        field_name=field_name,
                    )
                complete = collector.partial_events == before
                if complete:
                    collector.mark_accessible_source()
                    manifest.read(source)
        except (KeyboardInterrupt, NestedSchedulerCancelled):
            collector.partial(source, "cancelled")
            raise
        except Exception as exc:
            error_detail = str(exc) or normalize_mongodb_error(exc)
            debug_emit = getattr(collector.ctx, "debug_emit", None)
            if bool(getattr(collector.ctx.args, "debug", False)) and callable(debug_emit):
                debug_emit("mongodb_server_options_error_detail=" + json.dumps(error_detail, ensure_ascii=False))
            code = getattr(exc, "code", None)
            # A typed non-auth server error outranks a misleading text footer.
            denied = code in {13, 18} if code is not None else isinstance(exc, MongoAuthError)
            unsupported = code in {59, 303}
            reason = normalize_mongodb_error(exc)
            if not denied and reason in {"authentication failed", "authorization denied"}:
                reason = "server_options_unavailable"
            collector.partial(
                source,
                "access_denied" if denied else "unsupported_command" if unsupported else reason,
            )
        finally:
            manifest.finish(source, complete=complete, denied=denied, unsupported=unsupported)
    return error_detail
