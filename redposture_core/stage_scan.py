"""Discovery-only cross-product inventory with bounded work and disk deduplication."""

from __future__ import annotations

import copy
import importlib
import json
import math
import os
import sqlite3
import sys
import tempfile
import threading
from collections import deque
from collections.abc import Generator, Iterator
from contextlib import closing, nullcontext
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from .cli_modules.inventory import PRODUCT_LABELS
from .clients.foreign_protocol import completed_foreign_protocol
from .clients.http_session import HttpSessionPool
from .clients.scan_api_async import API_MODULES, ApiSyncContinuation, NativeApiHttp, inspect_native_api
from .console import Console
from .detect_diagnostics import UNAVAILABLE_REASONS, HttpDetectionDiagnostics, failure_kind
from .detect_fallback import DetectFailureSnapshot, DetectFallback
from .http_headers import http_auth_header_context
from .inventory_output import render_field, render_marker
from .module_registry import AUDIT_MODULE_NAMES
from .progress import make_command_progress, suspend_active_progress_for_output
from .rendering import sanitize_report_payload
from .scan_trace import ScanTraceCollector, scan_span
from .scheduler import BoundedScheduler
from .stage_runtime import AuditCommandRunner, is_pre_detect_operational_failure
from .stage_spray import (
    _DISPLAY_NAMES,
    _config,
    _job_targets,
    _module_runtime_args,
    _readonly_keeper_detection,
    _record_version,
)
from .target_identity import ConfirmedTargetClaims, confirmed_target_key
from .targeting import TargetParsePolicy, stream_scan_target_specs

SCAN_MODULES = (*AUDIT_MODULE_NAMES, *PRODUCT_LABELS, "vmware", "wazuh")
# Additional API modules have no staged port plan. Keep their public API ports explicit.
_API_PORTS = {
    "zabbix": (80, 443),
    "veeam": (9419,),
    "ksc": (13299,),
    "awx": (80, 443),
    "splunk": (8089,),
    "graylog": (9000,),
    "netbox": (80, 443),
    "fleetdm": (8080, 443),
    "vmware": (443,),
    "wazuh": (55000, 443),
}
_SCAN_DISPLAY_NAMES = {
    **_DISPLAY_NAMES,
    **PRODUCT_LABELS,
    "airflow": "Apache Airflow",
    "kafka": "Kafka Broker",
    "kibana": "Kibana",
    "consul": "Consul",
    "harbor": "Harbor",
    "nexus": "Nexus Repository",
    "keycloak": "Keycloak",
}


def selected_modules(raw: str) -> tuple[str, ...]:
    if raw.strip().lower() == "all":
        return SCAN_MODULES
    names = tuple(dict.fromkeys(item.strip().lower() for item in raw.split(",") if item.strip()))
    if not names or any(name not in SCAN_MODULES for name in names):
        raise ValueError("--module must be all or a comma-separated subset of: " + ", ".join(SCAN_MODULES))
    return names


def _stage_spec(module: str, ns: Any) -> Any:
    stage = importlib.import_module(f"redposture_core.modules.{module.replace('-', '_')}.stage")
    spec = getattr(stage, f"build_{module.replace('-', '_')}_spec")(ns)
    if module == "keeper":
        # Discovery's synchronous Keeper hook intentionally omits probe_ddl_access.
        # Bind a native counterpart from only the implementation fingerprint steps;
        # never reuse Keeper's normal async factory, which probes DDL permissions.
        spec = replace(spec, detect=lambda ctx: _readonly_keeper_detection(ctx, ns))
        from .audit_models import AuditRecord
        from .clients import zookeeper as native_client
        from .clients.async_retained_socket import with_native_detection
        from .detection_io import DetectCall
        from .modules.keeper.stage import _build_keeper_lifecycle_options
        from .modules.zookeeper import actions as protocol_actions
        from .modules.zookeeper import engine

        options = _build_keeper_lifecycle_options(ns)

        def readonly_steps(ctx: Any) -> Any:
            payload = engine.enforce_expected_implementation(
                (yield DetectCall(engine.detect_zookeeper_implementation, (ctx, options), {})),
                expected_is_keeper=True,
            )
            payload.update(module="keeper", service="keeper")
            return AuditRecord.from_mapping(payload, module="keeper", service="keeper")

        spec = with_native_detection(
            spec,
            readonly_steps,
            {
                **protocol_actions._ASYNC_RETAINED_STEPS,
                **engine._ASYNC_RETAINED_STEPS,
                **native_client._ASYNC_RETAINED_STEPS,
            },
        )
    return spec


def _stage_probe_result_inner(
    module: str, host: str, port: int, target: Any, runner: Any, outcome: Any
) -> dict[str, Any]:
    record = outcome.record
    confirmed = runner._is_detected(record)
    status = "identified" if confirmed else "not_detected"
    if not confirmed and (
        is_pre_detect_operational_failure(record)
        or record.status in {"probable", "unknown", "unverified", "connection_failed"}
        or record.status.endswith("_unconfirmed")
    ):
        status = "unverified"
    error = record.extra.get("error") or next(
        (trace.error for trace in record.stages if trace.result == "error" and trace.error), None
    )
    diagnostics = record.extra.get("detection_diagnostics")
    # Airflow's continuation already retained both generations' errors. Keep
    # their concrete causes instead of replacing them with "phase failed".
    detection = record.extra.get("detection")
    if not confirmed and isinstance(detection, dict):
        evidence = HttpDetectionDiagnostics()
        for generation in ("v2", "v1"):
            cause = detection.get(f"{generation}_transport_error")
            http_status = detection.get(f"{generation}_version_status")
            if cause or isinstance(http_status, int):
                evidence.observe(
                    str(record.extra.get("api_endpoint") or "") + f"/api/{generation}/version",
                    SimpleNamespace(status=http_status or 0, error=cause),
                )
        if evidence.attempts:
            diagnostics = evidence.payload()
    if not confirmed and isinstance(diagnostics, dict):
        causes = [item["error"] for item in diagnostics.get("last_attempts", []) if item.get("error")]
        if causes:
            error = "; ".join(dict.fromkeys(causes))
    if (
        not confirmed
        and isinstance(error, str)
        and any(
            text in error.lower().replace("_", " ")
            for text in ("unexpected eof", "eof occurred in violation of protocol", "broken pipe")
        )
    ):
        status = "unverified"
    next_surface = getattr(runner, "_additional_surface_target", None)
    followup = next_surface(record, target, port) if confirmed and callable(next_surface) else None
    return {
        "status": status,
        "product": record.extra.get("ui_product") or record.service or module,
        "version": _record_version(record),
        "auth_required": record.auth_required,
        "surface": record.extra.get("surface"),
        "probe_status": record.status,
        **({"error": error} if isinstance(error, str) and error else {}),
        **({"diagnostics": diagnostics} if not confirmed and isinstance(diagnostics, dict) else {}),
        **(
            {"debug_detect_retry_evidence": record.extra["detect_retry_evidence"]}
            if getattr(getattr(runner, "args", None), "debug", False) and "detect_retry_evidence" in record.extra
            else {}
        ),
        **(
            {
                key: record.extra[key]
                for key in ("detection_protocol_evidence", "detection_protocol_evidence_count")
                if key in record.extra
            }
            if not confirmed
            else {}
        ),
        "_identity": confirmed_target_key(record, target, outcome.lifecycle_state),
        **({"_followup_target": followup} if followup is not None else {}),
    }


def _stage_probe_result(module: str, host: str, port: int, target: Any, runner: Any, outcome: Any) -> dict[str, Any]:
    with scan_span("inspector_parse"):
        return _stage_probe_result_inner(module, host, port, target, runner, outcome)


def _stage_probe(module: str, ns: Any, host: str, port: int, target: Any, logger: Any) -> dict[str, Any]:
    spec = _stage_spec(module, ns)
    runner = AuditCommandRunner(args=ns, spec=spec, logger=logger, emit_line=lambda _line: None)
    if getattr(ns, "_scan_cancelled", None) is not None:
        runner._audit_cancelled = ns._scan_cancelled
    failure_seed = getattr(ns, "_detect_fallback_seed", None)

    def detect() -> Any:
        if isinstance(failure_seed, DetectFallback):
            return runner._run_detect_with_state(host, port, target, None, failure_seed=failure_seed)
        return runner._run_detect_with_state(host, port, target, None)

    try:
        if module == "mongodb" and getattr(ns, "_proxy_config", None) is not None:
            from .clients.mongodb import scan_client_factory
            from .clients.scan_mongodb_wire import ScanMongoFactory

            factory = ScanMongoFactory(ns._proxy_config)
            with scan_client_factory(factory):
                outcome = detect()
            if factory.needs_sdk or not runner._is_detected(outcome.record):
                wire_outcome = outcome
                runner._close_all_lifecycle_states()
                outcome = detect()
                discarded_proof = DetectFailureSnapshot.from_record(wire_outcome.record)
                if runner._is_detected(wire_outcome.record) and not runner._is_detected(outcome.record):
                    # Monitoring can still require more proxy tunnels than
                    # available. An SDK failure cannot erase a complete hello
                    # identity already confirmed by the ordinary decision tree.
                    discarded_proof = DetectFailureSnapshot.from_record(outcome.record)
                    outcome = wire_outcome
                if discarded_proof is not None:
                    # Preserve both alternatives only after the existing
                    # identity/retry decisions. The selected record already
                    # owns its own proof, so merge the other attempt once.
                    outcome = replace(outcome, record=discarded_proof.attach(outcome.record))
        else:
            outcome = detect()
        return _stage_probe_result(module, host, port, target, runner, outcome)
    finally:
        with scan_span("cleanup"):
            runner._close_all_lifecycle_states()


async def _async_stage_probe_inner(job: tuple[str, Any, str, int, Any], logger: Any) -> Any:
    module, base_ns, host, port, target = job
    ns = copy.copy(base_ns)
    runner = None
    try:
        if module in API_MODULES:
            return await _async_api_probe(module, ns, host, port, target)
        reuse = getattr(ns, "_scan_http_reuse", None)
        if reuse is not None:
            await reuse.invalidate((host, port))
        runner = AuditCommandRunner(
            args=ns,
            spec=_stage_spec(module, ns),
            logger=logger,
            emit_line=lambda _line: None,
        )
        if getattr(ns, "_scan_cancelled", None) is not None:
            runner._audit_cancelled = ns._scan_cancelled
        outcome = await runner._run_async_detect_with_state(host, port, target, None)
        if outcome is None or isinstance(outcome, DetectFallback):
            return outcome
        return _stage_probe_result(module, host, port, target, runner, outcome)
    except Exception as error:
        # Preserve the individual operational row rather than aborting the scan.
        return {
            "module": module,
            "host": host,
            "port": port,
            "target": target.normalized_key or target.raw or host,
            "status": "unverified",
            "product": None,
            "version": None,
            "auth_required": None,
            "error": type(error).__name__,
            **({"exception_message": str(error)} if failure_kind(str(error)) in UNAVAILABLE_REASONS else {}),
        }
    finally:
        if runner is not None:
            with scan_span("cleanup"):
                runner._close_all_lifecycle_states()


class _IdentityHTTP:
    """Keep bounded transport diagnostics without response bodies or credentials."""

    def __init__(self, pool: Any) -> None:
        self.pool = pool
        self.errors: deque[str] = deque(maxlen=4)
        self.requests = 0
        self.all_negative = True
        self.all_protocol_mismatch = True
        self.diagnostics = HttpDetectionDiagnostics()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.pool, name)

    def request_once(self, method: str, url: str, **kwargs: Any) -> Any:
        response = self.pool.request_once(method, url, **kwargs)
        self.diagnostics.observe(url, response)
        self.requests += 1
        error = str(getattr(response, "error", None) or "").lower()
        foreign = completed_foreign_protocol(response) is not None
        mismatch = foreign or "wrong_version_number" in error or "wrong version number" in error
        self.all_protocol_mismatch &= mismatch
        application_error = False
        if not error and 200 <= response.status < 300:
            body = response.body.lstrip()
            if body.startswith(b"{"):
                try:
                    document = json.loads(body)
                except (ValueError, UnicodeError, RecursionError):
                    pass
                else:
                    application_error = isinstance(document, dict) and any(
                        document.get(key) for key in ("error", "errors", "PxgError", "faultcode")
                    )
            elif body.startswith(b"<"):
                application_error = b":Fault" in body or b"<Fault" in body
        # A completed fingerprint mismatch differs from a blocked, redirected,
        # truncated or failed probe. Never use an HTTP-to-HTTPS error page (400)
        # to overrule a failed attempt at the actual TLS endpoint.
        negative = foreign or (
            not error
            and not application_error
            and not getattr(response, "truncated", False)
            and not getattr(response, "redirected", False)
            and (200 <= response.status < 300 or response.status in (404, 405, 410))
        )
        self.all_negative &= negative
        if not negative:
            reason = (
                "tls_client_certificate_required"
                if "certificate_required" in error or "certificate required" in error
                else "tls_verification_failed"
                if "certificate_verify_failed" in error or "certificate verify failed" in error
                else "protocol_mismatch"
                if mismatch
                else "connection_timeout"
                if "timed out" in error or "timeout" in error
                else "connection_refused"
                if "refused" in error
                else "proxy_authentication_required"
                if response.status == 407
                else "response_truncated"
                if getattr(response, "truncated", False)
                else "application_error"
                if application_error
                else "redirected_identity_unconfirmed"
                if getattr(response, "redirected", False)
                else f"http_status_{response.status}"
                if response.status
                else "transport_error"
            )
            parsed = urlsplit(url)
            self.errors.append(f"{parsed.scheme}:{parsed.path}:{reason}")
        return response

    def verdict(self) -> str:
        if self.requests and self.all_negative:
            return "not_detected"
        if self.requests and self.all_protocol_mismatch:
            return "protocol_mismatch"
        return "unverified"


def _api_inspector_once(module: str, pool: Any, base: str) -> dict[str, Any]:
    if module == "vmware":
        from .vmware_live import _probe, _soap

        class IdentityClient:
            def __init__(self) -> None:
                self.base = base

            def soap(self, method: str, content: str) -> Any:
                return pool.request_once(
                    "POST",
                    base + "/sdk",
                    headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"urn:vim25/6.0"'},
                    body=_soap(method, content),
                    response_size_cap=65536,
                )

        rows, _, _ = _probe(IdentityClient(), "vsphere")  # type: ignore[arg-type]
        return {
            "status": "identified" if rows else "unverified",
            "product": rows[0].product if rows else module,
            "version": rows[0].version if rows else None,
            "auth_required": None,
        }
    if module == "wazuh":
        from .wazuh_dashboard import read_dashboard
        from .wazuh_live import _manager

        row = _manager(base, pool, None, None)
        if row["status"] != "identified":
            row = read_dashboard(base, pool, None, None)
    else:
        adapter = importlib.import_module(f"redposture_core.inventory_adapters.{module}")
        row = adapter.inspect(base, pool, token=None)
    return {
        "status": row["status"],
        "product": row.get("product", module),
        "version": row.get("product_version"),
        "auth_required": row.get("auth_required"),
        "surface": row.get("surface"),
    }


def _api_probe_once(module: str, pool: Any, base: str) -> dict[str, Any]:
    row = _api_inspector_once(module, pool, base)
    if row["status"] == "identified" and http_auth_header_context().custom_header_names:
        # Programmatic fixed headers represent a separate access context. The
        # ordinary CLI clears these; neither path invents anonymous access.
        row.update(auth_required=None, auth_source="custom_headers")
    return row


def _api_bases(ns: Any, host: str, port: int, target: Any) -> tuple[str, ...]:
    preferred = "https" if port in (443, 9419, 13299, 55000, 8089) else "http"
    tls = getattr(ns, "tls", None)
    schemes = (
        (target.scheme,)
        if target.scheme
        else (("https" if tls else "http"),)
        if tls is not None
        else (preferred, "http" if preferred == "https" else "https")
    )
    authority = f"[{host}]" if ":" in host else host
    return tuple(f"{scheme}://{authority}:{port}{target.path.rstrip('/')}" for scheme in schemes)


def _api_pool(ns: Any) -> HttpSessionPool:
    ca_file = getattr(ns, "tls_ca", None) or getattr(ns, "ca_file", None)
    return HttpSessionPool(
        timeout=ns.timeout,
        retries=ns.retries,
        proxy=ns._proxy_config,
        insecure=not bool(ca_file or getattr(ns, "secure", False)),
        ca_file=ca_file,
        cert_file=getattr(ns, "tls_cert", None) or getattr(ns, "cert_file", None),
        key_file=getattr(ns, "tls_key", None) or getattr(ns, "key_file", None),
    )


def _inspect_api_bases(module: str, bases: tuple[str, ...], pool: Any) -> dict[str, Any]:
    # The same decision tree is used by sync and native readers. CPU-only
    # continuations restart this function against an exact response transcript.
    row: dict[str, Any] = {"status": "unverified", "error": "identity_not_confirmed"}
    errors: list[str] = []
    verdicts: list[str] = []
    diagnostics = HttpDetectionDiagnostics()
    for base in bases:
        http = _IdentityHTTP(pool)
        try:
            row = _api_probe_once(module, http, base)
        except Exception as error:
            errors.append(f"{urlsplit(base).scheme}:{type(error).__name__}")
            errors.extend(http.errors)
            verdicts.append("unverified")
            continue
        finally:
            diagnostics.merge(http.diagnostics)
        if row["status"] == "identified":
            return row
        verdicts.append(http.verdict())
        errors.extend(http.errors)
    if verdicts and all(v == "not_detected" for v in verdicts):
        return {**row, "status": "not_detected", "error": "identity_not_matched"}
    return {**row, "error": "; ".join(errors) or "identity_not_confirmed", "diagnostics": diagnostics.payload()}


def _api_probe(
    module: str, ns: Any, host: str, port: int, target: Any, *, continuation: ApiSyncContinuation | None = None
) -> dict[str, Any]:
    try:
        with closing(_api_pool(ns)) as pool:
            if continuation is not None:
                return continuation.finish(pool, cancel_event=getattr(ns, "_scan_cancelled", None))
            return _inspect_api_bases(module, _api_bases(ns, host, port, target), pool)
    finally:
        if continuation is not None:
            continuation.close()
            registry = getattr(ns, "_scan_continuations", None)
            if registry is not None:
                registry.discard(continuation)


class _ScanContinuations:
    """Own only bounded in-flight native handoffs, including cancelled queues."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: set[ApiSyncContinuation] = set()
        self._closed = False

    def add(self, value: ApiSyncContinuation) -> None:
        with self._lock:
            if self._closed:
                value.close()
            else:
                self._pending.add(value)

    def discard(self, value: ApiSyncContinuation) -> None:
        with self._lock:
            self._pending.discard(value)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            pending, self._pending = self._pending, set()
        for value in pending:
            value.close()


async def _async_api_probe(module: str, ns: Any, host: str, port: int, target: Any) -> Any:
    from .async_detection import async_detection_allowed
    from .clients.async_http_detect import AsyncHttpFallback
    from .clients.scan_http_sessions import SessionReuseUnavailable

    if not async_detection_allowed(ns):
        return None
    bases = _api_bases(ns, host, port, target)
    try:
        with closing(_api_pool(ns)) as config_pool:
            context = config_pool._target_context() if any(base.startswith("https:") for base in bases) else None
    except (OSError, ValueError, TypeError, AttributeError):
        # A plain-HTTP positive never needed the alternative TLS context in
        # the original sweep. Decline native before I/O rather than losing it
        # to eager CA/certificate setup. The original reader retains every TLS
        # option and reports the actual failure if HTTPS is reached.
        return None
    reuse = getattr(ns, "_scan_http_reuse", None)
    lease = None
    try:
        if reuse is not None:
            lease = await reuse.acquire(bases, ns, context)
            http = lease.client
        else:
            http = NativeApiHttp(args=ns, timeout=ns.timeout, ssl_context=context)
    except (AsyncHttpFallback, SessionReuseUnavailable):
        return None
    reusable = False
    try:
        value = await inspect_native_api(
            module, bases[0], lambda pool: _inspect_api_bases(module, bases, pool), http, allowed_bases=bases
        )
        if isinstance(value, ApiSyncContinuation):
            registry = getattr(ns, "_scan_continuations", None)
            if registry is not None:
                registry.add(value)
        else:
            reusable = True
        return value
    finally:
        with scan_span("cleanup"):
            if lease is not None:
                await lease.release(reusable=reusable)
            else:
                await http.close()


@dataclass(frozen=True)
class _TraceFallback:
    number: int
    fallback: DetectFallback | None = None


async def _async_stage_probe(job: tuple[str, Any, str, int, Any], logger: Any) -> Any:
    collector = getattr(job[1], "_scan_trace", None)
    if collector is None:
        return await _async_stage_probe_inner(job, logger)
    with collector.job(job[0]) as number:
        value = await _async_stage_probe_inner(job, logger)
        if isinstance(value, dict):
            value["debug_probe_trace"] = [number]
        elif isinstance(value, ApiSyncContinuation):
            value._scan_trace_number = number
        elif value is None:
            return _TraceFallback(number)
        elif isinstance(value, DetectFallback):
            return _TraceFallback(number, value)
        return value


def _probe_inner(job: tuple[str, Any, str, int, Any], logger: Any) -> dict[str, Any]:
    module, ns, host, port, target = job
    ns = copy.copy(ns)
    row: dict[str, Any] = {
        "module": module,
        "host": host,
        "port": port,
        "target": target.normalized_key or target.raw or host,
    }
    try:
        cancelled = getattr(ns, "_scan_cancelled", None)
        if cancelled is not None and cancelled.is_set():
            row.update(status="unverified", product=None, version=None, auth_required=None, error="cancelled")
        elif module in AUDIT_MODULE_NAMES:
            row.update(_stage_probe(module, ns, host, port, target, logger))
        else:
            row.update(_api_probe(module, ns, host, port, target))
    except Exception as error:
        row.update(status="unverified", product=module, version=None, auth_required=None, error=type(error).__name__)
        if failure_kind(str(error)) in UNAVAILABLE_REASONS:
            row["exception_message"] = str(error)
    return _normalize_probe_row(row)


def _probe(job: tuple[str, Any, str, int, Any], logger: Any) -> dict[str, Any]:
    collector = getattr(job[1], "_scan_trace", None)
    if collector is None:
        return _probe_inner(job, logger)
    with collector.job(job[0]) as number:
        row = _probe_inner(job, logger)
        row["debug_probe_trace"] = [number]
        return row


_PAUSED_HTTP_MODULES = frozenset({"grafana", "qdrant", "airflow", "rabbitmq", "docker-registry", "harbor", "nexus"})


def _sync_http_pauses_allowed(ns: Any, workers: int) -> bool:
    from .async_detection import async_detection_allowed

    # A proxy can have one GLOBAL tunnel slot, shared by different origins.
    # Releasing multiple sleeping workers can overload it even though every
    # individual origin is serialized. Unknown capacity retains old pacing.
    return workers == 1 or async_detection_allowed(ns)


def _finish_probe_steps(
    job: Any, value: Any, logger: Any, *, enabled: bool = True
) -> Generator[float, None, dict[str, Any]]:
    """Resume known backend HTTP generators, preserving native handoff policy."""
    module, ns, host, port, target = job
    if (
        not enabled
        or value is not None
        and not isinstance(value, _TraceFallback)
        or module not in _PAUSED_HTTP_MODULES
        or _probe is not _DEFAULT_PROBE
        or _stage_probe is not _DEFAULT_STAGE_PROBE
        or _finish_native_probe is not _DEFAULT_FINISH_NATIVE_PROBE
        or AuditCommandRunner._run_detect_with_state is not _DEFAULT_SYNC_DETECT
    ):
        return _finish_native_probe(job, value, logger)
    args = copy.copy(ns)
    try:
        spec = _stage_spec(module, args)
    except Exception:
        # Leave setup failures to the original per-target isolation path.
        return _finish_native_probe(job, value, logger)
    if getattr(spec, "detect_paused", None) is None or spec.detect is not spec.async_detect_sync_hook:
        return _finish_native_probe(job, value, logger)
    cancelled = getattr(args, "_scan_cancelled", None)
    if cancelled is not None and cancelled.is_set():
        return _probe(job, logger)
    runner = AuditCommandRunner(args=args, spec=spec, logger=logger, emit_line=lambda _line: None)
    if cancelled is not None:
        runner._audit_cancelled = cancelled
    row: dict[str, Any] = {
        "module": module,
        "host": host,
        "port": port,
        "target": target.normalized_key or target.raw or host,
    }
    collector = getattr(args, "_scan_trace", None)
    with collector.job(module) if collector is not None else nullcontext() as number:
        try:
            handoff = getattr(args, "_scan_audit_handoff", None)
            scope = (
                handoff.scope((host, port), mount=getattr(target, "path", "")) if handoff is not None else nullcontext()
            )
            with scope:
                outcome = yield from runner._run_detect_with_state_steps(host, port, target, None, cooperative=True)
                row.update(_stage_probe_result(module, host, port, target, runner, outcome))
        except Exception as error:
            row.update(status="unverified", product=None, version=None, auth_required=None, error=type(error).__name__)
            if failure_kind(str(error)) in UNAVAILABLE_REASONS:
                row["exception_message"] = str(error)
        finally:
            with scan_span("cleanup"):
                runner._close_all_lifecycle_states()
        if collector is not None:
            row["debug_probe_trace"] = [number]
            if isinstance(value, _TraceFallback):
                row["debug_probe_trace"].insert(0, value.number)
                row["debug_native_fallback"] = "original_reader_required"
    return _normalize_probe_row(row)


def _normalize_probe_row(row: dict[str, Any]) -> dict[str, Any]:
    if row["status"] == "unverified":
        diagnostics = row.get("diagnostics")
        if isinstance(diagnostics, dict) and diagnostics.get("foreign_protocol_only") is True:
            row.update(
                status="not_detected", reason_kind="protocol_mismatch", product=None, version=None, auth_required=None
            )
            return row
        if isinstance(diagnostics, dict) and diagnostics.get("foreign_protocol_seen") is True:
            # One request-bound mismatch cannot overrule another scheme's
            # timeout, access gate or opaque read. Keep this explicit in JSON
            # even if the bounded list no longer contains the foreign attempt.
            row.update(reason_kind="mixed_protocol_evidence", product=None, version=None, auth_required=None)
            return row
        attempts = diagnostics.get("last_attempts", []) if isinstance(diagnostics, dict) else []
        kinds = {item["category"] for item in attempts if item.get("category")}
        reason = failure_kind(str(row.get("exception_message") or row.get("error") or ""))
        if isinstance(diagnostics, dict) and diagnostics.get("attempts"):
            unavailable = diagnostics.get("all_unavailable") is True
        else:
            unavailable = reason in UNAVAILABLE_REASONS
        row["reason_kind"] = (
            next(iter(kinds)) if len(kinds) == 1 else "transport_failure" if kinds and unavailable else reason
        )
        if unavailable:
            row["status"] = "unavailable"
    if row["status"] != "identified":
        row.update(product=None, version=None, auth_required=None)
    return row


def _finish_native_probe(
    job: tuple[str, Any, str, int, Any],
    native_row: dict[str, Any] | ApiSyncContinuation | _TraceFallback | DetectFallback | None,
    logger: Any,
) -> dict[str, Any]:
    carry = native_row.fallback if isinstance(native_row, _TraceFallback) else native_row
    if isinstance(carry, DetectFallback) and carry.matches(job[0], job[2], job[3], job[4]):
        # This namespace belongs only to the same explicit job continuation.
        # Shared module args must not acquire another target's failure proof.
        args = copy.copy(job[1])
        args._detect_fallback_seed = carry
        job = (job[0], args, job[2], job[3], job[4])
    audit_handoff = getattr(job[1], "_scan_audit_handoff", None)
    if audit_handoff is not None and not isinstance(native_row, dict):
        audit_handoff.invalidate((job[2], job[3]))
    if isinstance(native_row, _TraceFallback):
        fallback_row = _probe(job, logger)
        fallback_row["debug_probe_trace"] = [native_row.number, *fallback_row.get("debug_probe_trace", [])]
        fallback_row["debug_native_fallback"] = "original_reader_required"
        return fallback_row
    if native_row is None or isinstance(native_row, DetectFallback):
        # AsyncHttpFallback, unsupported protocol semantics, or native retry
        # exhaustion retains the exact original synchronous detector.
        return _probe(job, logger)
    module, _, host, port, target = job
    row: dict[str, Any] = {
        "module": module,
        "host": host,
        "port": port,
        "target": target.normalized_key or target.raw or host,
    }
    if isinstance(native_row, ApiSyncContinuation):
        try:
            cancelled = getattr(job[1], "_scan_cancelled", None)
            if cancelled is not None and cancelled.is_set():
                native_row.close()
                registry = getattr(job[1], "_scan_continuations", None)
                if registry is not None:
                    registry.discard(native_row)
                return _normalize_probe_row({**row, "status": "unverified", "error": "cancelled"})
            collector = getattr(job[1], "_scan_trace", None)
            with collector.job(module) if collector is not None else nullcontext() as number:
                row.update(_api_probe(module, job[1], host, port, target, continuation=native_row))
                if collector is not None:
                    row["debug_probe_trace"] = [
                        item for item in (native_row._scan_trace_number, number) if isinstance(item, int)
                    ]
                    row["debug_native_fallback"] = native_row.reason
        except Exception as error:
            row.update(status="unverified", error=str(error), product=None, version=None, auth_required=None)
    else:
        row.update(native_row)
    with scan_span("inspector_parse"):
        return _normalize_probe_row(row)


def _followup_jobs(job: Any, row: dict[str, Any]) -> tuple[Any, ...]:
    target = row.get("_followup_target")
    if target is None:
        return ()
    module, ns, host, port, _ = job
    cancelled = getattr(ns, "_scan_cancelled", None)
    if cancelled is not None and cancelled.is_set():
        return ()
    return ((module, ns, host, port, target),)


def _cancel_before_close(results: Any, event: threading.Event) -> Generator[Any, None, None]:
    complete = False
    try:
        # A `yield from` would forward GeneratorExit to the scheduler before
        # this finally block gets a chance to publish cancellation.
        for item in results:  # noqa: UP028 - publish cancellation before forwarding close
            yield item
        complete = True
    finally:
        if not complete:
            # Signal running detect hooks before the scheduler detaches workers
            # and before SDK proxy factories are restored by the outer scope.
            event.set()
        close = getattr(results, "close", None)
        if close is not None:
            close()


def _module_results(
    module: str,
    ns: Any,
    plan: Any,
    database: sqlite3.Connection,
    logger: Any,
    workers: int,
    console: Console,
):
    target_count = getattr(
        ns, "_scan_target_count", getattr(getattr(ns, "_spray_target_plan", None), "target_count", 0)
    )
    eligible, reason = _native_detection_eligibility(module, ns, target_count)
    if module in API_MODULES:
        # Eligible API jobs enter through _scan_results' common OriginGate.
        # Re-evaluating a changing guard here must never revive an ungated
        # native path after the caller selected the synchronous fallback.
        eligible, reason = False, "api_requires_origin_gated_scheduler"
    if eligible:
        from .async_detection import AsyncDetectScheduler, automatic_detect_concurrency

        detect_workers = automatic_detect_concurrency(target_count, deep_workers=workers)
        if detect_workers > 0:
            console.debug(
                f"scan native detection enabled module={module} detect_workers={detect_workers} sync_workers={workers}"
            )
            async_scheduler = AsyncDetectScheduler[Any, dict[str, Any] | None, dict[str, Any]](
                detect_workers=detect_workers, deep_workers=workers
            )
            return async_scheduler.iter_completed(
                _jobs(module, ns, plan, database),
                lambda job: _async_stage_probe(job, logger),
                lambda job, value: _finish_native_probe(job, value, logger),
                inline_finish=lambda _job, value: isinstance(value, dict),
                children=_followup_jobs,
            )
        reason = "no_available_detect_slots"
    if getattr(ns, "debug", False):
        console.debug(f"scan native detection disabled module={module} reason={reason}")
    sync_scheduler = BoundedScheduler[Any, Any](max_workers=workers)
    return sync_scheduler.iter_expanding(
        _jobs(module, ns, plan, database), lambda job: _probe(job, logger), _followup_jobs
    )


def _mixed_jobs(
    modules: tuple[str, ...],
    namespaces: dict[str, Any],
    plan: Any,
    database: sqlite3.Connection,
    windows: dict[str, int] | None = None,
) -> Iterator[Any]:
    # Bounded target windows expose different origins before rotating modules;
    # one-job RR would otherwise send all products to the first target at once.
    sources = deque((module, _jobs(module, namespaces[module], plan, database)) for module in modules)
    try:
        while sources:
            module, source = sources[0]
            for _ in range((windows or {}).get(module, 1)):
                try:
                    job = next(source)
                except StopIteration:
                    sources.popleft()
                    break
                yield job
            else:
                sources.rotate(-1)
    finally:
        for _, source in sources:
            close = getattr(source, "close", None)
            if close is not None:
                close()


def _scan_results(
    modules: tuple[str, ...],
    namespaces: dict[str, Any],
    plan: Any,
    database: sqlite3.Connection,
    logger: Any,
    workers: int,
    console: Console,
):
    if len(modules) == 1:
        module = modules[0]
        ns = namespaces[module]
        count = getattr(ns, "_scan_target_count", 0)
        if module not in API_MODULES or not _native_detection_eligibility(module, ns, count)[0]:
            return _module_results(module, ns, plan, database, logger, workers, console)
        # Native API readers must also serialize distinct mount/scheme targets
        # on one physical endpoint. Use the same cooperative origin gate as
        # multi-product Scan rather than creating new parallel socket pressure.
    from .async_detection import AsyncDetectScheduler, automatic_detect_concurrency
    from .scan_admission import AsyncOriginAdmission, OriginGate

    counts = {
        module: getattr(
            namespaces[module],
            "_scan_target_count",
            getattr(getattr(namespaces[module], "_spray_target_plan", None), "target_count", 0),
        )
        for module in modules
    }
    modes = {module: _native_detection_eligibility(module, namespaces[module], counts[module]) for module in modules}
    native = {module for module, (eligible, _) in modes.items() if eligible}
    # Keep one shared startup FD budget, never multiply it by product count.
    count = max((counts[module] for module in native), default=0)
    limit = automatic_detect_concurrency(count, deep_workers=workers) if native else 0
    if not limit:
        native.clear()
    reuse = None
    audit_handoff = None
    from .async_detection import async_detection_allowed, fd_detect_budget

    audit_modules = {
        module
        for module in modules
        if module in _PAUSED_HTTP_MODULES
        and module not in native
        and getattr(namespaces[module], "_scan_audit_handoff_candidate", False)
        and async_detection_allowed(namespaces[module])
    }
    if len(modules) > 1 and (native & API_MODULES or audit_modules):
        from .scan_http_reuse import ScanHttpReuse

        budget = fd_detect_budget(workers)
        # Reserve only spare descriptors after the unchanged fixed detect
        # limit. On an FD-bound startup there is no idle cache allowance.
        idle_fds = workers if budget is None else min(workers, max(0, 2 * (budget - limit)))
        # Both owners share this ONE allowance; no double reservation and no
        # change to the selected fixed native/network concurrency.
        native_idle = idle_fds if native & API_MODULES else 0
        audit_idle = idle_fds if audit_modules and not native_idle else 0
        if native_idle and audit_modules:
            audit_idle = native_idle // 2
            native_idle -= audit_idle
        if native_idle:
            reuse = ScanHttpReuse(
                args=namespaces[next(iter(native & API_MODULES))], workers=workers, idle_fd_allowance=native_idle
            )
            for ns in namespaces.values():
                ns._scan_http_reuse = reuse
        if audit_idle:
            from .clients.scan_audit_handoff import ScanAuditHandoff

            audit_handoff = ScanAuditHandoff(
                args=namespaces[next(iter(audit_modules))], workers=workers, idle_fd_allowance=audit_idle
            )
            for ns in namespaces.values():
                ns._scan_audit_handoff = audit_handoff
    for module, (eligible, reason) in modes.items():
        if module in native:
            console.debug(
                f"scan native detection enabled module={module} detect_workers={limit} sync_workers={workers} shared_queue=True"
            )
        else:
            if eligible:
                reason = "no_available_detect_slots"
            console.debug(f"scan native detection disabled module={module} reason={reason}")
    windows = {
        module: max(1, min(counts[module] or workers, limit if module in native else workers)) for module in modules
    }
    sync_pause_modes = {module: _sync_http_pauses_allowed(namespaces[module], workers) for module in modules}
    jobs = _mixed_jobs(modules, namespaces, plan, database, windows)
    gate = OriginGate()

    async def detect(job: Any) -> Any:
        if job[0] not in native:
            # This coroutine only dispatches synchronous work. A proxy socket
            # is NEVER opened on the event loop by guarded modules.
            return None
        from .detect_backoff import current_detect_origin

        admission = AsyncOriginAdmission(gate, (job[2], job[3]))
        token = current_detect_origin.set(admission)
        try:
            await admission.acquire()
            if audit_handoff is not None:
                audit_handoff.invalidate((job[2], job[3]))
            return await _async_stage_probe(job, logger)
        finally:
            current_detect_origin.reset(token)
            admission.release()

    def finish_steps(job: Any, value: Any) -> Any:
        lease = gate.acquire((job[2], job[3]))
        try:
            if not lease.future.done():
                yield lease.future
            lease.future.result()
            reuse = getattr(job[1], "_scan_http_reuse", None)
            if reuse is not None:
                reuse.invalidate_from_worker((job[2], job[3]))
            steps = _finish_probe_steps(job, value, logger, enabled=sync_pause_modes[job[0]])
            try:
                while True:
                    try:
                        pause = next(steps)
                    except StopIteration as result:
                        return result.value
                    # The detector yields only after proving all its transports
                    # closed. Keep numeric delay and original retry policy;
                    # reacquire the same FIFO origin before any further I/O.
                    lease.close()
                    yield pause
                    lease = gate.acquire((job[2], job[3]))
                    if not lease.future.done():
                        yield lease.future
                    lease.future.result()
            finally:
                steps.close()
        finally:
            lease.close()

    scheduler = AsyncDetectScheduler[Any, Any, Any](detect_workers=limit or workers, deep_workers=workers)

    def completed() -> Iterator[Any]:
        try:
            results: Any = scheduler.iter_completed(
                jobs,
                detect,
                lambda job, value: _finish_native_probe(job, value, logger),
                inline_finish=lambda _job, value: isinstance(value, dict),
                finish_steps=finish_steps,
                children=_followup_jobs,
                detect_cleanup=reuse.close if reuse is not None else None,
            )
            with closing(results):
                yield from results
        finally:
            try:
                if audit_handoff is not None:
                    audit_handoff.close()
            finally:
                gate.close()
                close = getattr(jobs, "close", None)
                if close is not None:
                    close()

    return completed()


_DEFAULT_STAGE_PROBE = _stage_probe
_DEFAULT_PROBE = _probe
_DEFAULT_API_PROBE_ONCE = _api_probe_once
_DEFAULT_FINISH_NATIVE_PROBE = _finish_native_probe
_DEFAULT_SYNC_DETECT = AuditCommandRunner._run_detect_with_state


def _native_detection_eligibility(module: str, ns: Any, target_count: int) -> tuple[bool, str]:
    if module not in AUDIT_MODULE_NAMES and module not in API_MODULES:
        return False, "module_has_no_native_stage"
    if target_count < 32:
        return False, "below_existing_minimum_target_count"
    if _probe is not _DEFAULT_PROBE or _stage_probe is not _DEFAULT_STAGE_PROBE:
        return False, "probe_hook_replaced"
    from .async_detection import async_detection_allowed

    if not async_detection_allowed(ns):
        return False, "runtime_guard"
    if module in API_MODULES:
        return (
            _api_probe_once is _DEFAULT_API_PROBE_ONCE,
            "eligible" if _api_probe_once is _DEFAULT_API_PROBE_ONCE else "probe_hook_replaced",
        )
    try:
        spec = _stage_spec(module, copy.copy(ns))
    except Exception as error:
        return False, "spec_setup_" + type(error).__name__
    if spec.detect_async is None:
        return False, "no_native_detector"
    if spec.detect is not spec.async_detect_sync_hook:
        return False, "sync_hook_identity_mismatch"
    return True, "eligible"


def _jobs(module: str, ns: Any, plan: Any, database: sqlite3.Connection) -> Iterator[Any]:
    if module in AUDIT_MODULE_NAMES:
        targets = _job_targets(module, ns)
    else:
        targets = (
            (target.host, port, target)
            for target in plan.iter_specs()
            for port in ((target.explicit_port,) if target.explicit_port else _API_PORTS[module])
        )
    try:
        for host, port, target in targets:
            key = json.dumps((module, host, port, target.scheme, target.path, target.query, target.surface_hint))
            if database.execute("INSERT OR IGNORE INTO jobs VALUES (?)", (key,)).rowcount:
                yield module, ns, host, port, target
    finally:
        close = getattr(targets, "close", None)
        if close is not None:
            close()


def _text(row: dict[str, Any], console: Console, output: Any) -> str:
    def paint(value: Any, shade: str) -> str:
        return console._paint(sanitize_report_payload(str(value)), shade, output)

    def heading(value: Any, shade: str) -> str:
        return render_marker(sanitize_report_payload(str(value)), shade, console=console, stream=output)

    def field(name: str, value: Any, shade: str) -> str:
        return render_field(name, value, shade, console=console, stream=output)

    state = row["status"]
    host = sanitize_report_payload(str(row["host"]))
    tag = row["module"].upper()
    prefix = paint(tag, "blue") + paint(f"{'':<{max(0, 15 - len(tag))}} {host:<15} {row['port']:<8} ", "white")
    if state != "identified":
        title = heading("[*] Probe result", "white")
        status = field("status", state, "orange" if state in {"unverified", "unavailable"} else "bright_green")
        reason = row.get("error") or row.get("probe_status")
        if console.debug_enabled:
            evidence = row.get("diagnostics")
            if isinstance(evidence, dict):
                details = [
                    f"{item.get('endpoint', '')} (HTTP:{item.get('http_status', 0)}): "
                    + str(item.get("error") or item.get("category") or "identity_unconfirmed")
                    for item in evidence.get("last_attempts", [])
                ]
                reason = "; ".join(dict.fromkeys(([str(reason)] if reason else []) + details))
        detail = " " + field("reason", reason, "orange") if reason else ""
        return prefix + title + " " + status + detail + "\n"
    product = str(row.get("product") or row["module"])
    title = heading("[*] " + _SCAN_DISPLAY_NAMES.get(product, product), "white")
    version = field("version", row.get("version") or "unknown", "orange")
    auth = row.get("auth_required")
    auth_text = field(
        "auth required",
        "unknown" if auth is None else auth,
        "orange" if auth is None else "bright_green" if auth else "true_red",
    )
    status = " " + field("status", state, "true_red") if console.debug_enabled else ""
    return f"{prefix}{title}{status} {auth_text} {version}\n"


def run_scan_stage(args: Any, logger: Any) -> int:
    try:
        modules = selected_modules(args.modules)
        if not math.isfinite(args.timeout) or args.timeout <= 0 or args.workers < 1 or args.retries < 0:
            raise ValueError("timeout/workers must be positive and retries non-negative")
        if "clickhouse" in modules:
            from .modules.clickhouse import actions as clickhouse_actions

            clickhouse_actions._configure_clickhouse_loggers()
        config = _config(args.module_config, modules)
        plan = stream_scan_target_specs(
            args.targets, policy=TargetParsePolicy(url_mode="preserve", path_policy="preserve")
        )
        if not plan:
            raise ValueError("no targets")
        module_args: dict[str, Any] = {}
        trace = ScanTraceCollector() if args.debug else None
        continuations = _ScanContinuations()
        scan_cancelled = threading.Event()
        planned_checks = 0
        for module in modules:
            if module in AUDIT_MODULE_NAMES:
                ns = _module_runtime_args(module, args, config.get(module, {}))
                ns._preparsed_target_plan = plan
                ns.defcreds = False
                ns._spray_capabilities = False
                stage = importlib.import_module(f"redposture_core.modules.{module.replace('-', '_')}.stage")
                ns._spray_target_plan = getattr(stage, f"build_{module.replace('-', '_')}_plan")(ns)
                ns._scan_target_count = ns._spray_target_plan.target_count
                planned_checks += ns._scan_target_count
            else:
                ns = copy.copy(args)
                for name, value in config.get(module, {}).items():
                    setattr(ns, name, value)
                ns._scan_target_count = plan.count_for_ports(_API_PORTS[module])
                planned_checks += ns._scan_target_count
            ns._scan_trace = trace
            ns._scan_continuations = continuations
            ns._scan_cancelled = scan_cancelled
            module_args[module] = ns
        output: Any = nullcontext(sys.stdout)
        if args.output:
            descriptor = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            output = os.fdopen(descriptor, "w", encoding="utf-8")
        from .clients.scan_proxy import scan_driver_proxy_context

        with (
            output as stream,
            closing(continuations),
            scan_driver_proxy_context(modules, args._proxy_config),
            tempfile.TemporaryDirectory(prefix="redposture-scan-") as temporary,
            closing(ConfirmedTargetClaims()) as claims,
        ):
            # A single scheduler is the sole jobs-table producer.
            # AsyncDetectScheduler advances _jobs on its event-loop thread.
            with closing(sqlite3.connect(os.path.join(temporary, "seen.sqlite3"), check_same_thread=False)) as database:
                database.execute("CREATE TABLE jobs (key TEXT PRIMARY KEY)")
                console = Console(
                    debug=args.debug,
                    no_color=args.no_color or bool(args.output),
                    structured_output=args.output_format == "json",
                )
                first, complete, checked, identified, unverified, unavailable = True, False, 0, 0, 0, 0
                complementary_checks, complementary_unverified, complementary_unavailable = 0, 0, 0
                if args.output_format == "json":
                    stream.write('{"modules":' + json.dumps(modules) + ',"results":[')
                progress = make_command_progress(
                    "SCAN", planned_checks, enabled=args.output_format == "txt", render_initial=True, unit="check"
                )
                progress_stop = threading.Event()
                progress_thread = None
                if progress.enabled:

                    def refresh_progress() -> None:
                        while not progress_stop.wait(1.0):
                            progress.refresh()

                    progress_thread = threading.Thread(
                        target=refresh_progress, name="redposture-scan-progress", daemon=True
                    )
                    progress_thread.start()
                try:
                    results: Any = _scan_results(modules, module_args, plan, database, logger, args.workers, console)
                    with closing(_cancel_before_close(results, scan_cancelled)) as completed_results:
                        for job, result_row in completed_results:
                            row = dict(result_row)
                            is_surface = getattr(job[4], "surface_hint", None) is not None if job is not None else False
                            pending_surface = row.pop("_followup_target", None) is not None
                            if is_surface:
                                complementary_checks += 1
                                complementary_unverified += row["status"] == "unverified"
                                complementary_unavailable += row["status"] == "unavailable"
                                row["check_kind"] = "complementary"
                                row["surface"] = row.get("surface") or job[4].surface_hint
                            if not pending_surface:
                                checked += 1
                                progress.advance()
                            identity = row.pop("_identity", (row["module"], row["target"], row["port"]))
                            if row["status"] == "identified" and not claims.claim(identity):
                                continue
                            identified += row["status"] == "identified"
                            unverified += row["status"] == "unverified" and not is_surface
                            unavailable += row["status"] == "unavailable" and not is_surface
                            if args.output_format == "json":
                                stream.write(("" if first else ",") + json.dumps(row, ensure_ascii=True))
                                first = False
                            elif row["status"] == "identified" or args.debug:
                                with suspend_active_progress_for_output(stream):
                                    stream.write(_text(row, console, stream))
                                    stream.flush()
                            stream.flush()
                    complete = True
                except KeyboardInterrupt:
                    scan_cancelled.set()
                finally:
                    progress_stop.set()
                    if progress_thread is not None:
                        progress_thread.join(timeout=2.0)
                    if complete:
                        progress.close()
                    else:
                        progress.abort()
                    reuse_stats = {}
                    audit_handoff_stats = {}
                    if trace is not None:
                        reuse_owner = next(
                            (
                                getattr(ns, "_scan_http_reuse", None)
                                for ns in module_args.values()
                                if getattr(ns, "_scan_http_reuse", None) is not None
                            ),
                            None,
                        )
                        if reuse_owner is not None:
                            reuse_stats = reuse_owner.stats()
                        audit_owner = next(
                            (
                                getattr(ns, "_scan_audit_handoff", None)
                                for ns in module_args.values()
                                if getattr(ns, "_scan_audit_handoff", None) is not None
                            ),
                            None,
                        )
                        if audit_owner is not None:
                            audit_handoff_stats = audit_owner.stats()
                    if args.output_format == "json":
                        stream.write(
                            '],"complete":'
                            + json.dumps(complete)
                            + f',"checks":{checked},"identified":{identified},"unverified":{unverified},"unavailable":{unavailable}'
                            + (
                                f',"complementary_checks":{complementary_checks},"complementary_unverified":{complementary_unverified},"complementary_unavailable":{complementary_unavailable}'
                                if complementary_checks
                                else ""
                            )
                            + (
                                ',"debug_scan_timings":'
                                + json.dumps({"scope": "probe_invocations", **trace.snapshot()})
                                + ',"debug_scan_http_reuse":'
                                + json.dumps(reuse_stats)
                                + ',"debug_scan_audit_handoff":'
                                + json.dumps(audit_handoff_stats)
                                if trace is not None
                                else ""
                            )
                            + "}\n"
                        )
                    else:
                        heading = render_marker(
                            "[*] " + ("Complete" if complete else "Interrupted"),
                            "white",
                            console=console,
                            stream=stream,
                        )
                        check_text = render_field(
                            "checks", checked, "true_red" if checked else "bright_green", console=console, stream=stream
                        )
                        count_text = render_field(
                            "identified",
                            identified,
                            "true_red" if identified else "bright_green",
                            console=console,
                            stream=stream,
                        )
                        unknown_text = render_field(
                            "unverified",
                            unverified,
                            "orange" if unverified else "bright_green",
                            console=console,
                            stream=stream,
                        )
                        stream.write(
                            f"{console._paint('SCAN', 'blue', stream)}            {heading} {check_text} {count_text} {unknown_text} "
                            + render_field(
                                "unavailable",
                                unavailable,
                                "orange" if unavailable else "bright_green",
                                console=console,
                                stream=stream,
                            )
                            + "\n"
                        )
                if trace is not None:
                    console.debug("scan timings (inclusive probe invocations): " + json.dumps(trace.snapshot()))
                return 0 if complete else 130
    except (ValueError, OSError) as error:
        print(sanitize_report_payload(f"scan: {error}"), file=sys.stderr)
        return 2
