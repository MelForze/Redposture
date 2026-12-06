"""Opt-in bounded Scan timings; no payloads, endpoints or credential metadata.

Instrumentation is inert outside a collector's job scope. A ContextVar keeps
concurrent async jobs (and copied worker contexts) separate; the collector's
lock protects aggregates shared by workers. Durations overlap when a detect
span contains transport spans, so they must not be added as exclusive CPU time.
"""

from __future__ import annotations

import asyncio
import re
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from math import isfinite
from threading import Lock
from time import perf_counter
from typing import Any

PHASES = frozenset(
    {
        "job",
        "transport_setup",
        "headers",
        "body",
        "http_exchange",
        "detect_original",
        "detect_retry",
        "detect_safety_retry",
        "inspector_parse",
        "cleanup",
    }
)
OUTCOMES = frozenset({"ok", "timeout", "cancelled", "error"})
_MODULE_NAME = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")


@dataclass
class _Job:
    collector: ScanTraceCollector
    module: str
    number: int
    closed: bool = False


_CURRENT: ContextVar[_Job | None] = ContextVar("redposture_scan_trace", default=None)


@dataclass
class ScanSpanResult:
    outcome: str = "ok"

    def observe_response(self, response: Any, error: BaseException | None = None) -> None:
        """A returned status-zero/partial response is not a successful I/O.

        HTTP access denials are completed exchanges, irrespective of whether
        they prove product identity. Do not retain diagnostic text or payloads.
        """
        if error is not None:
            self.outcome = _outcome(error)
        elif (
            getattr(response, "status", 0) <= 0
            or getattr(response, "error", None)
            or getattr(response, "truncated", False)
        ):
            self.outcome = "error"


def _outcome(error: BaseException) -> str:
    if isinstance(error, (asyncio.CancelledError, KeyboardInterrupt)):
        return "cancelled"
    if isinstance(error, TimeoutError):
        return "timeout"
    return "error"


class ScanTraceCollector:
    """Fixed-size recent events and phase totals for a bounded module set."""

    def __init__(
        self, *, max_events: int = 128, max_modules: int = 64, clock: Callable[[], float] = perf_counter
    ) -> None:
        if not 0 <= max_events <= 4096 or not 1 <= max_modules <= 128:
            raise ValueError("Scan trace bounds exceed the supported fixed limits")
        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self._max_modules = max_modules
        self._clock = clock
        self._lock = Lock()
        self._modules: dict[str, dict[str, dict[str, Any]]] = {}
        self._jobs = 0
        self._event_count = 0
        self._dropped_events = 0

    @contextmanager
    def job(self, module: str) -> Iterator[int]:
        if not _MODULE_NAME.fullmatch(module):
            raise ValueError("Scan trace requires an internal module identifier")
        with self._lock:
            # Reserve one overflow bucket within the module bound. No target
            # identity, arbitrary labels or failed payloads can grow this map.
            if module not in self._modules:
                if len(self._modules) >= self._max_modules - 1:
                    module = "_other"
                self._modules.setdefault(module, {})
            self._jobs += 1
            number = self._jobs
        active = _Job(self, module, number)
        token = _CURRENT.set(active)
        started = self._clock()
        outcome = "ok"
        try:
            yield number
        except BaseException as error:
            outcome = _outcome(error)
            raise
        finally:
            try:
                self._record(active, "job", self._clock() - started, outcome)
            finally:
                active.closed = True
                _CURRENT.reset(token)

    def _record(self, job: _Job, phase: str, duration: float, outcome: str) -> None:
        if job.closed:
            return
        if phase not in PHASES or outcome not in OUTCOMES or not isfinite(duration) or duration < 0:
            raise ValueError("Invalid Scan trace phase, outcome or duration")
        with self._lock:
            totals = self._modules[job.module].setdefault(
                phase, {"count": 0, "seconds": 0.0, "max_seconds": 0.0, "worst_job": None, "outcomes": {}}
            )
            totals["count"] += 1
            totals["seconds"] += duration
            if totals["worst_job"] is None or duration > totals["max_seconds"]:
                totals["max_seconds"] = duration
                totals["worst_job"] = job.number
            totals["outcomes"][outcome] = totals["outcomes"].get(outcome, 0) + 1
            self._event_count += 1
            if len(self._events) == self._events.maxlen:
                self._dropped_events += 1
            self._events.append(
                {
                    "sequence": self._event_count,
                    "job": job.number,
                    "module": job.module,
                    "phase": phase,
                    "seconds": duration,
                    "outcome": outcome,
                }
            )

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            # Copy nested aggregates too: callers may normalize JSON without
            # changing the live collector observed by another worker.
            modules = {
                module: {phase: {**values, "outcomes": dict(values["outcomes"])} for phase, values in phases.items()}
                for module, phases in self._modules.items()
            }
            return {
                "jobs": self._jobs,
                "events": self._event_count,
                "dropped_events": self._dropped_events,
                "event_limit": self._events.maxlen,
                "module_limit": self._max_modules,
                "modules": modules,
                "recent_events": [dict(event) for event in self._events],
            }


@contextmanager
def scan_span(phase: str) -> Iterator[ScanSpanResult | None]:
    """Measure one operation within an explicitly enabled Scan job scope."""
    active = _CURRENT.get()
    if active is None or active.closed:
        yield None
        return
    if phase not in PHASES:
        raise ValueError("Scan trace requires a fixed internal phase")
    started = active.collector._clock()
    result = ScanSpanResult()
    try:
        yield result
    except BaseException as error:
        result.outcome = _outcome(error)
        raise
    finally:
        active.collector._record(active, phase, active.collector._clock() - started, result.outcome)
