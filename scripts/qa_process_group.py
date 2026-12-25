"""Stop QA-owned child sessions, including descendants after leader exit."""

from __future__ import annotations

import os
import select
import signal
import subprocess
import sys
import time
from collections.abc import Iterable
from typing import Any


def _group_exists(pgid: int) -> bool | None:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return None
    return True


def _group_has_live_members(pgid: int) -> bool | None:
    """Use Linux proc state to ignore a pinned zombie leader during cleanup."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        with os.scandir("/proc") as iterator:
            entries = list(iterator)
    except OSError:
        return None
    pgid_bytes = str(pgid).encode("ascii")
    incomplete = False
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            with open(f"{entry.path}/stat", "rb") as stream:
                stat = stream.read()
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            incomplete = True
            continue
        _, separator, suffix = stat.rpartition(b") ")
        fields = suffix.split(None, 3)
        if not separator or len(fields) < 3:
            incomplete = True
            continue
        state, process_group = fields[0], fields[2]
        if process_group == pgid_bytes and state not in {b"Z", b"X"}:
            return True
    return None if incomplete else False


def child_exited_unreaped(child: subprocess.Popen[Any], timeout: float = 0.0) -> bool:
    """Observe leader exit without reaping it, keeping its PGID pinned."""
    if child.returncode is not None:
        return True
    waitid = getattr(os, "waitid", None)
    if waitid is not None and hasattr(os, "WNOWAIT"):
        result = waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if result is not None and result.si_pid == child.pid:
            return True
        if timeout > 0:
            time.sleep(timeout)
            result = waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            return result is not None and result.si_pid == child.pid
        return False
    if hasattr(select, "kqueue"):
        queue = select.kqueue()
        try:
            event = select.kevent(
                child.pid,
                filter=select.KQ_FILTER_PROC,
                flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                fflags=select.KQ_NOTE_EXIT,
            )
            return bool(queue.control([event], 1, max(0.0, timeout)))
        finally:
            queue.close()
    raise RuntimeError("cannot observe child exit without reaping it on this platform")


def stop_process_group(child: subprocess.Popen[Any], first_signal: int, *, grace: float = 2.0) -> None:
    """Signal the child's session group and escalate even if its leader exits."""
    stop_process_groups((child,), first_signal, grace=grace)


def stop_process_groups(children: Iterable[subprocess.Popen[Any]], first_signal: int, *, grace: float = 2.0) -> None:
    """Stop owned session groups together under one shared grace deadline."""
    children = tuple(children)
    groups: dict[int, subprocess.Popen[Any]] = {}
    for child in children:
        # Callers observe exit without reaping, so a None returncode pins the
        # leader PID and prevents its numeric PGID from being reused here.
        if child.returncode is not None:
            continue
        try:
            os.killpg(child.pid, first_signal)
        except ProcessLookupError:
            continue
        except PermissionError:
            # Keep ownership pinned and use the bounded fallback below. No
            # probe or signal can target a reused PGID while this leader lives.
            pass
        groups[child.pid] = child

    deadline = time.monotonic() + grace
    while groups and time.monotonic() < deadline:
        for pgid, child in tuple(groups.items()):
            signalable = _group_exists(pgid)
            if signalable is False:
                del groups[pgid]
            elif signalable is None and sys.platform == "darwin" and child_exited_unreaped(child):
                # Darwin can return EPERM for a group with only an unreaped
                # leader. No signalable member remains after that leader exits.
                del groups[pgid]
            elif _group_has_live_members(pgid) is False:
                del groups[pgid]
        if groups:
            time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))

    for pgid in groups:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError as exc:
            print(f"[warning] could not terminate QA process group {pgid}: {exc}", file=sys.stderr, flush=True)
    deadline = time.monotonic() + 1.0
    for child in children:
        if child.returncode is None:
            child.wait(timeout=max(0.0, deadline - time.monotonic()))
