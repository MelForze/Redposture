"""Run one QA command with a wall-clock limit and stop its process group."""

from __future__ import annotations

import math
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.qa_process_group import child_exited_unreaped, stop_process_group  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: run_qa_with_timeout.py SECONDS [--] COMMAND...", file=sys.stderr)
        return 2
    try:
        seconds = float(argv[1])
    except ValueError:
        print("timeout must be a positive number of seconds", file=sys.stderr)
        return 2
    if not math.isfinite(seconds) or seconds <= 0:
        print("timeout must be a positive number of seconds", file=sys.stderr)
        return 2
    command = argv[2:]
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("a command is required", file=sys.stderr)
        return 2

    pending_signal: int | None = None

    def remember(signum: int, _frame: object) -> None:
        nonlocal pending_signal
        if pending_signal is None:
            pending_signal = signum

    previous = {sig: signal.signal(sig, remember) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        if pending_signal is not None:
            return 128 + pending_signal
        try:
            child = subprocess.Popen(command, start_new_session=True)
        except OSError as exc:
            print(f"cannot start QA command: {exc}", file=sys.stderr)
            return 127

        deadline = time.monotonic() + seconds
        while True:
            if pending_signal is not None:
                stop_process_group(child, pending_signal, grace=5)
                return 128 + pending_signal
            if child_exited_unreaped(child):
                if pending_signal is not None:
                    stop_process_group(child, pending_signal, grace=5)
                    return 128 + pending_signal
                stop_process_group(child, signal.SIGTERM, grace=0.25)
                return child.wait()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print(f"[timeout] QA command timed out after {seconds:g} seconds", file=sys.stderr, flush=True)
                stop_process_group(child, signal.SIGTERM, grace=5)
                return 124
            child_exited_unreaped(child, min(0.1, remaining))
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
