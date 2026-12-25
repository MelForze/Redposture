"""Run the complete dependency-profile selection with a pytest 8 compatible watchdog."""

from __future__ import annotations

import faulthandler
import math
import os
import sys
from collections.abc import Generator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class TestWatchdog:
    __test__ = False

    def __init__(self, timeout: float, stderr_fd: int) -> None:
        self.timeout = timeout
        self.stderr_fd = stderr_fd

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_runtest_protocol(self, item: pytest.Item) -> Generator[None, None, None]:
        # The descriptor was duplicated before pytest enabled capture. A hard
        # timeout must leave its traceback in the job log even under fd capture.
        faulthandler.dump_traceback_later(self.timeout, file=self.stderr_fd, exit=True)
        try:
            yield
        finally:
            faulthandler.cancel_dump_traceback_later()


def main(argv: list[str] | None = None) -> int:
    try:
        timeout = float(os.environ.get("REDPOSTURE_DEPENDENCY_TEST_TIMEOUT", "180"))
    except ValueError:
        print("dependency test timeout must be a positive finite number", file=sys.stderr)
        return 2
    if not math.isfinite(timeout) or timeout <= 0:
        print("dependency test timeout must be a positive finite number", file=sys.stderr)
        return 2
    # Keep the original job descriptor before pytest redirects stderr. Explicit
    # ownership here also releases it on collection errors and normal exits.
    stderr_fd = os.dup(2)
    try:
        args = sys.argv[1:] if argv is None else argv
        return int(pytest.main(["-vv", *args], plugins=[TestWatchdog(timeout, stderr_fd)]))
    finally:
        faulthandler.cancel_dump_traceback_later()
        os.close(stderr_fd)


if __name__ == "__main__":
    raise SystemExit(main())
