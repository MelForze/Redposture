"""Opt-in local regressions for output shutdown error precedence."""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline output shutdown cases", allow_module_level=True)

from redposture_core import stage_runtime  # noqa: E402
from redposture_core.stage_runtime import (  # noqa: E402
    AuditCommandPlan,
    AuditCommandRunner,
    AuditRecord,
    ModuleAuditSpec,
)


class _FailingProgress:
    def advance(self, _step: int = 1) -> None:
        return None

    def set_total(self, _total: int) -> None:
        return None

    def add_total(self, _step: int = 1) -> None:
        return None

    def close(self) -> None:
        raise BrokenPipeError("controlled progress cleanup failure")


def _runner(monkeypatch: pytest.MonkeyPatch, detect, render=None):
    monkeypatch.setattr(stage_runtime, "start_command_progress", lambda *_args, **_kwargs: _FailingProgress())
    return AuditCommandRunner(
        args=SimpleNamespace(),
        spec=ModuleAuditSpec(
            module="demo",
            label="DEMO",
            default_port=7000,
            detect=detect,
            render=render,
        ),
        emit_line=lambda _line: None,
    )


def test_renderer_failure_remains_primary_when_progress_cleanup_also_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def detect(ctx) -> AuditRecord:
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module="demo",
            service="demo",
            status="open_no_auth",
            extra={"is_demo": True},
        )

    def render(_record):
        raise ValueError("controlled primary render failure")

    runner = _runner(monkeypatch, detect, render)
    with pytest.raises(ValueError, match="controlled primary render failure") as raised:
        runner.run_plan(AuditCommandPlan(targets_by_port={7000: ("local-fixture",)}, workers=1))

    assert any("controlled progress cleanup failure" in note for note in getattr(raised.value, "__notes__", ()))


def test_progress_cleanup_failure_remains_visible_after_clean_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    def detect(ctx) -> AuditRecord:
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module="demo",
            service="demo",
            status="open_no_auth",
            extra={"is_demo": True},
        )

    runner = _runner(monkeypatch, detect)
    with pytest.raises(BrokenPipeError, match="controlled progress cleanup failure"):
        runner.run_plan(AuditCommandPlan(targets_by_port={7000: ("local-fixture",)}, workers=1))


def test_outcome_close_failure_does_not_skip_progress_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class Progress(_FailingProgress):
        def close(self) -> None:
            calls.append("progress")
            super().close()

    class Outcomes:
        def __iter__(self):
            return self

        def __next__(self):
            raise ValueError("controlled primary worker failure")

        def close(self) -> None:
            calls.append("outcomes")
            raise OSError("controlled outcome cleanup failure")

    class Scheduler:
        def __init__(self, **_kwargs) -> None:
            return None

        def iter_completed(self, *_args, **_kwargs):
            return Outcomes()

    monkeypatch.setattr(stage_runtime, "start_command_progress", lambda *_args, **_kwargs: Progress())
    monkeypatch.setattr(stage_runtime, "BoundedScheduler", Scheduler)

    def unused_detect(_ctx) -> AuditRecord:
        raise AssertionError("the controlled scheduler must not call detection")

    runner = AuditCommandRunner(
        args=SimpleNamespace(),
        spec=ModuleAuditSpec(module="demo", label="DEMO", default_port=7000, detect=unused_detect),
        emit_line=lambda _line: None,
    )

    with pytest.raises(ValueError, match="controlled primary worker failure") as raised:
        runner.run_plan(AuditCommandPlan(targets_by_port={7000: ("local-fixture",)}, workers=1))

    assert calls == ["outcomes", "progress"]
    notes = getattr(raised.value, "__notes__", ())
    assert any("controlled outcome cleanup failure" in note for note in notes)
    assert any("controlled progress cleanup failure" in note for note in notes)


@pytest.mark.parametrize("command_fails", [False, True])
@pytest.mark.parametrize("failed_resource", ["progress", "logger", "tee"])
def test_cli_attempts_all_cleanup_and_preserves_command_failure(
    tmp_path, monkeypatch: pytest.MonkeyPatch, command_fails: bool, failed_resource: str
) -> None:
    from redposture_core import cli
    from redposture_core.console import is_console_no_color, set_console_no_color

    calls = []
    primary = ValueError("controlled command failure")
    cleanup_failure = BrokenPipeError(f"controlled {failed_resource} failure")

    def close(name):
        calls.append(name)
        if name == failed_resource:
            raise cleanup_failure

    class Owner:
        def __init__(self, **_kwargs):
            pass

        def close(self):
            close("progress")

    class Logger:
        def close(self):
            close("logger")

    class Tee:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            close("tee")

    def command(*_args):
        if command_fails:
            raise primary
        return 0

    monkeypatch.setattr(cli, "CommandProgressOwner", Owner)
    monkeypatch.setattr(cli, "AttemptLogger", Logger)
    monkeypatch.setattr(cli, "_tee_console_output", lambda _path: Tee())
    monkeypatch.setattr(cli, "_run_command", command)
    try:
        expected = primary if command_fails else cleanup_failure
        with pytest.raises(type(expected)) as raised:
            cli.main(["redis", "-t", "192.0.2.49", "--no-color", "--log", str(tmp_path / "console.log")])
        assert raised.value is expected
        assert calls == ["progress", "logger", "tee"]
        assert not is_console_no_color()
        if command_fails:
            assert any(str(cleanup_failure) in note for note in getattr(primary, "__notes__", ()))
    finally:
        set_console_no_color(False)
