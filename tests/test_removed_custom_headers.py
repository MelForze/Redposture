"""The retired operator-header CLI cannot shadow native module authentication."""

from __future__ import annotations

import argparse
from typing import Any

import pytest

from redposture_core import cli
from redposture_core.cli_args import build_parser, parse_args
from redposture_core.http_headers import custom_http_headers, merge_custom_http_headers
from redposture_core.module_registry import AUDIT_MODULE_NAMES

COMMANDS = [(name,) for name in AUDIT_MODULE_NAMES] + [("spray",), ("exporters", "collect"), ("exporters", "trigger")]


def test_no_parser_exposes_retired_header_options() -> None:
    pending = [build_parser()]
    while pending:
        parser = pending.pop()
        assert not {"-H", "--header"}.intersection(parser._option_string_actions)
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                pending.extend(action.choices.values())


@pytest.mark.parametrize("command", COMMANDS, ids=lambda c: " ".join(c))
@pytest.mark.parametrize("flag", ["-H", "--header"])
def test_removed_header_fails_before_dispatch(
    command: tuple[str, ...], flag: str, monkeypatch: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    called = []

    def dispatch(*_a: Any, **_kw: Any) -> int:
        called.append(True)
        return 0

    monkeypatch.setattr(cli, "_run_command", dispatch)
    required = ["--modules", "grafana"] if command == ("spray",) else []
    with pytest.raises(SystemExit) as error:
        cli.main([*command, "-t", "127.0.0.1", *required, flag, "Authorization: Bearer unused"])
    assert error.value.code == 2 and not called
    assert flag in capsys.readouterr().err


def test_rejected_header_does_not_touch_existing_result_file(tmp_path: Any) -> None:
    output = tmp_path / "result.txt"
    output.write_text("previous run\n")
    with pytest.raises(SystemExit) as error:
        cli.main(["elastic", "-t", "127.0.0.1:9200", "-H", "Authorization: Bearer unused", "-o", str(output)])
    assert error.value.code == 2 and output.read_text() == "previous run\n"


def test_cli_cannot_apply_legacy_namespace_header_overrides(monkeypatch: Any) -> None:
    args = parse_args(["elastic", "-t", "127.0.0.1:9200"])
    args.http_headers = [("Authorization", "Bearer legacy")]
    monkeypatch.setattr(cli, "parse_args", lambda _argv: args)
    seen = []

    def dispatch(*_a: Any, **_kw: Any) -> int:
        seen.append(merge_custom_http_headers({"Authorization": "Basic module-owned"}))
        return 0

    monkeypatch.setattr(cli, "_run_command", dispatch)
    with custom_http_headers([("Cookie", "outer-context")]):
        assert cli.main([]) == 0
        assert merge_custom_http_headers({}) == {"Cookie": "outer-context"}
    assert seen == [{"Authorization": "Basic module-owned"}]
