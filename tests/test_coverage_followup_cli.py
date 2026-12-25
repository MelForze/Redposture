"""Offline CLI input regressions using synthetic local files only."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline CLI input regressions", allow_module_level=True)

from redposture_core.stage_spray import _validate_output_input_paths  # noqa: E402
from redposture_core.targeting import (  # noqa: E402
    collect_target_input_files,
    parse_scan_target_specs,
    stream_scan_target_specs,
)


def _map_tilde_to_synthetic_home(monkeypatch, home: Path) -> None:
    import redposture_core.targeting as targeting

    original_expanduser = targeting.os.path.expanduser

    def expanduser(value):
        value = os.fspath(value)
        if value == "~":
            return str(home)
        if value.startswith("~/"):
            return str(home / value[2:])
        return original_expanduser(value)

    monkeypatch.setattr(targeting.os.path, "expanduser", expanduser)


@pytest.mark.parametrize("streaming", [False, True])
def test_quoted_tilde_target_file_is_expanded_and_read(tmp_path, monkeypatch, streaming):
    """A quoted ~/path bypasses the shell expansion but is still a local file path."""
    home = tmp_path / "home"
    home.mkdir()
    target_file = home / "targets.txt"
    target_file.write_text("192.0.2.41:8443\n", encoding="utf-8")
    _map_tilde_to_synthetic_home(monkeypatch, home)

    parser = stream_scan_target_specs if streaming else parse_scan_target_specs
    result = parser("~/targets.txt")
    specs = list(result.iter_specs()) if streaming else result

    assert [(item.host, item.explicit_port) for item in specs] == [("192.0.2.41", 8443)]


@pytest.mark.parametrize("streaming", [False, True])
def test_quoted_tilde_exclusion_file_is_expanded_and_applied(tmp_path, monkeypatch, streaming):
    home = tmp_path / "home"
    home.mkdir()
    exclusion_file = home / "exclude.txt"
    exclusion_file.write_text("192.0.2.41\n", encoding="utf-8")
    _map_tilde_to_synthetic_home(monkeypatch, home)

    parser = stream_scan_target_specs if streaming else parse_scan_target_specs
    result = parser("192.0.2.41:8443,192.0.2.42:8443", exclude_targets="~/exclude.txt")
    specs = list(result.iter_specs()) if streaming else result

    assert [(item.host, item.explicit_port) for item in specs] == [("192.0.2.42", 8443)]


@pytest.mark.parametrize("streaming", [False, True])
def test_nested_quoted_tilde_target_file_is_expanded_and_read(tmp_path, monkeypatch, streaming):
    home = tmp_path / "home"
    home.mkdir()
    nested_file = home / "nested.txt"
    nested_file.write_text("192.0.2.43:9443\n", encoding="utf-8")
    outer_file = tmp_path / "outer.txt"
    outer_file.write_text("~/nested.txt\n", encoding="utf-8")
    _map_tilde_to_synthetic_home(monkeypatch, home)

    parser = stream_scan_target_specs if streaming else parse_scan_target_specs
    result = parser(str(outer_file))
    specs = list(result.iter_specs()) if streaming else result

    assert [(item.host, item.explicit_port) for item in specs] == [("192.0.2.43", 9443)]


@pytest.mark.parametrize("streaming", [False, True])
def test_target_file_cycle_is_deduplicated_and_keeps_closed_targets(tmp_path, monkeypatch, streaming):
    targets = tmp_path / "cycle.txt"
    targets.write_text("192.0.2.44:10443\n./cycle.txt\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    parser = stream_scan_target_specs if streaming else parse_scan_target_specs
    result = parser(str(targets))
    specs = list(result.iter_specs()) if streaming else result

    assert [(item.host, item.explicit_port) for item in specs] == [("192.0.2.44", 10443)]


@pytest.mark.parametrize("streaming", [False, True])
def test_invalid_utf8_target_file_fails_as_a_value_error(tmp_path, streaming):
    targets = tmp_path / "invalid.txt"
    targets.write_bytes(b"192.0.2.45\n\xff\n")

    parser = stream_scan_target_specs if streaming else parse_scan_target_specs
    with pytest.raises(UnicodeDecodeError) as raised:
        parser(str(targets))

    assert isinstance(raised.value, ValueError)


@pytest.mark.parametrize(
    "destination_kind", ["tilde-root", "relative-nested", "symlink-nested", "hardlink-nested", "relative-other"]
)
def test_spray_output_guard_protects_comma_and_nested_target_files(tmp_path, monkeypatch, destination_kind):
    home = tmp_path / "home"
    home.mkdir()
    nested = tmp_path / "nested.txt"
    nested.write_text("192.0.2.46:11443\n", encoding="utf-8")
    alias = home / "alias.txt"
    try:
        alias.symlink_to(nested)
    except OSError:
        pytest.skip("file symlinks are unavailable")
    root = home / "root.txt"
    root.write_text("./nested.txt,~/alias.txt\n", encoding="utf-8")
    other = tmp_path / "other.txt"
    other.write_text("192.0.2.47:12443\n", encoding="utf-8")
    hardlink = tmp_path / "hardlink.txt"
    os.link(nested, hardlink)
    _map_tilde_to_synthetic_home(monkeypatch, home)
    monkeypatch.chdir(tmp_path)

    targets = "~/root.txt,./other.txt"
    assert set(collect_target_input_files(targets)) == {
        str(root.resolve()),
        str(nested.resolve()),
        str(other.resolve()),
    }
    destinations = {
        "tilde-root": "~/root.txt",
        "relative-nested": "./nested.txt",
        "symlink-nested": str(alias),
        "hardlink-nested": str(hardlink),
        "relative-other": "./other.txt",
    }
    with pytest.raises(ValueError, match="must not overwrite an input file"):
        _validate_output_input_paths([destinations[destination_kind]], (), targets=targets)


@pytest.mark.parametrize("destination_kind", ["output", "log"])
@pytest.mark.parametrize("alias_kind", ["direct", "nested", "hardlink"])
def test_cli_preserves_input_files_before_opening_output_or_log(tmp_path, monkeypatch, destination_kind, alias_kind):
    from redposture_core import cli

    targets = tmp_path / "targets.txt"
    targets.write_text("192.0.2.48:13443\n", encoding="utf-8")
    original = targets.read_bytes()
    destination = targets
    target_spec = str(targets)
    if alias_kind == "nested":
        parent = tmp_path / "parent.txt"
        parent.write_text(str(targets) + "\n", encoding="utf-8")
        target_spec = str(parent)
    elif alias_kind == "hardlink":
        destination = tmp_path / "alias.txt"
        os.link(targets, destination)

    dispatched = []
    monkeypatch.setattr(cli, "_run_command", lambda *_args: dispatched.append(True) or 0)
    result = cli.main(["redis", "-t", target_spec, f"--{destination_kind}", str(destination)])

    assert result == 2
    assert dispatched == []
    assert targets.read_bytes() == original
