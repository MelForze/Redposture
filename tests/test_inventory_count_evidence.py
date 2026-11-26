"""Inventory output distinguishes a complete count from a lower bound."""

import importlib

import pytest

from redposture_core.console import Console


@pytest.mark.parametrize(
    ("module", "field"),
    [
        ("spark", "workers"),
        ("spark", "apps"),
        ("yarn", "apps"),
        ("yarn", "nodes"),
        ("yarn", "metrics"),
        ("nomad", "jobs"),
        ("nomad", "nodes"),
        ("nomad", "members"),
        ("jupyter", "contents"),
        ("jupyter", "sessions"),
        ("jupyter", "kernels"),
        ("jupyter", "terminals"),
    ],
)
@pytest.mark.parametrize(
    ("access", "partial", "size", "count", "color"),
    [
        ("allowed", False, 0, "0", "\x1b[1;92m"),
        ("allowed", False, 2, "2", "\x1b[1;38;5;196m"),
        ("allowed", True, 2, "2+", "\x1b[1;38;5;196m"),
        ("allowed", True, 0, "unknown partial", "\x1b[1;38;5;208m"),
        ("allowed", True, None, "unknown partial", "\x1b[1;38;5;208m"),
        ("denied", True, 0, "unknown", "\x1b[1;38;5;208m"),
        ("unknown", False, 0, "unknown", "\x1b[1;38;5;208m"),
    ],
)
def test_requested_count_requires_read_and_completion_evidence(
    capsys, module, field, access, partial, size, count, color
):
    render = importlib.import_module(f"redposture_core.modules.{module}.render")
    rows = None if size is None else {f"metric_{i}": i for i in range(size)} if field == "metrics" else [{}] * size
    record = {
        "host": "localhost",
        "port": 1,
        "inventory_requested": [field],
        field: rows,
        field + "_access": access,
        field + "_partial": partial,
        field + "_error": "fixture incomplete" if partial else None,
    }
    lines = render._format_inventory_records(record, "txt")
    assert f"({field}:{count})" in lines[0]
    assert "\x1b" not in "\n".join(lines)
    assert any("fixture incomplete" in line for line in lines) is partial
    color_line = getattr(render, f"_render_colored_{module}_line")
    assert color_line(Console(no_color=False), lines[0])
    assert color + f"{field}:{count}" in capsys.readouterr().out
    assert color_line(Console(no_color=True), lines[0])
    assert "\x1b" not in capsys.readouterr().out
    assert render._format_inventory_records({**record, "inventory_requested": []}, "txt") == []
