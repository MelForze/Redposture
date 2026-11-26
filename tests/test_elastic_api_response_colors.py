"""API dumps have neutral labels; resource evidence follows the shared palette."""

from types import SimpleNamespace

from redposture_core.modules.elastic import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner, LineOutputSink
from tests.test_credential_color_contract import _assert_color, _ColorConsole


def test_request_capabilities_color_counts_denials_unknown_and_headings(capsys):
    console = _ColorConsole()
    line = "ELASTIC\tqa\t9200\t [*] (Indices:0) (Documents:Read) (Cluster:Access Denied) (Nodes:2) (Users:Unknown) (Write:Allowed) (Delete:Access Denied)"
    assert actions._render_colored_elastic_line(console, line)
    text = capsys.readouterr().out
    for field in ("Indices:0", "Cluster:Access Denied", "Delete:Access Denied"):
        _assert_color(text, field, "1;92")
    for field in ("Documents:Read", "Nodes:2", "Write:Allowed"):
        _assert_color(text, field, "1;38;5;196")
    _assert_color(text, "Users:Unknown", "1;38;5;208")
    actions._render_colored_elastic_line(
        console, "ELASTIC\tqa\t9200\t [*] Request Capabilities (context:anonymous) (surface:backend)"
    )
    text = capsys.readouterr().out
    _assert_color(text, "Request Capabilities", "1;97")
    _assert_color(text, "context:anonymous", "1;38;5;208")


def test_response_value_palette_small_large_and_saved_plain(tmp_path, capsys):
    spec = stage.build_elastic_spec(SimpleNamespace())
    runner = AuditCommandRunner(args=SimpleNamespace(), spec=spec, console=_ColorConsole())
    value = '"raw body"'
    runner.emit_line("ELASTIC\tqa\t9200\t Response=" + value)
    text = capsys.readouterr().out
    _assert_color(text, "Response=", "1;97")
    _assert_color(text, value, "1;38;5;208")
    path = tmp_path / "out.txt"
    sink = LineOutputSink(str(path), runner.emit_line, console=runner.console)
    try:
        sink.emit_text_chunks(['ELASTIC\tqa\t9200\t Response="first ', 'second"'])
    finally:
        sink.close()
    text = capsys.readouterr().out
    _assert_color(text, "Response=", "1;97")
    _assert_color(text, "second", "1;38;5;208")
    assert path.read_text() == 'ELASTIC\tqa\t9200\t Response="first second"\n'
    assert "\x1b" not in path.read_text()
    plain = AuditCommandRunner(args=SimpleNamespace(), spec=spec, console=_ColorConsole(no_color=True))
    plain.emit_line("ELASTIC\tqa\t9200\t Response=" + value)
    assert "\x1b" not in capsys.readouterr().out


def test_requested_capability_row_keeps_write_and_delete_immediately_after_indices():
    from redposture_core.modules.elastic import endpoint

    value = {
        "auth_context": "anonymous",
        "surface": "backend",
        "resources": {
            name: {"access": "allowed", "count": 0} for name in ("indices", "documents", "cluster", "nodes", "users")
        },
        "write": "allowed",
        "delete": "denied",
        "cleanup": "complete",
    }
    rows = list(endpoint._capability_lines("ELASTIC\tqa\t9200\t", value))
    expected = ["Indices", "Write", "Delete", "Documents", "Cluster", "Nodes", "Users"]
    assert len(rows) == 2
    positions = [rows[1].index("(" + name + ":") for name in expected]
    assert positions == sorted(positions)
    assert "(Indices:0) (Write:Allowed) (Delete:Access Denied)" in rows[1]
