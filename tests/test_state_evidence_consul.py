"""Unavailable Consul resource probes are not proof of required authentication."""

import itertools
import json

import pytest

from redposture_core.modules.consul import actions


def scopes(values):
    return {
        name: {
            "ok": value,
            "status": 200 if value is True else 403 if value is False else 503,
            "count": 0 if value is True else None,
            "error": None if value is True else "Forbidden" if value is False else "upstream unavailable",
        }
        for name, value in zip(("kv", "services", "agents"), values, strict=True)
    }


@pytest.mark.parametrize("values", list(itertools.product((True, False, None), repeat=3)))
def test_anonymous_scope_truth_table_preserves_unknown_and_known_denial(values):
    expected = True if False in values else False if all(value is True for value in values) else None
    record = {"host": "localhost", "port": 8500, "is_consul": True, "anonymous_scopes": scopes(values)}
    line = actions._detect_line(record, "txt")
    assert f"(auth required:{str(expected) if expected is not None else 'unknown'})" in line
    assert actions._auth_required_from_scopes(record, record["anonymous_scopes"]) is expected
    status = actions._consul_service_status(
        record["anonymous_scopes"], auth_mode=None, auth_valid=None, auth_required=expected
    )
    assert status == ("auth_required" if expected is True else "open_no_auth" if expected is False else "unknown_auth")


def test_missing_resource_checks_are_unknown_not_a_denial_or_open_access():
    record = {"is_consul": True, "anonymous_scopes": {}}
    assert "(auth required:unknown)" in actions._detect_line(record, "txt")
    assert actions._auth_required_from_scopes(record, {}) is None


def test_explicit_filtered_acl_denial_keeps_auth_required():
    record = {"anonymous_self_ok": False, "anonymous_self_error": "Permission denied"}
    assert actions._auth_required_from_scopes(record, scopes((True, True, True))) is True


@pytest.mark.parametrize("value", [0, 1, "False", "True"])
def test_scope_success_does_not_coerce_non_boolean_values(value):
    assert not actions._all_scopes_ok(scopes((value, value, value)))
    assert actions._auth_required_from_scopes({}, scopes((value, value, value))) is None


def test_partial_scope_summary_preserves_unknown_instead_of_false():
    assert "(agents:unknown)" in actions._scope_bools_suffix(scopes((True, False, None)))


def test_unverified_pair_is_neutral_instead_of_rejected():
    line = actions._auth_summary_line(
        {
            "auth_mode": "basic",
            "auth_valid": None,
            "_username_display": "qa",
            "_password_display": "secret",
            "auth_error": "verification unavailable",
        }
    )
    assert line.startswith("[*] qa:secret unverified")
    assert "[-]" not in line


def test_boolean_false_counts_are_not_empty_catalogue_proof():
    invalid = {name: {"ok": True, "count": False} for name in ("kv", "services", "agents")}
    assert not actions._all_scope_counts_zero(invalid)


def test_full_unknown_reason_survives_collection_and_debug(monkeypatch):
    error = "upstream-" + "x" * 400 + "-complete-tail"
    monkeypatch.setattr(actions, "_consul_get_json_any", lambda *_a, **_k: (503, error, None, False, False))
    result = actions._scope_probe(
        "localhost", 8500, "/v1/catalog/services", 1, scheme="http", insecure=False, count_fn=lambda _: 0
    )
    assert result["ok"] is None and result["error"] == error
    record = {"is_consul": True, "anonymous_scopes": {"services": result}}
    assert error in "\n".join(actions._detail_lines(record, "txt", debug=True))


def test_unknown_detect_color_and_plain_output_match_shared_palette(capsys):
    from redposture_core.console import _COLORS, Console

    line = actions._detect_line({"is_consul": True, "anonymous_scopes": scopes((True, None, None))}, "txt")
    actions._render_colored_consul_line(Console(no_color=False), line)
    assert "\x1b[" + _COLORS["orange"] + "mauth required:unknown" in capsys.readouterr().out
    actions._render_colored_consul_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out


def test_active_rce_without_agent_config_does_not_claim_config_flags(capsys):
    from redposture_core.console import _COLORS, Console

    record = {
        "is_consul": True,
        "status": "open_no_auth",
        "anonymous_scopes": scopes((True, True, True)),
        "rce": True,
        "rce_probe_performed": True,
        "rce_probe_cleanup": "complete",
        "local_script_checks": None,
        "remote_script_checks": None,
    }
    debug_lines = actions._detail_lines(record, "txt", debug=True)
    assert any("RCE confirmed" in line for line in debug_lines)
    assert all("EnableLocalScriptChecks:True" not in line for line in debug_lines)
    assert all("EnableRemoteScriptChecks:True" not in line for line in debug_lines)

    line = actions._detect_line(record, "txt")
    actions._render_colored_consul_line(Console(no_color=False), line)
    assert "\x1b[" + _COLORS["true_red"] + "mrce:True" in capsys.readouterr().out
    actions._render_colored_consul_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out


def test_debug_and_saved_json_keep_diagnostics_without_terminal_control_codes():
    error = "upstream\n\x1b[31mfull-tail"
    record = {"is_consul": True, "anonymous_scopes": {"kv": {"ok": None, "status": 503, "error": error}}}
    debug = "\n".join(actions._detail_lines(record, "txt", debug=True))
    assert "\x1b" not in debug and "\\u001b[31mfull-tail" in debug
    encoded = json.dumps(record)
    assert "\x1b" not in encoded
    assert json.loads(encoded)["anonymous_scopes"]["kv"]["error"] == error
