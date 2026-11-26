"""Independently labelled per-RPC outcomes, distinct from endpoint policy."""

import json

import pytest

from redposture_core.console import Console
from redposture_core.modules.grpc import actions


# https://grpc.io/docs/guides/status-codes/
# https://github.com/grpc/grpc/blob/master/doc/health-checking.md
# Reflection's embedded NOT_FOUND is a complete reply to the symbol probe.
@pytest.mark.parametrize(
    ("status", "plain", "credentialed"),
    [
        (0, "anonymous", "authenticated"),
        (1, "unknown", "unknown"),
        (2, "unknown", "unknown"),
        (3, "unknown", "unknown"),
        (4, "unknown", "unknown"),
        (5, "anonymous", "authenticated"),
        (6, "unknown", "unknown"),
        (7, "auth_required", "auth_required"),
        (8, "unknown", "unknown"),
        (9, "unknown", "unknown"),
        (10, "unknown", "unknown"),
        (11, "unknown", "unknown"),
        (12, "unsupported", "unsupported"),
        (13, "unknown", "unknown"),
        (14, "unknown", "unknown"),
        (15, "unknown", "unknown"),
        (16, "auth_required", "auth_required"),
        (None, "unknown", "unknown"),
    ],
)
def test_rpc_response_is_not_endpoint_wide_auth_policy(status, plain, credentialed):
    assert actions._access_from_grpc_status(status) == plain
    assert actions._access_from_grpc_status(status, used_credentials=True) == credentialed
    assert actions._auth_attempt_success(status, True) is (status in (0, 5))
    assert actions._auth_attempt_success(status, False) is False


@pytest.mark.parametrize("invalid", [True, False, "0", "7", "16", 0.0, [], {}])
def test_invalid_status_does_not_become_completed_access(invalid):
    assert actions._access_from_grpc_status(invalid) == "unknown"
    assert actions._auth_attempt_success(invalid, True) is False


def test_explicit_unsupported_method_is_distinct_from_missing_rpc_status():
    assert actions._access_from_grpc_status(None, supported=False) == "unsupported"
    assert actions._access_from_grpc_status(None, supported=None) == "unknown"


@pytest.mark.parametrize("field", ["health_access", "reflection_access", "invoke_access"])
@pytest.mark.parametrize("state,color", [("authenticated", "true_red"), ("unknown", "orange")])
def test_scope_access_colors_follow_airflow_palette(field, state, color):
    payload = f"Health ({field}:{state})"
    value = f"({field}:{state})"
    start = payload.index(value)
    assert (start, start + len(value), color) in actions._grpc_marker_color_spans(payload)


@pytest.mark.parametrize(
    ("current", "observed", "expected"),
    [
        ("anonymous", "unknown", "anonymous"),
        ("unknown", "auth_required", "auth_required"),
        ("authenticated", "unknown", "authenticated"),
        ("auth_required", "authenticated", "authenticated"),
        ("anonymous", "auth_required", "mixed"),
        ("auth_required", "anonymous", "mixed"),
        ("not_tested", "unknown", "unknown"),
    ],
)
def test_merging_rpc_observations_preserves_completed_proof(current, observed, expected):
    assert actions._merge_access(current, observed) == expected


@pytest.mark.parametrize("state", [True, False, None])
def test_reflection_and_health_unknown_rendering_and_plain_json(state, capsys):
    record = {
        "host": "localhost",
        "port": 50051,
        "status": "detected",
        "analysis_performed": True,
        "reflection_enabled": state,
        "health_supported": state,
        "reflection_access": "unknown",
        "health_access": "unknown",
        "error": "fixture unavailable",
    }
    detect = actions._format_detect_record(record, "txt")
    health = next(line for line in actions._format_detail_records(record, "txt") if "Health (supported:" in line)
    for line in (detect, health):
        assert "\x1b" not in line
        assert actions._render_colored_grpc_line(Console(no_color=True), line)
        assert "\x1b" not in capsys.readouterr().out
    structured = [json.loads(line) for line in actions._format_detail_records(record, "json")]
    reflected = next(row for row in structured if row["type"] == "grpc_reflection_services")
    health_record = next(row for row in structured if row["type"] == "grpc_health_checks")
    assert reflected["reflection_enabled"] is state and health_record["health_supported"] is state
    assert reflected["reflection_access"] == health_record["health_access"] == "unknown"
    if state is None:
        for line, needle in ((detect, "reflection:unknown"), (health, "supported:unknown")):
            assert actions._render_colored_grpc_line(Console(no_color=False), line)
            assert "\x1b[1;38;5;208m" + needle + "\x1b[0m" in capsys.readouterr().out
