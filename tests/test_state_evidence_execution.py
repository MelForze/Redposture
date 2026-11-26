"""Independent labels for command proof, denial and transport uncertainty."""

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules import rce_probe

MARKER = "REDPOSTURE_RCE_control"
CASES = [
    ("complete", {"executed": True, "exit_code": 0, "stdout": MARKER + "\n"}, True),
    ("foreign-marker", {"executed": True, "exit_code": 0, "stdout": "REDPOSTURE_RCE_foreign\n"}, None),
    ("input-echo", {"executed": True, "exit_code": 0, "stdout": "echo " + MARKER + "\n"}, None),
    ("nonzero-exit", {"executed": True, "exit_code": 7, "stdout": MARKER + "\n"}, None),
    ("missing-exit", {"executed": True, "stdout": MARKER + "\n"}, None),
    ("bool-exit", {"executed": True, "exit_code": False, "stdout": MARKER + "\n"}, None),
    ("uncompleted", {"executed": False, "exit_code": 0, "stdout": MARKER + "\n"}, None),
    ("string-completion", {"executed": "True", "exit_code": 0, "stdout": MARKER + "\n"}, None),
    ("timed-out", {"executed": True, "exit_code": 0, "stdout": MARKER + "\n", "timed_out": True}, None),
    ("definite-denial", {"status": "denied", "error": "HTTP 403"}, False),
    ("definite-unsupported", {"status": "unsupported", "error": "execution surface is disabled"}, False),
    ("unauthenticated", {"error": "kernel creation HTTP 401"}, False),
    ("transport-timeout", {"status": "timeout", "error": "response timed out"}, None),
    ("unverified", {"error": "command not verified"}, None),
    ("unsupported-wire-frame", {"error": "unsupported WebSocket frame"}, None),
    ("503-body-denial", {"error": "HTTP 503: upstream says permission denied"}, None),
    ("502-body-denial", {"error": "HTTP 502: access denied by unavailable upstream"}, None),
    ("429-body-denial", {"error": "HTTP 429: not authorized until the rate limit resets"}, None),
    ("incomplete-denial-body", {"error": "HTTP 403: permission denied", "outcome_unknown": True}, None),
    (
        "preflight-denial-body",
        {"status": "denied", "error": "metadata permission denied", "outcome_unknown": True},
        None,
    ),
]


@pytest.mark.parametrize("name,details,expected", CASES, ids=[row[0] for row in CASES])
def test_rce_proof_denial_and_unknown_have_independent_expected_labels(monkeypatch, name, details, expected):
    monkeypatch.setattr(rce_probe.secrets, "token_hex", lambda _: "control")
    ctx = SimpleNamespace(args=SimpleNamespace(execute=None, execute_timeout=30, execute_max_bytes=4096))
    prior = AuditRecord(host="qa", port=1, module="test", service="test", status="open_no_auth")
    result = rce_probe.probe_execution(ctx, prior, None, lambda *_: {"execution": details}, stateful=False)
    assert result.extra["rce"] is expected, name
    if expected is None:
        assert result.extra["rce_probe_error"]
    assert ctx.args.execute is None


@pytest.mark.parametrize("message", ["wire failed " + "x" * 400, "disk cleanup failed " + "x" * 400])
def test_inconclusive_probe_keeps_complete_reason(monkeypatch, message):
    monkeypatch.setattr(rce_probe.secrets, "token_hex", lambda _: "control")
    ctx = SimpleNamespace(args=SimpleNamespace(execute_timeout=30, execute_max_bytes=4096))
    record = AuditRecord(host="qa", port=1, module="test", service="test", status="open_no_auth")

    def failed(*_):
        raise ConnectionError(message)

    result = rce_probe.probe_execution(ctx, record, None, failed, stateful=False)
    assert result.extra["rce"] is None
    assert result.extra["rce_probe_error"] == message
