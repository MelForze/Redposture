"""Root listener marker observations do not inherit nested dump or SQL grants."""

from __future__ import annotations

import inspect
import json

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.oracle import parse_listener_dump
from redposture_core.modules.oracle import actions
from tests.test_stage_oracle import _args


@pytest.mark.parametrize("mode", ["normal", "restricted", "password", "unavailable"])
@pytest.mark.parametrize("cached", [False, True])
def test_root_listener_flags_keep_own_status_or_cached_observation(monkeypatch, tmp_path, mode, cached):
    text = {
        "normal": "TNSLSNR for Linux: Version23.0.0",
        "restricted": "TNS-01194 (ERR=1194)",
        "password": "TNS-01169: The listener has not recognized the password",
        "unavailable": "",
    }[mode]
    expected = (None, None) if mode == "unavailable" else (mode == "restricted", mode == "password")
    parsed = parse_listener_dump({"ok": mode != "unavailable", "text": text})
    calls = []

    def status(_host, _port, command, **_kwargs):
        calls.append(command)
        return {
            "ok": mode != "unavailable",
            "text": text,
            "error": "connection reset - full-tail" if mode == "unavailable" else None,
            "listener_restricted": parsed["listener_restricted"],
            "listener_password_protected": parsed["listener_password_protected"],
        }

    monkeypatch.setattr(actions, "tns_listener_command", status)
    monkeypatch.setattr(actions, "_open_client", lambda *_a, **_k: pytest.fail("no credential operation requested"))
    monkeypatch.setattr(actions, "_probe_listener_targets", lambda *_a, **_k: [])
    monkeypatch.setattr(actions, "tns_service_fingerprint", lambda *_a, **_k: False)
    options = vars(_args())
    options.update(
        host="127.0.0.1",
        port=1521,
        protocol="tcp",
        service=None,
        sid=None,
        credential_candidates=[],
        dump_rows=False,
        dump_limit=None,
    )
    if cached:
        options["probe_state"] = {
            "oracle_detection": {
                "listener_targets": [],
                "listener_reachable": mode != "unavailable",
                "protocol": "tcp",
                "service": None,
                "sid": None,
                "auth_target": False,
                "auth_probes": [],
                "listener_restricted": expected[0],
                "listener_password_protected": expected[1],
            }
        }
    signature = inspect.signature(actions._audit_oracle_host)
    result = actions._audit_oracle_host(
        **{
            name: options[name]
            for name, parameter in signature.parameters.items()
            if name in options or parameter.default is inspect.Parameter.empty
        }
    )
    public = AuditRecord.from_mapping(result, module="oracle").to_dict()
    file = tmp_path / "result.json"
    file.write_text(json.dumps(public))
    saved = json.loads(file.read_text())
    assert saved["listener_restricted"] is expected[0]
    assert saved["listener_password_protected"] is expected[1]
    assert saved.get("provided_credentials_ok") is not True
    assert not saved.get("credential_attempts")
    assert calls == ([] if cached else ["status"])
    assert saved.get("listener_dump") is None
    assert "\x1b" not in file.read_text() and "object at" not in file.read_text()
