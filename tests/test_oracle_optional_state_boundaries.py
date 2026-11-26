"""Oracle protocol observations and optional outcomes have distinct scopes.

Only local fake transports/clients are used. No database or OS command is run;
these cases never promote a legacy method ACK into independently confirmed RCE.
"""

from __future__ import annotations

import base64
import inspect
import json
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.oracle import classify_nne_policy
from redposture_core.modules.oracle import actions
from tests.test_stage_oracle import _args


@pytest.mark.parametrize("status,auth_required", [("accepted", None), ("available", True), ("restricted", True)])
def test_listener_child_aliases_keep_descriptor_scope_without_credential_proof(monkeypatch, status, auth_required):
    rows = [
        {
            "protocol": "tcp",
            "service": "qa-service",
            "sid": None,
            "status": status,
            "exists": True,
            "auth_required": auth_required,
        },
        {
            "protocol": "tcp",
            "service": None,
            "sid": "qa-sid",
            "status": status,
            "exists": True,
            "auth_required": auth_required,
        },
        {"protocol": "tcp", "service": "foreign", "sid": None, "status": "fail", "exists": None, "auth_required": None},
    ]
    probe = {
        "oracle_detection": {
            "listener_targets": rows,
            "listener_reachable": True,
            "protocol": "tcp",
            "service": "qa-service",
            "sid": None,
            "auth_target": True,
            "auth_probes": rows[:2],
        }
    }
    monkeypatch.setattr(actions, "_open_client", lambda *_a, **_k: pytest.fail("no credential attempt requested"))
    monkeypatch.setattr(actions, "tns_listener_command", lambda *_a, **_k: pytest.fail("cached detection is reused"))
    options = vars(_args())
    options.update(host="qa.invalid", credential_candidates=[], dump_rows=False, dump_limit=None, probe_state=probe)
    parameters = inspect.signature(actions._audit_oracle_host).parameters
    kwargs = {
        name: options[name]
        for name, item in parameters.items()
        if name in options or item.default is inspect.Parameter.empty
    }
    result = actions._audit_oracle_host(**kwargs)
    public = json.loads(json.dumps(AuditRecord.from_mapping(result, module="oracle").to_dict()))
    assert public["listener_services"] == [rows[0]]
    assert public["listener_sids"] == [rows[1]]
    for field in ("listener_services", "listener_sids"):
        assert public[field][0]["exists"] is True
        assert public[field][0]["status"] == status
        assert public[field][0]["auth_required"] is auth_required
    assert public["auth_required"] is auth_required
    assert result["credential_attempts"] == []
    assert "credential_attempts" not in public  # AuditRecord omits an empty typed ledger.
    assert public.get("provided_credentials_ok") is not True


@pytest.mark.parametrize("restricted", [False, True])
def test_listener_dump_marker_absence_preserves_response_errors(monkeypatch, restricted):
    message = "controlled no-response error " + "x" * 600
    response = {"ok": restricted, "text": "(ERR=1194)" if restricted else "", "error": None if restricted else message}
    calls = []

    def command(_host, _port, name, **_kwargs):
        calls.append(name)
        return dict(response)

    monkeypatch.setattr(actions, "tns_listener_command", command)
    result = actions._probe_listener_dump("qa.invalid", 1521, 1, protocol="tcp", insecure=False)
    assert calls == ["status", "services"]
    assert result["status_ok"] is result["services_ok"] is result["ok"] is restricted
    assert result["listener_restricted"] is result["summary"]["restricted"] is restricted
    assert result["listener_password_protected"] is result["summary"]["password_protected"] is False
    assert result["status_error"] == result["services_error"] == (None if restricted else message)
    # No parsed marker means no protection observation; unavailable is not no-auth.
    assert "auth_required" not in result


@pytest.mark.parametrize("tcp,tcps", [(None, None), (True, False)])
def test_missing_nne_banners_are_unknown_not_plaintext_or_strong(tcp, tcps):
    result = classify_nne_policy(tcp_available=tcp, tcps_available=tcps, banners=[])
    assert result["status"] == "unknown"
    assert result["encrypted"] is result["crypto_checksum"] is result["weak"] is False
    assert result["tcp_available"] is tcp and result["tcps_available"] is tcps
    assert result["banners"] == [] and result["weak_reasons"] == []
    assert result["transport_observation"] == ("tcp_only" if tcp else "none")
    assert not {"plaintext", "certificate_verified", "auth_required"} & result.keys()


def _capture(exit_code, *, truncated=False):
    body = b"x" * 8192 if truncated else b"qa-output\n"
    return "\n".join(
        [
            f"RP:control:STATUS:{exit_code}",
            f"RP:control:STDOUT:{9000 if truncated else len(body)}",
            base64.b64encode(body).decode("ascii"),
            "RP:control:ENDSTDOUT",
            "RP:control:STDERR:0",
            "",
            "RP:control:ENDSTDERR",
            "RP:control:END",
        ]
    )


@pytest.mark.parametrize("case", ["exit_zero", "exit_nonzero", "incomplete_capture", "cleanup_failed_truncated"])
def test_scheduler_capture_flags_remain_separate_from_ack_and_cleanup(monkeypatch, case):
    monkeypatch.setattr(actions.secrets, "token_hex", lambda _size: "control")
    calls = []
    payload = {
        "ok": True,
        "output_available": True,
        "cleanup_ok": case != "cleanup_failed_truncated",
        "output": "partial frame"
        if case == "incomplete_capture"
        else _capture(7 if case == "exit_nonzero" else 0, truncated=case == "cleanup_failed_truncated"),
    }

    class Client:
        def scheduler_exec(self, command, *, capture_output=False):
            assert capture_output and "RP:control:STATUS" in command
            calls.append("scheduler")
            return dict(payload)

        def java_exec(self, _command):
            pytest.fail("an acknowledged or ambiguous scheduler result must not be replayed")

    result = actions._run_oracle_exec(Client(), "echo qa-output", "auto")
    public = json.loads(json.dumps(AuditRecord.from_mapping({"exec_result": result}, module="oracle").to_dict()))[
        "exec_result"
    ]
    assert calls == ["scheduler"] and public["method"] == "scheduler"
    assert public["cleanup_ok"] is payload["cleanup_ok"]
    if case == "incomplete_capture":
        assert public["ok"] is True  # legacy ACK, deliberately not a completed-command verdict
        assert public["outcome_unknown"] is True and public["output_available"] is False
        assert public["output"] is None and "incomplete capture" in public["capture_error"]
        assert "exit_code" not in public and "output_truncated" not in public
    else:
        assert public["exit_code"] == (7 if case == "exit_nonzero" else 0)
        assert public["ok"] is (case != "exit_nonzero")
        assert public["output_available"] is True
        assert public["output_truncated"] is (case == "cleanup_failed_truncated")
        assert public.get("outcome_unknown") is not True
    assert "rce" not in public


@pytest.mark.parametrize("case", ["first_failure", "prefix_failure", "chunk_cap"])
def test_file_download_prefix_cap_and_local_resume_metadata(tmp_path, case):
    target = tmp_path / "owned.txt"
    if case == "prefix_failure":
        target.write_text("old", encoding="utf-8")
    responses = (
        [{"ok": False, "error": "read unavailable"}]
        if case == "first_failure"
        else [{"ok": True, "data": "next"}, {"ok": False, "error": "prefix interrupted"}]
    )
    calls = []

    def read(_path, *, offset, amount):
        calls.append((offset, amount))
        return responses.pop(0)

    result = actions._download_oracle_file(
        SimpleNamespace(_read_directory_file_chunk=read),
        "/qa/owned.txt",
        str(target),
        fs_mode="directory",
        chunk_size=4,
        max_chunks=1 if case == "chunk_cap" else 3,
    )
    assert result["ok"] is False
    if case == "first_failure":
        assert result["bytes"] == result["resume_offset"] == 0
        assert "partial" not in result and "resumed" not in result
        assert target.read_text(encoding="utf-8") == "" and calls == [(0, 4)]
    else:
        assert result["partial"] is True
        assert result["resumed"] is (case == "prefix_failure")
        assert result["resume_offset"] == (3 if case == "prefix_failure" else 0)
        assert target.read_text(encoding="utf-8") == ("oldnext" if case == "prefix_failure" else "next")
        assert result["bytes"] == len(target.read_bytes())
        assert result["error"] == (
            "prefix interrupted" if case == "prefix_failure" else "download chunk limit reached before EOF"
        )
    assert "remote_identity_verified" not in result and "can_read_files" not in result


@pytest.mark.parametrize("positive", [False, True])
def test_privilege_plan_and_nested_method_ack_do_not_become_rce(positive):
    findings = [{"result": positive, "severity": "HIGH", "title": "CREATE JOB / DBMS_SCHEDULER path"}]
    plan = actions._build_privesc_chain(findings)
    calls = []
    acknowledged = {"ok": True, "output_available": False, "cleanup_ok": False}

    def scheduler(_command, *, capture_output=False):
        calls.append(capture_output)
        return dict(acknowledged)

    client = SimpleNamespace(current_context=lambda: {}, scheduler_exec=scheduler)
    result = actions._execute_privesc_chain(client, plan)
    if positive:
        assert len(plan) == 1 and plan[0]["actionable"] is True
        assert calls == [True]
        assert result == [{"path": "scheduler_rce", "ok": True, "result": acknowledged}]
        assert "exit_code" not in result[0]["result"]
    else:
        assert plan == result == calls == []
    assert not any("rce" in row for row in result)
