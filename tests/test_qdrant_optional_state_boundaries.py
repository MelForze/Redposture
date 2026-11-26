"""Optional Qdrant handler/validation hints never establish a write/RCE grant.

All HTTP is served by local fixture objects; no network or product action runs.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.qdrant import actions


def _public(record):
    return json.loads(json.dumps(AuditRecord.from_mapping(record, module="qdrant").to_dict()))


def _context(monkeypatch, callback):
    requests = []

    class Pool:
        def request(self, method, url, **kwargs):
            request = {"method": method, "path": urlsplit(url).path, **kwargs}
            requests.append(request)
            return callback(request)

    state = actions.QdrantLifecycleState(
        http=Pool(),
        scheme="http",
        host="qa.invalid",
        port=6333,
        action_headers={"api-key": "owned-reader-key"},
        action_source="api_key",
    )
    monkeypatch.setattr(actions._THREAD_LOCAL_TRANSPORT, "state", state, raising=False)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6333,
        args=SimpleNamespace(timeout=1, discover=False),
        credential=SimpleNamespace(token="owned-reader-key"),
        lifecycle_state=state,
    )
    return ctx, requests


def _response(status, payload):
    return HttpResponse(status=status, headers={}, body=json.dumps(payload).encode("utf-8"))


@pytest.mark.parametrize("helper", ["edit", "logger"])
def test_optional_probe_rejects_incomplete_success_body_through_actual_http_helper(monkeypatch, helper):
    _, requests = _context(
        monkeypatch,
        lambda _request: HttpResponse(status=200, headers={}, body=b'{"result":true', truncated=True),
    )
    if helper == "edit":
        result = actions._qdrant_edit_probe_empty_patch("qa.invalid", 6333, 1, "qa-owned")
    else:
        result = actions._qdrant_logger_endpoint_probe("qa.invalid", 6333, 1)
    output = _public({f"{helper}_probe": result})[f"{helper}_probe"]
    assert len(requests) == 1
    assert output["status"] == 0 and output["error"] == "HTTP response exceeds limit"
    assert output["ok"] is output["reachable"] is output["validation_only"] is False
    assert output["response_raw"] is None
    if helper == "logger":
        assert output["blocked"] is False  # unavailable is neither allowed nor a verified denial
    assert "can_write" not in output and "rce" not in output


def test_reader_edit_denial_and_logger_parser_response_stay_independent_at_caller(monkeypatch):
    def reply(request):
        if request["method"] == "PATCH":
            return _response(403, {"status": {"error": "Forbidden: Global manage access is required"}})
        assert request["method"] == "POST" and request["path"] == "/logger"
        return _response(400, "invalid enabled type")

    ctx, requests = _context(monkeypatch, reply)
    prior = {
        "collections": ["qa-first"],
        "collections_count": 1,
        "version": "1.15.5",
        "provided_credentials_ok": True,
        "auth_required": True,
        "status": "open_auth",
    }
    result = actions.collect_qdrant_data(
        ctx,
        AuditRecord.from_mapping(prior, module="qdrant"),
        {"collection_name": None, "dump_requested": False, "dump_limit": None, "ssrf_urls": []},
    )
    output = _public(result)
    assert [(r["method"], r["path"]) for r in requests] == [("PATCH", "/collections/qa-first"), ("POST", "/logger")]
    assert all(r["headers"]["api-key"] == "owned-reader-key" for r in requests)
    assert json.loads(requests[0]["body"]) == {}
    assert json.loads(requests[1]["body"])["on_disk"]["enabled"] == "redposture-probe-invalid-type"
    assert output["edit_probe"]["status"] == 403 and output["edit_probe"]["ok"] is False
    logger = output["logger_probe"]
    assert logger["status"] == 400 and logger["reachable"] is logger["validation_only"] is True
    assert logger["ok"] is logger["blocked"] is False
    assert output["edit_probe"]["source"] == logger["source"] == "api_key"
    hint = output["ghsa_f632_vm87_2m2f"]
    assert hint["version_affected"] is hint["logger_reachable"] is True
    assert hint["logger_blocked"] is False and hint["assessment"] == "potentially_vulnerable"
    assert output["provided_credentials_ok"] is True  # own previously established key proof, not logger feedback
    assert "rce" not in output and "can_write" not in output


@pytest.mark.parametrize("probe", [None, {}])
def test_assessment_distinguishes_unobserved_and_empty_probe_without_inventing_applicability(probe):
    result = actions._qdrant_assess_ghsa_f632_vm87_2m2f(version="unknown", logger_probe=probe)
    output = _public({"ghsa_f632_vm87_2m2f": result})["ghsa_f632_vm87_2m2f"]
    assert output["version_affected"] is None and output["parsed_version"] is None
    expected = None if probe is None else False
    assert output["logger_reachable"] is output["logger_blocked"] is expected
    assert output["logger_status"] is None and output["assessment"] == "unknown"
    assert "rce" not in output and "can_write" not in output


@pytest.mark.parametrize("explicit_target", [False, True])
def test_optional_target_and_validation_flags_are_request_and_response_metadata(monkeypatch, explicit_target):
    ctx, requests = _context(monkeypatch, lambda _request: _response(422, {"status": {"error": "invalid payload"}}))
    result = actions.collect_qdrant_data(
        ctx,
        {"collections": ["qa-first", "qa-second"] if explicit_target else [], "version": "unknown"},
        {
            "collection_name": "qa-selected" if explicit_target else None,
            "dump_requested": False,
            "dump_limit": None,
            "ssrf_urls": [],
        },
    )
    output = _public(result)
    if explicit_target:
        assert [(r["method"], r["path"]) for r in requests] == [
            ("PATCH", "/collections/qa-selected"),
            ("POST", "/logger"),
        ]
        assert output["edit_probe"]["collection"] == "qa-selected"
        assert output["edit_probe"]["validation_only"] is True and output["edit_probe"]["ok"] is False
    else:
        assert [(r["method"], r["path"]) for r in requests] == [("POST", "/logger")]
        assert output.get("edit_probe") is None
    logger = output["logger_probe"]
    assert logger["probe_mode"] == "invalid_payload_noop" and logger["validation_only"] is True
    assert logger["reachable"] is True and logger["blocked"] is logger["ok"] is False
    assert logger["source"] == "api_key"
    assert output["ghsa_f632_vm87_2m2f"]["version_affected"] is None
    assert output["ghsa_f632_vm87_2m2f"]["assessment"] == "logger_reachable_version_unknown"
