"""Constrained-proxy wire/SDK alternatives retain proof from both attempts.

Proxy eligibility prevents a native-seed ancestor from entering both real
alternatives. Injecting that private seed into a proxied embedding is not a
supported path and can count its shared diagnostic observations twice.
"""

from types import SimpleNamespace

import pytest

from redposture_core import stage_scan
from redposture_core.audit_models import AuditRecord
from redposture_core.clients import mongodb, scan_mongodb_wire
from redposture_core.detect_failures import DetectFailureEvidence, structured_timeout_seen
from redposture_core.stage_runtime import _AuditDetectOutcome
from redposture_core.targeting import ScanTargetSpec


@pytest.mark.parametrize("wire_found,sdk_found", [(False, False), (False, True), (True, False), (True, True)])
def test_mongo_proxy_alternatives_merge_proof_after_selecting_identity(monkeypatch, wire_found, sdk_found):
    calls = []

    def outcome(found, name, timeout):
        record = AuditRecord(
            host="qa.invalid",
            port=27017,
            module="mongodb",
            service="mongodb",
            status="open_no_auth" if found else "fail",
            extra={"is_mongodb": found, "selected": name},
        )
        evidence = DetectFailureEvidence("mongodb")
        evidence.observe(TimeoutError("redacted") if timeout else ConnectionRefusedError("refused"), name)
        return _AuditDetectOutcome(record=evidence.attach(record))

    wire = outcome(wire_found, "wire", not wire_found or sdk_found)
    sdk = outcome(sdk_found, "sdk", wire_found and not sdk_found)
    results = iter([wire, sdk])

    class Runner:
        def __init__(self, **_kwargs):
            pass

        def _run_detect_with_state(self, host, port, target, _debug):
            assert (host, port) == ("qa.invalid", 27017)
            calls.append("wire" if mongodb._SCAN_FACTORY.get() is not None else "sdk")
            return next(results)

        def _is_detected(self, record):
            return record.extra["is_mongodb"]

        def _close_all_lifecycle_states(self):
            calls.append("cleanup")

    monkeypatch.setattr(stage_scan, "AuditCommandRunner", Runner)
    monkeypatch.setattr(stage_scan, "_stage_spec", lambda *_: SimpleNamespace())
    monkeypatch.setattr(scan_mongodb_wire, "ScanMongoFactory", lambda _proxy: SimpleNamespace(needs_sdk=True))
    monkeypatch.setattr(stage_scan, "_stage_probe_result", lambda _m, _h, _p, _t, _r, selected: selected.record)
    ns = SimpleNamespace(_proxy_config=object(), timeout=0.5, retries=0)
    before = vars(ns).copy()
    target = ScanTargetSpec("qa.invalid", explicit_port=27017)
    record = stage_scan._stage_probe("mongodb", ns, "qa.invalid", 27017, target, None)
    assert calls == ["wire", "cleanup", "sdk", "cleanup"]
    assert vars(ns) == before
    assert mongodb._SCAN_FACTORY.get() is None
    assert record.extra["selected"] == ("wire" if wire_found and not sdk_found else "sdk")
    assert structured_timeout_seen(record) is True
    proof = record.extra["detect_retry_evidence"]
    assert proof["counts"] == {"timeout": 1, "connection_failure": 1}
    assert proof["operations"] == {"wire": 1, "sdk": 1}


@pytest.mark.parametrize("guard", ["namespace", "active_proxy"])
def test_proxy_eligibility_prevents_native_seed_ancestor(monkeypatch, guard):
    from redposture_core.network_proxy import ProxySocketPatch

    def forbidden(*_args):
        pytest.fail("a proxied job must not prepare any native detector")

    monkeypatch.setattr(stage_scan, "_stage_spec", forbidden)
    ns = SimpleNamespace()
    if guard == "namespace":
        ns._proxy_config = object()
    else:
        monkeypatch.setattr(ProxySocketPatch, "_active_proxy", object())
    before = vars(ns).copy()
    assert stage_scan._native_detection_eligibility("mongodb", ns, 32) == (False, "runtime_guard")
    assert vars(ns) == before
