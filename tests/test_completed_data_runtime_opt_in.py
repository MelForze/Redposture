"""Data-frontier resources are opt-in; other module contexts stay untouched."""

from __future__ import annotations

import pytest

from redposture_core.module_registry import AUDIT_MODULE_NAMES
from redposture_core.stage_runtime import AuditCredentialRun
from tests.test_state_evidence_runtime_lifecycle import make_runner


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_only_opted_in_specs_can_open_completed_data_resources(module):
    runner = make_runner(module, 1234)
    enabled = module in {"jenkins", "mongodb"}
    assert callable(runner.spec.materialize_completed_data_checkpoint) is enabled
    assert callable(runner.spec.close_completed_data_checkpoint) is enabled
    detect = runner._ctx(
        "owned", 1234, None, AuditCredentialRun(), phase="detect", run_deep_checks=False, debug_emit=None
    )
    assert detect.open_completed_data_checkpoint is None
    if not enabled:
        data = runner._ctx(
            "owned", 1234, None, AuditCredentialRun(), phase="data", run_deep_checks=True, debug_emit=None
        )
        assert data.open_completed_data_checkpoint is None
