"""The same account with a different password must get its own verifier result."""

from __future__ import annotations

import importlib
import ipaddress
import json
from dataclasses import replace

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
from scripts.performance_contracts import accepted_claim, credential_summary
from scripts.performance_http_fixtures import profile_pair
from scripts.profile_module_performance import BASE_IP, Fixture, module_options
from tests.test_state_evidence_http_auth_faults import MODULES


@pytest.mark.parametrize("module", MODULES)
@pytest.mark.parametrize("valid_first", [True, False])
def test_two_passwords_keep_independent_verification_in_one_runtime(module, valid_first, record_property):
    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peer = Fixture(module, {index: "positive"}, 0, False, mode="credentials", auth_case="valid", bind_host="127.0.0.1")
    runner = None
    try:
        args = parse_args(
            module_options(module, "credentials", f"http://127.0.0.1:{peer.port}", 0.3, auth_case="valid")
            + ["--format", "json", "--workers", "1"]
        )
        stage = importlib.import_module(f"redposture_core.modules.{module}.stage")
        spec = getattr(stage, f"build_{module}_spec")(args)
        spec = replace(spec, continue_after_credential_success=True, continue_after_credential_error=True)
        plan = getattr(stage, f"build_{module}_plan")(args)
        username, password = profile_pair(module, "credentials", "valid")
        correct = AuditCredentialRun(username, password, source="file")
        incorrect = AuditCredentialRun(username, "wrong:password-with-full-tail", source="file")
        plan = replace(plan, credential_runs=(correct, incorrect) if valid_first else (incorrect, correct))
        runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
        result = runner.run_plan(plan)
        assert result.detected_count == 1 and len(result.records) == 1
        record = result.records[0]
        record_property("record", json.dumps(record, default=str, sort_keys=True))
        attempts = record.get("attempted_credentials")
        assert isinstance(attempts, list) and len(attempts) == 2, record
        indexed = {(row["username"], row["password"]): row for row in attempts}
        assert len(indexed) == 2
        assert accepted_claim(indexed[(username, password)]) is True
        assert accepted_claim(indexed[(username, incorrect.password)]) is False
        assert credential_summary({"attempted_credentials": [indexed[(username, password)]]})["invalid"] == 0
        assert credential_summary({"attempted_credentials": [indexed[(username, incorrect.password)]]})["invalid"] == 1
        assert credential_summary(record)["invalid"] == 1, record
        assert credential_summary(record)["duplicate_attempts"] == 0
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()
