"""UNRUN actual CLI hook: allocation metadata read is not exec authorization.

No execution, jobs, WebSocket, real transport or production replacement.
Only existing HTTP pool is controlled; legitimate namespace/UUID selectors.
"""

import json
from types import SimpleNamespace as NS

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.nomad.stage import build_nomad_spec

ALLOC = "bd0fa136-50de-4eaf-9014-a2b01f57d330"


@pytest.mark.parametrize(
    "selected_allocation,http_status,expected",
    [(True, 401, None), (True, 403, None), (True, 503, None), (False, 403, False)],
    ids=["allocation-read401", "allocation-read403", "allocation-read503", "job-register403"],
)
def test_actual_nomad_probe_does_not_infer_exec_denial_from_metadata_read(selected_allocation, http_status, expected):
    calls = []

    class Pool:
        def request(self, method, url, **kwargs):
            calls.append((method, url))
            if selected_allocation:
                assert method == "GET" and f"/v1/allocation/{ALLOC}?namespace=default" in url
                assert kwargs.get("body") is None
            else:
                assert method == "POST" and url.endswith("/v1/jobs?namespace=default")
                assert json.loads(kwargs["body"])["Job"]["ID"].startswith("redposture-execute-")
            return HttpResponse(http_status, b'{"error":"controlled rejection"}', {"Content-Type": "application/json"})

    flags = ["--allocation", ALLOC, "--task", "app"] if selected_allocation else []
    args = parse_args(["nomad", "-t", "http://qa.invalid:4646", "--execute", "printf qa", *flags])
    ctx = NS(args=args, credential=NS(token="verified-input"), lifecycle_state=NS(http=Pool()), debug_emit=None)
    prior = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 4646,
            "status": "valid_credentials",
            "is_nomad": True,
            "token_valid": True,
            "provided_credentials_ok": True,
            "api_endpoint": "http://qa.invalid:4646",
            "rce": None,
        },
        module="nomad",
        service="nomad",
    )
    hook = build_nomad_spec(args).rce_probe
    assert hook is not None
    public = hook(ctx, prior).to_dict()
    assert public["rce"] is expected
    assert public["rce_probe_performed"] is True
    assert "HTTP " + str(http_status) in public["rce_probe_error"]
    assert len(calls) == 1, "Only current metadata/register request; no retry/WebSocket/start/cleanup mutation"
    assert args.execute == "printf qa" and args.allocation == (ALLOC if selected_allocation else None)
