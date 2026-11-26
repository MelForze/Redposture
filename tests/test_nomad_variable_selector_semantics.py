"""Execution selectors do not narrow the explicit discover namespace.

Controlled execute stub exists only to complete the actual data_record caller;
no command, job, allocation or network execution is performed by these cases.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.modules.nomad import actions, execution, policy
from tests.test_nomad_variables_discovery import SECRET, Pool, response, rows, variable

ALLOCATION = "0d9f5ac2-dc49-484c-8a2c-39f6315ff9b4"


@pytest.mark.parametrize("task", [None, "worker"])
@pytest.mark.parametrize("namespace", ["default", "team"])
def test_actual_execute_selector_preserves_explicit_discover_namespace(
    monkeypatch: pytest.MonkeyPatch, task: str | None, namespace: str
) -> None:
    flags = [
        "nomad",
        "-t",
        "http://qa.invalid:4646",
        "--discover",
        "--namespace",
        namespace,
        "--token",
        "own-token",
        "--execute",
        "printf qa",
        "--allocation",
        ALLOCATION,
    ]
    if task:
        flags += ["--task", task]
    args = parse_args(flags)
    errors: list[str] = []
    assert policy.validate_args(args, SimpleNamespace(error=errors.append)) is None
    assert errors == []
    pool = Pool(
        [response([{"Namespace": namespace, "Path": "app"}])],
        {(namespace, "app"): response(variable("app", namespace=namespace))},
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=4646,
        args=args,
        credential=SimpleNamespace(token="own-token"),
        lifecycle_state=SimpleNamespace(http=pool),
    )
    executed: list[bool] = []

    def finish_requested_execution(current: Any, prior: dict[str, Any]) -> dict[str, Any]:
        assert current is ctx and current.args.allocation == ALLOCATION and current.args.task == task
        assert any(path == "/v1/var/app" for path, _, _ in pool.calls), "discover occurs before separate execute hook"
        executed.append(True)
        return {"command": "printf qa", "executed": True, "status": "ok", "stdout": "qa", "stderr": "", "exit_code": 0}

    monkeypatch.setattr(execution, "execute", finish_requested_execution)
    result = actions.data_record(
        ctx, {"api_endpoint": "http://qa.invalid", "status": "valid_credentials", "token_valid": True}
    )
    assert executed == [True]
    assert rows(result)["nomad.variable_items"]["read"] == 1
    assert result["content_discovery"]["status"] == "complete"
    assert [item["value"] for item in result["content_discovery"]["findings"]] == [SECRET]
    assert all(query["namespace"] == [namespace] for _, query, _ in pool.calls)


def test_legacy_internal_job_exclusion_does_not_make_selected_job_scope_partial() -> None:
    pool = Pool([response([])], {})
    debug: list[str] = []
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=4646,
        args=SimpleNamespace(discover=True, discover_time=30, namespace="default", job="legacy-internal"),
        credential=None,
        lifecycle_state=SimpleNamespace(http=pool),
        debug_emit=debug.append,
    )
    result = actions.data_record(ctx, {"api_endpoint": "http://qa.invalid"})
    assert result["content_discovery"]["status"] == "complete"
    assert result["content_discovery"]["partial_reasons"] == []
    assert rows(result)["nomad.variable_catalog_pages"]["requested"] == 0
    assert rows(result)["nomad.variable_items"]["requested"] == 0
    assert not any(path.startswith("/v1/var") for path, _, _ in pool.calls)
    assert any("scope" in line and "job" in line for line in debug)


@pytest.mark.parametrize("flags", [["--allocation", ALLOCATION], ["--task", "worker"]])
def test_execution_selectors_are_not_accepted_as_discovery_scope_without_execution(flags: list[str]) -> None:
    args = parse_args(["nomad", "-t", "http://qa.invalid:4646", "--discover", *flags])
    errors: list[str] = []
    assert policy.validate_args(args, SimpleNamespace(error=errors.append)) == 2
    assert errors == ["--allocation and --task require --execute or --os-shell"]
