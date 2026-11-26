"""Explicit registry credentials must not inherit the anonymous origin label."""

from __future__ import annotations

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.modules.registry.stage import build_registry_plan
from redposture_core.stage_runtime import AuditCredentialRun

PRODUCTS = ("nexus", "harbor", "docker-registry")


def arguments(product: str, kind: str):
    argv = [product, "-t", "qa.invalid:8081"]
    if kind in {"basic", "combined"}:
        argv += ["-u", "qa-explicit", "-p", "qa-password"]
    if kind in {"token", "combined"}:
        argv += ["--token", "qa-explicit-token"]
    return parse_args(argv)


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("kind", ["anonymous", "basic", "token", "combined"])
def test_direct_origin_is_truthful_without_splitting_or_changing_candidates(product: str, kind: str) -> None:
    plan = build_registry_plan(arguments(product, kind), product=product)
    assert len(plan.credential_runs) == 1
    run = plan.credential_runs[0]
    assert (run.username, run.password, run.token) == (
        "qa-explicit" if kind in {"basic", "combined"} else None,
        "qa-password" if kind in {"basic", "combined"} else None,
        "qa-explicit-token" if kind in {"token", "combined"} else None,
    )
    assert run.source == ("anonymous" if kind == "anonymous" else "provided")


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("origin", ["provided", "file", "default", "custom_headers"])
def test_caller_owned_nonanonymous_origin_remains_unchanged(product: str, origin: str) -> None:
    args = arguments(product, "anonymous")
    candidate = AuditCredentialRun(username="qa-explicit", password="qa-password", source=origin)
    args._audit_credential_runs = (candidate,)
    plan = build_registry_plan(args, product=product)
    assert plan.credential_runs == (candidate,) and plan.credential_runs[0] is candidate


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("kind", ["basic", "token"])
def test_adding_defaults_does_not_change_explicit_candidate_origin(product: str, kind: str) -> None:
    plain = build_registry_plan(arguments(product, kind), product=product)
    args = arguments(product, kind)
    args.defcreds = True
    defaults = build_registry_plan(args, product=product)
    explicit = next(
        run
        for run in defaults.credential_runs
        if (run.username, run.password, run.token)
        == (plain.credential_runs[0].username, plain.credential_runs[0].password, plain.credential_runs[0].token)
    )
    assert plain.credential_runs[0].source == explicit.source == "provided"
