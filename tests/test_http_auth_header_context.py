"""Header provenance must not reveal values or change wire precedence."""

from __future__ import annotations

import dataclasses
import json

import pytest

from redposture_core.http_headers import custom_http_headers, http_auth_header_context, merge_custom_http_headers


@pytest.mark.parametrize(
    "name",
    [
        "Authorization",
        "Cookie",
        "api-key",
        "X-API-Key",
        "PRIVATE-TOKEN",
        "X-Vault-Token",
        "X-Consul-Token",
        "X-Nomad-Token",
    ],
)
def test_different_credential_header_has_separate_owner_without_exposing_values(name: str) -> None:
    with custom_http_headers([(name, "fixed-private-value")]):
        context = http_auth_header_context({name.upper(): "submitted-private-value"})
        wire = merge_custom_http_headers({name.upper(): "submitted-private-value"})
    assert context.custom_header_names == context.replaced_header_names == (name.lower(),)
    assert context.matches_intended_credentials is False
    assert wire == {name: "fixed-private-value"}
    assert "private-value" not in repr(context) + json.dumps(dataclasses.asdict(context))


@pytest.mark.parametrize("name", ["Authorization", "api-key", "Cookie"])
def test_same_value_is_not_a_different_submitted_credential(name: str) -> None:
    with custom_http_headers([(name, "same")]):
        context = http_auth_header_context({name.lower(): "same"})
    assert context.custom_header_names == (name.lower(),)
    assert not context.replaced_header_names
    assert context.matches_intended_credentials is True


def test_additional_auth_carrier_is_not_anonymous_or_proof_of_a_builtin_key() -> None:
    with custom_http_headers([("Authorization", "Bearer fixed")]):
        context = http_auth_header_context({"api-key": "provided"})
    assert context.custom_header_names == ("authorization",)
    assert not context.replaced_header_names
    assert context.matches_intended_credentials is False


def test_neutral_headers_do_not_change_identity() -> None:
    with custom_http_headers([("X-Tenant", "qa"), ("Accept", "application/json")]):
        context = http_auth_header_context({"api-key": "provided"})
    assert not context.custom_header_names and not context.replaced_header_names
    assert context.matches_intended_credentials is True


def test_repeated_names_and_nested_scopes_follow_actual_merge() -> None:
    with custom_http_headers([("api-key", "first"), ("API-KEY", "last")]):
        assert http_auth_header_context({"api-key": "last"}).matches_intended_credentials
        assert merge_custom_http_headers({"api-key": "provided"}) == {"API-KEY": "last"}
        with custom_http_headers([("X-Tenant", "qa")]):
            assert not http_auth_header_context().custom_header_names
        assert http_auth_header_context().custom_header_names == ("api-key",)
    assert not http_auth_header_context().custom_header_names
