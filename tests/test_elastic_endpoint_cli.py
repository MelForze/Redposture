"""Manual Elastic endpoint flags are validated before target I/O."""

from types import SimpleNamespace

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.modules.elastic import policy


@pytest.mark.parametrize(
    "flags",
    [
        ["--show-capabilities"],
        ["--endpoint", "/_nodes/settings", "--discover"],
        ["--endpoint", "/_cluster/settings?include_defaults=true", "--dump"],
        ["--endpoint", "/_cat/indices?format=json", "--discover", "--dump"],
        ["--endpoint", "/", "--dump"],
    ],
)
def test_elastic_manual_flags_are_validated_before_requests(flags):
    args = parse_args(["elastic", "-t", "127.0.0.1:9200", *flags])
    errors = []
    assert policy.validate_args(args, SimpleNamespace(error=errors.append)) is None
    assert errors == []


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://other.invalid/_settings",
        "//other.invalid/_settings",
        "/%2fother.invalid/_settings",
        "/_settings#fragment",
        "/a/../_settings",
        "/a/%2e%2e/_settings",
        "/a/%252e%252e/_settings",
        "/a\\_settings",
        "/a%5c_settings",
        "/_settings?x=%0d%0aAuthorization:bad",
        "",
        "relative",
    ],
)
def test_elastic_endpoint_path_cannot_escape_selected_origin(endpoint):
    args = parse_args(["elastic", "-t", "127.0.0.1:9200", "--endpoint", endpoint, "--dump"])
    errors = []
    assert policy.validate_args(args, SimpleNamespace(error=errors.append)) == 2
    assert errors and "endpoint" in errors[-1].lower()


@pytest.mark.parametrize("flags", [["--dump"], ["--endpoint", "/_settings"]])
def test_elastic_manual_action_requires_response_mode(flags):
    args = parse_args(["elastic", "-t", "127.0.0.1:9200", *flags])
    errors = []
    assert policy.validate_args(args, SimpleNamespace(error=errors.append)) == 2
    assert errors
