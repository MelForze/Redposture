"""Read-only config source/scope/output contracts independent of S3 objects."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.clients.minio_api import MinioClient
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.minio import actions, discover, render
from redposture_core.modules.minio.enumerate import ObjectInfo
from tests.minio_admin_config_helpers import SECRET, encrypted
from tests.test_minio_admin_config import Client
from tests.test_minio_discover import _Client


class ExportClient(Client, _Client):
    access_key = "selected-reader"
    secret_key = SECRET
    session_token = "selected-session"

    def __init__(self, text=b"", *, status=200, body=None):
        Client.__init__(self, status=status, body=encrypted(text) if body is None else body)
        _Client.__init__(self, {"config.env": (200, b"password=owned-object!42\n")})


def source(result):
    return next(row for row in result.source_manifest.result() if row["id"] == "minio.admin_configuration")


def test_export_config_env_and_disabled_rows_have_physical_places_and_no_fake_S3_identity():
    text = b"# MINIO_IDENTITY_LDAP_LOOKUP_BIND_PASSWORD=owned-env!42\n# identity_ldap lookup_bind_password=owned-disabled!42\napi requests_max=0\n"
    result = discover.discover_secrets(ExportClient(text), [], include_admin_config=True)
    assert result.coverage_complete
    assert source(result)["requested"] == source(result)["read"] == 1 and source(result)["complete"]
    assert {row["value"] for row in result.findings} == {"owned-env!42", "owned-disabled!42"}
    for row in result.findings:
        assert row["source_kind"] == "admin_configuration" and "bucket" not in row and "key" not in row
        assert row["place"] == "/minio/admin/v3/config#plaintext:L" + ("1" if row["value"] == "owned-env!42" else "2")
        line = render.format_finding_line("owned.invalid", 9000, row)
        assert 'Place="' + row["place"] + '"' in line and "\x1b" not in line


@pytest.mark.parametrize("status", [401, 403, 404, 405, 429, 501, 503])
def test_export_denial_preserves_object_discovery_but_429_stops_fanout(status):
    client = ExportClient(status=status, body=b'{"password":"error!42"}')
    result = discover.discover_secrets(client, [ObjectInfo("owned", "config.env", 30)], include_admin_config=True)
    row = source(result)
    assert row["requested"] == 1 and row["read"] == 0 and not row["complete"]
    assert row["denied"] == int(status in {401, 403}) and row["unsupported"] is (status in {404, 405, 501})
    assert {finding["value"] for finding in result.findings} == (set() if status == 429 else {"owned-object!42"})
    assert bool(client.ranges) is (status != 429)


def test_authenticated_closed_plaintext_prefix_retained_when_final_tag_is_cut():
    # First newline-terminated secret is in an authenticated nonfinal block.
    plaintext = b"identity_ldap lookup_bind_password=owned-prefix!42\n" + b"# ordinary comment\n" * 3000
    result = discover.discover_secrets(ExportClient(body=encrypted(plaintext)[:-1]), [], include_admin_config=True)
    assert not result.coverage_complete and source(result)["read"] == 0 and not source(result)["complete"]
    assert {row["value"] for row in result.findings} == {"owned-prefix!42"}


@pytest.mark.parametrize("selector", ["bucket", "object", None])
@pytest.mark.parametrize("verified", [False, True])
def test_action_requires_verified_matching_pair_and_global_scope(monkeypatch, selector, verified):
    args = SimpleNamespace(discover=True, **({selector: "owned"} if selector else {}))
    ctx = SimpleNamespace(
        args=args,
        credential=SimpleNamespace(username="selected-reader", password=SECRET),
        host="owned.invalid",
        port=9000,
        lifecycle_state=None,
    )
    client = ExportClient()
    monkeypatch.setattr(actions, "_client_for", lambda *_: client)
    from redposture_core.modules.minio import enumerate as enumeration

    monkeypatch.setattr(enumeration, "iter_buckets", lambda *_a, **_kw: iter(()))
    captured = []

    def collect(_client, _objects, **kwargs):
        captured.append(kwargs.get("include_admin_config", False))
        return discover.DiscoverResult()

    monkeypatch.setattr(discover, "discover_secrets", collect)
    prior = {
        "is_minio": True,
        "credential_state": "valid" if verified else "anonymous",
        "provided_credentials_ok": verified,
    }
    result = actions.data_record(ctx, prior)
    assert captured == [bool(verified and selector is None)]
    assert result["provided_credentials_ok"] is verified


def test_native_export_method_preserves_exact_SigV4_actor_and_blocks_all_redirects():
    class Pool:
        def request_stream(self, method, url, **kwargs):
            self.call = method, url, kwargs
            return SimpleNamespace(
                status=200, headers={}, error=None, request_url=url, final_url=url, redirect_history=(), truncated=False
            )

    pool = Pool()
    client = MinioClient(
        pool,
        scheme="https",
        host="owned.invalid",
        port=9443,
        base_path="/prefix",
        access_key="selected-reader",
        secret_key=SECRET,
        session_token="selected-session",
    )
    client.admin_config_stream(on_chunk=lambda _: None, on_response=lambda *_: None, timeout=0.2, deadline=123.0)
    method, url, kwargs = pool.call
    assert method == "GET" and url == "https://owned.invalid:9443/prefix/minio/admin/v3/config"
    assert "Credential=selected-reader/" in kwargs["headers"]["Authorization"]
    assert kwargs["headers"]["x-amz-security-token"] == "selected-session"
    assert kwargs["headers"]["Host"] == "owned.invalid:9443"
    assert kwargs["follow_redirects_enabled"] is False and kwargs["allow_cross_origin_redirects"] is False
    assert kwargs["stream_response_body"] is True and kwargs["deadline"] == 123.0


@pytest.mark.parametrize("header", ["Authorization", "Cookie", "x-amz-security-token", "Host"])
def test_fixed_authentication_override_never_uses_selected_secret_for_export(header):
    class Pool:
        def request_stream(self, *_args, **_kwargs):
            pytest.fail("a distinct header actor must not be assigned the selected secret")

    client = MinioClient(
        Pool(), scheme="http", host="owned.invalid", port=9000, access_key="selected-reader", secret_key=SECRET
    )
    with custom_http_headers([(header, "distinct-actor")]):
        outcome = client.admin_config_stream(on_chunk=lambda _: None, on_response=lambda *_: None)
    assert outcome.transport_error == "selected_actor_unavailable"
