"""MinIO state proofs, request boundaries and independent owned cleanup."""

from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from redposture_core import web_panels
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.minio_api import MinioResponse, S3Error
from redposture_core.modules.minio import actions
from redposture_core.modules.minio import render as minio_render


@pytest.mark.parametrize("code", ["AccessDenied", "SignatureDoesNotMatch"])
def test_truncated_signed_denial_never_accepts_or_rejects_candidate(monkeypatch, code):
    class Client:
        access_key, secret_key, scheme = "qa-key", "qa-secret", "http"

        def get_service_root(self, *, signed=True):
            return MinioResponse(
                403, {}, f"<Error><Code>{code}</Code></Error>".encode(), S3Error(403, code, ""), truncated=True
            )

        def admin_info(self, *, signed=True):
            return MinioResponse(503, {}, b"")

    monkeypatch.setattr(actions, "_client_for", lambda *_a: Client())
    ctx = SimpleNamespace(
        args=SimpleNamespace(),
        credential=SimpleNamespace(username="qa-key", password="qa-secret"),
        lifecycle_state=None,
    )
    result = actions.auth_record(ctx, {"auth_required": True, "is_minio": True})
    assert result["provided_credentials_ok"] is None
    assert result["credential_state"] == "verification_unavailable"


@pytest.mark.parametrize(
    "body,truncated",
    [
        (b"<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>", True),
        (b"<ListAllMyBucketsResult><Buckets>", False),
    ],
)
def test_anonymous_catalogue_needs_complete_typed_body(monkeypatch, body, truncated):
    class Client:
        base_url = "http://qa.invalid:9000"
        calls = 0

        def get_service_root(self, *, signed=False):
            self.calls += 1
            if self.calls == 1:
                return MinioResponse(
                    403,
                    {"Server": "MinIO"},
                    b"<Error><Code>AccessDenied</Code></Error>",
                    S3Error(403, "AccessDenied", ""),
                )
            return MinioResponse(200, {}, body, truncated=truncated)

        def health(self, *_a):
            return MinioResponse(200, {}, b"")

        def admin_info(self, *, signed=False):
            return MinioResponse(503, {}, b"")

    monkeypatch.setattr(actions, "_client_for", lambda *_a: Client())
    ctx = SimpleNamespace(host="qa.invalid", port=9000, args=SimpleNamespace(), credential=None, lifecycle_state=None)
    result = actions.detect_record(ctx)
    assert result["is_minio"] is True
    assert result["auth_required"] is None and result["anonymous"] == "verification_unavailable"


def test_truncated_admin_models_cannot_confirm_capability():
    class Client:
        def account_info(self, *, signed=True):
            return MinioResponse(200, {}, b'{"AccountName":"qa"}', truncated=True)

        def list_users(self, *, signed=True):
            return MinioResponse(200, {}, b"{}", truncated=True)

        def list_canned_policies(self, *, signed=True):
            return MinioResponse(200, {}, b"{}", truncated=True)

    cap = actions.classify_admin_capability(Client())
    assert cap.capability == "unknown"
    assert {cap.evidence[name] for name in ("accountinfo", "list_users", "list_canned_policies")} == {"unknown"}
    assert all(
        cap.evidence["diagnostics"][name]["truncated"] for name in ("accountinfo", "list_users", "list_canned_policies")
    )


@pytest.mark.parametrize("fault", ["verify_get", "delete_ack"])
def test_write_and_cleanup_need_their_own_complete_response(fault):
    calls = []

    class Client:
        def put_object(self, bucket, key, body, *, signed=True):
            calls.append(("PUT", bucket, key))
            return MinioResponse(200, {}, b"")

        def get_object(self, bucket, key, *, max_bytes, signed=True):
            calls.append(("GET", bucket, key))
            return MinioResponse(200, {}, actions._WRITE_PROBE_BODY, truncated=fault == "verify_get")

        def delete_object(self, bucket, key, *, signed=True):
            calls.append(("DELETE", bucket, key))
            return MinioResponse(200, {}, b"ack", truncated=fault == "delete_ack")

    per_bucket, leftovers = actions.probe_write_capability(Client(), ["qa-bucket"])
    entry = per_bucket["qa-bucket"]
    assert entry["write"] == ("unknown" if fault == "verify_get" else True)
    if fault == "verify_get":
        assert entry.get("cleanup") == "ok"
    else:
        assert entry.get("cleanup") != "ok"
    assert len(calls) == 3 and len({c[2] for c in calls}) == 1
    if fault == "verify_get":
        assert leftovers == []


def test_console_incomplete_login_denial_is_unverified(monkeypatch):
    monkeypatch.setattr(web_panels, "_panel_http_scope", lambda *_a, **_k: nullcontext(object()))
    monkeypatch.setattr(web_panels, "_post", lambda *_a, **_k: HttpResponse(403, b"Forbidden", {}, truncated=True))
    ctx = SimpleNamespace(credential=SimpleNamespace(username="qa-key", password="qa-secret"))
    result = web_panels.authenticate_panel(
        ctx, {"ui_product": "minio_console", "ui": {"endpoint": "http://qa.invalid:9001"}}
    )
    assert result["provided_credentials_ok"] is None
    assert result["ui"]["credential_state"] == "unverified"


def test_console_bucket_login_html_is_not_anonymous_api_access(monkeypatch):
    monkeypatch.setattr(web_panels, "_candidate", lambda *_a: True)
    monkeypatch.setattr(web_panels, "_base", lambda *_a: "http://qa.invalid:9001")
    monkeypatch.setattr(web_panels, "_panel_http_scope", lambda *_a, **_k: nullcontext(object()))
    answers = {
        "/": HttpResponse(200, b"<title>MinIO Console</title>", {}),
        "/api/v1/session": HttpResponse(403, b'{"message":"invalid session"}', {"Server": "MinIO Console"}),
        "/api/v1/buckets": HttpResponse(200, b"<html>Login</html>", {}),
    }
    monkeypatch.setattr(web_panels, "_get", lambda _pool, _base, path, **_k: answers[path])
    ctx = SimpleNamespace(host="qa.invalid", port=9001, target=SimpleNamespace(scheme="http"))
    result = web_panels.detect_panel("minio", ctx)
    assert result["is_ui"] is True and result["ui_product"] == "minio_console"
    assert result["ui"]["auth_required"] is None


@pytest.mark.parametrize("probe", ["root", "admin"])
@pytest.mark.parametrize("code", ["AccessDenied", "SignatureDoesNotMatch"])
@pytest.mark.parametrize("truncated", [False, True])
def test_signed_decisive_response_keeps_its_original_probe_count(probe, code, truncated):
    calls = []

    class Client:
        access_key = "qa-key"

        def __init__(self, control=False):
            self.control = control

        def get_service_root(self, *, signed=True):
            calls.append(("root", signed))
            if self.control:
                return MinioResponse(403, {}, b"", S3Error(403, "SignatureDoesNotMatch", ""))
            if probe == "root":
                return MinioResponse(
                    403, {}, f"<Error><Code>{code}</Code></Error>".encode(), S3Error(403, code, ""), truncated=truncated
                )
            return MinioResponse(200, {}, b"<html>proxy</html>")

        def admin_info(self, *, signed=True):
            calls.append(("admin", signed))
            if self.control:
                return MinioResponse(403, {}, b"", S3Error(403, "SignatureDoesNotMatch", ""))
            assert probe == "admin", "No new verifier after a formerly decisive root reply"
            return MinioResponse(
                403, {}, f"<Error><Code>{code}</Code></Error>".encode(), S3Error(403, code, ""), truncated=truncated
            )

        def account_info(self, *, signed=True):
            raise AssertionError("No new fallback after a formerly decisive reply")

        def invalid_signature_client(self):
            return Client(control=True)

    result = actions.verify_credential(Client())
    assert result.state == (
        "verification_unavailable" if truncated else "valid_but_restricted" if code == "AccessDenied" else "invalid"
    )
    assert result.error_code == code
    expected = [("root", True)] if probe == "root" else [("root", True), ("admin", True)]
    if not truncated and code == "AccessDenied":
        expected.append((probe, True))  # One authorized same-endpoint signature control.
    assert calls == expected


@pytest.mark.parametrize("verifier", ["admin", "account"])
def test_existing_200_fallback_order_and_signature_controls_are_preserved(verifier):
    calls = []
    account = b'{"accountName":"qa-key","server":{},"policy":{},"buckets":[]}'

    class Client:
        access_key = "qa-key"

        def __init__(self, control=False):
            self.control = control

        def get_service_root(self, *, signed=True):
            calls.append(("root", signed, self.control))
            return MinioResponse(200, {}, b"<html>proxy</html>")

        def admin_info(self, *, signed=True):
            calls.append(("admin", signed, self.control))
            if self.control:
                return MinioResponse(403, {}, b"", S3Error(403, "SignatureDoesNotMatch", ""))
            return MinioResponse(200, {}, b'{"servers":[]}') if verifier == "admin" else MinioResponse(503, {}, b"")

        def account_info(self, *, signed=True):
            calls.append(("account", signed, self.control))
            if self.control:
                return MinioResponse(
                    403,
                    {},
                    b"<Error><Code>SignatureDoesNotMatch</Code></Error>",
                    S3Error(403, "SignatureDoesNotMatch", ""),
                )
            return MinioResponse(200, {}, account)

        def invalid_signature_client(self):
            return Client(control=True)

    result = actions.verify_credential(Client())
    assert result.state == ("valid" if verifier == "admin" else "valid_but_restricted")
    expected = [("root", True, False), ("admin", True, False)]
    if verifier == "admin":
        expected += [("admin", True, True)]
    else:
        expected += [("account", True, False), ("account", False, False), ("account", True, True)]
    assert calls == expected


@pytest.mark.parametrize("matching_canary", [False, True])
def test_complete_delete_cleanup_is_independent_of_canary_read(matching_canary):
    calls = []

    class Client:
        def put_object(self, bucket, key, body, *, signed=True):
            calls.append(("PUT", key))
            return MinioResponse(200, {}, b"")

        def get_object(self, bucket, key, *, max_bytes, signed=True):
            calls.append(("GET", key))
            return MinioResponse(200, {}, actions._WRITE_PROBE_BODY if matching_canary else b"proxy")

        def delete_object(self, bucket, key, *, signed=True):
            calls.append(("DELETE", key))
            return MinioResponse(204, {}, b"")

    per_bucket, leftovers = actions.probe_write_capability(Client(), ["qa-bucket"])
    assert per_bucket["qa-bucket"] == {"write": True if matching_canary else "unknown", "cleanup": "ok"}
    assert leftovers == [] and len(calls) == 3 and len({row[1] for row in calls}) == 1


@pytest.mark.parametrize("buckets", [[], [{"name": "qa"}], [{"Name": "qa"}]])
def test_console_complete_typed_bucket_catalogue_keeps_anonymous_read(monkeypatch, buckets):
    import json

    monkeypatch.setattr(web_panels, "_candidate", lambda *_a: True)
    monkeypatch.setattr(web_panels, "_base", lambda *_a: "http://qa.invalid:9001")
    monkeypatch.setattr(web_panels, "_panel_http_scope", lambda *_a, **_k: nullcontext(object()))
    answers = {
        "/": HttpResponse(200, b"<title>MinIO Console</title>", {}),
        "/api/v1/session": HttpResponse(403, b'{"message":"invalid session"}', {"Server": "MinIO Console"}),
        "/api/v1/buckets": HttpResponse(200, json.dumps({"buckets": buckets}).encode(), {}),
    }
    monkeypatch.setattr(web_panels, "_get", lambda _pool, _base, path, **_k: answers[path])
    ctx = SimpleNamespace(host="qa.invalid", port=9001, target=SimpleNamespace(scheme="http"))
    result = web_panels.detect_panel("minio", ctx)
    assert result["is_ui"] is True and result["ui"]["auth_required"] is False
    assert result["ui"]["anonymous_read"] is None  # Existing generic template, not a fabricated grant.


def test_unknown_owned_canary_cleanup_matches_airflow_orange():
    from redposture_core.modules.airflow.render import _render_colored_airflow_line

    class Recorder:
        def __init__(self):
            self.calls = []

        def _paint(self, text, color, stream):
            self.calls.append((text, color))
            return text

        def plain(self, *args, **kwargs):
            pass

    record = {
        "host": "qa.invalid",
        "port": 9000,
        "detection_status": "confirmed",
        "write_probe": {"qa": {"write": "unknown", "cleanup": "unknown"}},
        "write_probe_leftovers": [{"bucket": "qa", "key": ".redposture-probe-own"}],
    }
    line = next(line for line in minio_render._format_minio_detail_records(record, "txt") if "canary" in line)
    assert "canary cleanup unverified:" in line and "left behind" not in line
    minio, airflow = Recorder(), Recorder()
    assert minio_render._render_colored_minio_line(minio, line)
    assert _render_colored_airflow_line(airflow, "AIRFLOW\tqa.invalid\t8080\t [*] (status:unavailable)")
    assert any("canary cleanup unverified" in text and color == "orange" for text, color in minio.calls)
    assert ("status:unavailable", "orange") in airflow.calls


def test_unknown_cleanup_plain_console_txt_json_are_ansi_free(monkeypatch):
    import io
    import json

    from redposture_core.console import Console

    record = {
        "host": "qa.invalid",
        "port": 9000,
        "detection_status": "confirmed",
        "write_probe": {"qa": {"write": "unknown", "cleanup": "unknown"}},
        "write_probe_leftovers": [{"bucket": "qa", "key": ".redposture-probe-own"}],
    }
    lines = minio_render._format_minio_detail_records(record, "txt")
    assert any("canary cleanup unverified:" in line for line in lines)
    output = io.StringIO()
    monkeypatch.setattr("sys.stdout", output)
    for line in lines:
        assert minio_render._render_colored_minio_line(Console(no_color=True), line)
    saved = json.dumps(record)
    assert "\x1b" not in output.getvalue() + "\n".join(lines) + saved
    assert json.loads(saved)["write_probe"]["qa"]["cleanup"] == "unknown"


@pytest.mark.parametrize("endpoint", ["root_typed_200", "root_access_denied", "admin_typed_200"])
def test_positive_verifier_that_ignores_secret_does_not_authenticate_pair(monkeypatch, endpoint):
    calls = []

    class Client:
        access_key, scheme = "qa-key", "http"

        def __init__(self, control=False):
            self.control = control
            self.secret_key = "qa-secreu" if control else "qa-secret"

        def get_service_root(self, *, signed=True):
            calls.append(("root", signed, self.control))
            if not signed or endpoint == "root_access_denied":
                return MinioResponse(
                    403, {}, b"<Error><Code>AccessDenied</Code></Error>", S3Error(403, "AccessDenied", "")
                )
            if endpoint == "admin_typed_200":
                return MinioResponse(200, {}, b"<html>proxy</html>")
            return MinioResponse(200, {}, b"<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>")

        def admin_info(self, *, signed=True):
            calls.append(("admin", signed, self.control))
            return MinioResponse(200, {}, b'{"servers":[]}')

        def invalid_signature_client(self):
            control = Client(control=True)
            assert control.access_key == self.access_key and len(control.secret_key) == len(self.secret_key)
            assert control.secret_key != self.secret_key
            return control

    client = Client()
    # An independently established MinIO service may sit behind a proxy which
    # strips Authorization. Unsigned denial is not secret discrimination.
    assert client.get_service_root(signed=False).error.code == "AccessDenied"
    calls.clear()
    monkeypatch.setattr(actions, "_client_for", lambda *_a: client)
    ctx = SimpleNamespace(
        args=SimpleNamespace(),
        credential=SimpleNamespace(username="qa-key", password="qa-secret", source="provided"),
        lifecycle_state=None,
    )
    record = actions.auth_record(ctx, {"is_minio": True, "auth_required": True})
    assert record["provided_credentials_ok"] is None
    assert record["credential_state"] == "verification_unavailable"
    expected = [("root", True, False)]
    if endpoint == "admin_typed_200":
        expected += [("admin", True, False), ("admin", True, True)]
    else:
        expected += [("root", True, True)]
    assert calls == expected
