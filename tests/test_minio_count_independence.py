"""Static task5 draft; NOT executed. Exact existing MinIO count/error paths.

Identity/Admin are separately stubbed: these cases test catalogue evidence only.
All S3 readers are controlled responses, with own temporary streams cleaned.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from redposture_core.clients.minio_api import MinioResponse, S3Error
from redposture_core.modules.minio import actions, render


class Reader:
    scheme, access_key = "http", "qa-key"

    def __init__(self, *, bucket_error=0, object_error=0, empty_catalogue=False, empty_objects=False):
        self.bucket_error, self.object_error = bucket_error, object_error
        self.empty_catalogue, self.empty_objects = empty_catalogue, empty_objects
        self.calls = []

    def get_service_root(self, *, signed=True):
        self.calls.append("buckets")
        if self.bucket_error:
            return MinioResponse(self.bucket_error, {}, b"", S3Error(self.bucket_error, "ServiceUnavailable", ""))
        buckets = b"" if self.empty_catalogue else b"<Bucket><Name>a</Name></Bucket><Bucket><Name>b</Name></Bucket>"
        return MinioResponse(
            200, {}, b"<ListAllMyBucketsResult><Buckets>" + buckets + b"</Buckets></ListAllMyBucketsResult>"
        )

    def list_objects_v2(self, bucket, **_kwargs):
        self.calls.append("objects:" + bucket)
        if bucket == "missing":
            return MinioResponse(404, {}, b"", S3Error(404, "NoSuchBucket", "The specified bucket does not exist"))
        if bucket == "b" and self.object_error:
            return MinioResponse(
                self.object_error,
                {},
                b"",
                S3Error(self.object_error, "AccessDenied" if self.object_error == 403 else "ServiceUnavailable", ""),
            )
        body = b"" if self.empty_objects else b"<Contents><Key>seed.txt</Key><Size>1</Size></Contents>"
        return MinioResponse(
            200, {}, b"<ListBucketResult><IsTruncated>false</IsTruncated>" + body + b"</ListBucketResult>"
        )


def setup(monkeypatch, reader, *, bucket=None, show_buckets=True):
    monkeypatch.setattr(actions, "_client_for", lambda *_: reader)
    monkeypatch.setattr(actions, "verify_credential", lambda *_a, **_k: actions.CredentialResult("valid", "qa-key"))
    monkeypatch.setattr(actions, "classify_admin_capability", lambda *_a: actions.AdminCapability("unknown"))
    return SimpleNamespace(
        host="qa.invalid",
        port=9000,
        lifecycle_state=None,
        args=SimpleNamespace(show_buckets=show_buckets, show_objects=True, bucket=bucket, output_format="json"),
        credential=SimpleNamespace(username="qa-key", password="qa-secret", source="provided"),
    )


def prior():
    return {
        "host": "qa.invalid",
        "port": 9000,
        "is_minio": True,
        "detection_status": "confirmed",
        "credential_state": "valid",
        "provided_credentials_ok": True,
        "auth_required": True,
    }


def cleanup(row):
    if row.get("_stream_lines_file"):
        Path(row["_stream_lines_file"]).unlink(missing_ok=True)


@pytest.mark.parametrize("status", [403, 503])
def test_auth_complete_bucket_count_survives_failed_object_neighbor(monkeypatch, status):
    reader = Reader(object_error=status)
    row = actions.auth_record(setup(monkeypatch, reader), prior())
    cap = row["credential_capabilities"]
    assert row["provided_credentials_ok"] is True
    assert cap["bucket_count"] == 2
    assert cap["objects_count"] is None and "ListObjects b" in cap["inventory_error"]
    assert reader.calls == ["buckets", "objects:a", "objects:b"]


@pytest.mark.parametrize("status", [403, 503])
def test_data_complete_bucket_count_survives_failed_object_neighbor(monkeypatch, status):
    reader = Reader(object_error=status)
    row = actions.data_record(setup(monkeypatch, reader), prior())
    try:
        assert row["credential_capabilities"]["bucket_count"] == 2
        assert row["credential_capabilities"]["objects_count"] is None
        assert row["objects_count"] == 1 and row["inventory_coverage"] == "partial"
        lines = render._format_minio_detail_records(row, "txt")
        assert any("Buckets Enumeration (Count:2)" in line for line in lines)
        assert any("Objects Enumeration (Count:unknown)" in line for line in lines)
        assert reader.calls == ["buckets", "objects:a", "objects:b"]
    finally:
        cleanup(row)


@pytest.mark.parametrize("phase", ["auth", "data"])
def test_selected_object_count_survives_failed_global_bucket_catalogue(monkeypatch, phase):
    reader = Reader(bucket_error=503)
    ctx = setup(monkeypatch, reader, bucket="a")
    row = actions.auth_record(ctx, prior()) if phase == "auth" else actions.data_record(ctx, prior())
    try:
        assert row["credential_capabilities"]["bucket_count"] is None
        assert row["credential_capabilities"]["objects_count"] == 1
        assert "ListBuckets" in row["credential_capabilities"]["inventory_error"]
        assert sorted(reader.calls) == ["buckets", "objects:a"]
    finally:
        cleanup(row)


def test_failed_catalogue_header_does_not_claim_empty_count(monkeypatch):
    reader = Reader(bucket_error=503)
    row = actions.data_record(setup(monkeypatch, reader), prior())
    try:
        assert row["credential_capabilities"]["bucket_count"] is None
        assert row["credential_capabilities"]["objects_count"] is None
        lines = render._format_minio_detail_records(row, "txt")
        assert any("Buckets Enumeration (Count:unknown)" in line for line in lines)
        assert not any("Enumeration (Count:0)" in line for line in lines)
        assert reader.calls == ["buckets"]
    finally:
        cleanup(row)


def test_selected_nonexistent_bucket_is_unavailable_not_empty(monkeypatch):
    reader = Reader()
    row = actions.data_record(setup(monkeypatch, reader, bucket="missing", show_buckets=False), prior())
    try:
        assert row["credential_capabilities"]["objects_count"] is None
        assert row["inventory_coverage"] == "partial" and row["objects_count"] == 0
        assert any(
            "Objects Enumeration (Count:unknown)" in line for line in render._format_minio_detail_records(row, "txt")
        )
        assert reader.calls == ["objects:missing"]
    finally:
        cleanup(row)


def test_completed_empty_catalogue_stays_exact_zero(monkeypatch):
    reader = Reader(empty_catalogue=True)
    row = actions.data_record(setup(monkeypatch, reader), prior())
    try:
        assert row["credential_capabilities"]["bucket_count"] == row["credential_capabilities"]["objects_count"] == 0
        assert any("Buckets Enumeration (Count:0)" in line for line in render._format_minio_detail_records(row, "txt"))
        assert reader.calls == ["buckets"]
    finally:
        cleanup(row)


def test_completed_empty_selected_bucket_stays_exact_zero(monkeypatch):
    reader = Reader(empty_objects=True)
    row = actions.data_record(setup(monkeypatch, reader, bucket="a", show_buckets=False), prior())
    try:
        assert row["credential_capabilities"]["objects_count"] == 0
        assert any("Objects Enumeration (Count:0)" in line for line in render._format_minio_detail_records(row, "txt"))
        assert reader.calls == ["objects:a"]
    finally:
        cleanup(row)


def test_completed_catalogue_and_objects_keep_exact_counts(monkeypatch):
    reader = Reader()
    row = actions.data_record(setup(monkeypatch, reader), prior())
    try:
        assert row["credential_capabilities"]["bucket_count"] == row["credential_capabilities"]["objects_count"] == 2
        assert row["objects_count"] == 2
        assert reader.calls == ["buckets", "objects:a", "objects:b"]
    finally:
        cleanup(row)


@pytest.mark.parametrize("count,color", [(None, "orange"), (0, "bright_green"), (2, "true_red")])
def test_inventory_header_palette_matches_airflow(count, color):
    from redposture_core.modules.airflow.render import _render_colored_airflow_line

    class Recorder:
        def __init__(self):
            self.calls = []

        def _paint(self, text, selected_color, *_args):
            self.calls.append((text, selected_color))
            return text

        def plain(self, *_args):
            pass

    row = {
        **prior(),
        "buckets": [{"name": "a"}, {"name": "b"}] if count else [],
        "objects_streamed": True,
        "objects_count": count or 0,
        "credential_capabilities": {"bucket_count": count, "objects_count": count},
    }
    lines = [line for line in render._format_minio_detail_records(row, "txt") if "Enumeration" in line]
    expected = "Count:" + (str(count) if count is not None else "unknown")
    assert len(lines) == 2 and all(expected in line for line in lines)
    minio, airflow = Recorder(), Recorder()
    for line in lines:
        assert render._render_colored_minio_line(minio, line)
    baseline = "status:unavailable" if count is None else f"keys:{count}"
    assert _render_colored_airflow_line(airflow, "AIRFLOW\tqa.invalid\t8080\t [*] Inventory (" + baseline + ")")
    assert any(expected in text and selected == color for text, selected in minio.calls)
    assert any("Enumeration" in text and selected == "white" for text, selected in minio.calls)
    assert any(baseline in text and selected == color for text, selected in airflow.calls)


def test_unknown_inventory_headers_plain_console_txt_json_are_ansi_free(monkeypatch):
    import io
    import json

    from redposture_core.console import Console

    row = {
        **prior(),
        "buckets": [],
        "objects_streamed": True,
        "objects_count": 0,
        "credential_capabilities": {"bucket_count": None, "objects_count": None},
    }
    lines = render._format_minio_detail_records(row, "txt")
    output = io.StringIO()
    monkeypatch.setattr("sys.stdout", output)
    for line in lines:
        assert render._render_colored_minio_line(Console(no_color=True), line)
    saved = json.dumps(row)
    assert "\x1b" not in output.getvalue() + "\n".join(lines) + saved
    assert "Count:unknown" in output.getvalue() and "Count:0" not in output.getvalue()
    assert json.loads(saved)["credential_capabilities"]["objects_count"] is None
    assert json.loads(saved)["objects_count"] == 0  # Captured prefix remains a number.


def test_ready_inventory_counts_are_current_before_discovery(monkeypatch):
    from copy import deepcopy

    from redposture_core.modules.minio import discover

    reader = Reader(object_error=503)
    ctx = setup(monkeypatch, reader)
    ctx.args.output_format = "txt"
    ctx.args.discover = True
    ready, events = [], []

    def inventory(row):
        events.append("inventory")
        ready.append(deepcopy(row))

    def scan(_client, sources, **_kwargs):
        events.append("discover")
        list(sources)
        result = discover.DiscoverResult(findings=[], candidates=[], objects_scanned=0, coverage_complete=True)
        result.source_manifest.request("minio.object_catalog")
        result.source_manifest.finish("minio.object_catalog", complete=False)
        return result

    ctx.emit_ready_inventory = inventory
    monkeypatch.setattr(discover, "discover_secrets", scan)
    row = actions.data_record(ctx, {**prior(), "credential_capabilities": {"bucket_count": 2, "objects_count": 99}})
    try:
        assert events == ["inventory", "discover"] and len(ready) == 1
        cap = ready[0].get("credential_capabilities", {})
        assert cap.get("bucket_count") == 2 and cap.get("objects_count") is None
        assert row["objects_count"] == 1
        assert reader.calls == ["buckets", "objects:a", "objects:b", "objects:a", "objects:b"]
    finally:
        cleanup(row)
