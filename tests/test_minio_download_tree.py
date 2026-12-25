"""MinIO downloads preserve safe object names and exact binary bytes."""

from __future__ import annotations

import hashlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from redposture_core import download_paths, web_panels
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.minio_api import MinioClient, MinioResponse
from redposture_core.download_paths import identity_component
from redposture_core.modules.minio import actions

ENDPOINT = "http://qa.invalid:9000"


def pdf_bytes() -> bytes:
    """A complete one-page PDF with a binary stream and exact xref offsets."""
    content = b"BT /F1 12 Tf 20 100 Td (MinIO binary fixture) Tj ET\n"
    binary = bytes(range(256)) * 160
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(binary)).encode() + b" >>\nstream\n" + binary + b"\nendstream",
    ]
    result = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    offsets = []
    for number, value in enumerate(objects, 1):
        offsets.append(len(result))
        result += f"{number} 0 obj\n".encode() + value + b"\nendobj\n"
    xref = len(result)
    result += b"xref\n0 7\n0000000000 65535 f \n"
    result += b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets)
    result += b"trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n" + str(xref).encode() + b"\n%%EOF\n"
    return result


class Client:
    base_url = ENDPOINT

    def __init__(self, response):
        self.response = response

    def get_object(self, bucket, key, *, max_bytes, signed=True):
        return self.response


def download(monkeypatch, tmp_path, *, key="course/segment1_rust_lifetime-1.pdf", body=None, status=200, headers=None):
    monkeypatch.chdir(tmp_path)
    payload = pdf_bytes() if body is None else body
    result = {}
    actions._run_object_op(
        Client(MinioResponse(status, headers or {}, payload)),
        result,
        object_ref="bulk/" + key,
        bucket=None,
        want_dump=False,
        want_download=True,
        max_bytes=100000,
    )
    return result


def test_native_safe_tree_and_pdf_extension_are_preserved(monkeypatch, tmp_path):
    result = download(monkeypatch, tmp_path)
    expected = Path("minio-downloads") / identity_component(ENDPOINT) / "bulk/course/segment1_rust_lifetime-1.pdf"
    assert Path(result["object_downloads"][0]["path"]) == expected
    assert expected.suffix == ".pdf" and expected.read_bytes() == pdf_bytes()


def test_native_pdf_bytes_are_exact_independently_of_its_filename(monkeypatch, tmp_path):
    result = download(monkeypatch, tmp_path)
    saved = Path(result["object_downloads"][0]["path"]).read_bytes()
    assert hashlib.sha256(saved).digest() == hashlib.sha256(pdf_bytes()).digest()
    assert saved.startswith(b"%PDF-1.4") and saved.endswith(b"%%EOF\n")
    xref = int(saved.rsplit(b"startxref\n", 1)[1].splitlines()[0])
    assert saved[xref:].startswith(b"xref\n0 7\n")
    for number, row in enumerate(saved[xref:].splitlines()[3:9], 1):
        offset = int(row.split()[0])
        assert saved[offset:].startswith(f"{number} 0 obj\n".encode())


def test_console_writer_uses_the_same_natural_tree_and_bytes(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    path = web_panels._write_ui_object("bulk", "course/lecture 1.pdf", pdf_bytes(), endpoint=ENDPOINT)
    expected = Path("minio-downloads") / identity_component(ENDPOINT) / "bulk/course/lecture 1.pdf"
    assert path is not None and Path(path) == expected
    assert expected.read_bytes() == pdf_bytes()


def test_repeated_download_keeps_both_pdf_extensions_without_overwrite(monkeypatch, tmp_path):
    first = download(monkeypatch, tmp_path, body=b"original")
    second = download(monkeypatch, tmp_path, body=pdf_bytes())
    a, b = [Path(result["object_downloads"][0]["path"]) for result in (first, second)]
    assert a.name == "segment1_rust_lifetime-1.pdf" and b.name == "segment1_rust_lifetime-1-2.pdf"
    assert a.read_bytes() == b"original" and b.read_bytes() == pdf_bytes()


@pytest.mark.parametrize(
    "key",
    [
        "../../outside.pdf",
        "/absolute/report.pdf",
        "a//report.pdf",
        "a/./report.pdf",
        "a/../report.pdf",
        r"..\outside.pdf",
    ],
)
def test_unsafe_keys_cannot_escape_the_download_root(monkeypatch, tmp_path, key):
    result = download(monkeypatch, tmp_path, key=key)
    path = Path(result["object_downloads"][0]["path"])
    assert path.resolve().is_relative_to((tmp_path / "minio-downloads").resolve())
    assert path.read_bytes() == pdf_bytes()
    assert not (tmp_path / "outside.pdf").exists()


def test_root_symlink_never_publishes_an_outside_file(monkeypatch, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "minio-downloads").symlink_to(outside, target_is_directory=True)
    result = download(monkeypatch, tmp_path)
    assert not result.get("object_downloads")
    assert "write failed" in result["object_op_error"]
    assert list(outside.iterdir()) == []


def test_nested_symlink_never_publishes_an_outside_file(monkeypatch, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    parent = tmp_path / "minio-downloads" / identity_component(ENDPOINT) / "bulk"
    parent.mkdir(parents=True)
    (parent / "course").symlink_to(outside, target_is_directory=True)
    result = download(monkeypatch, tmp_path)
    assert not result.get("object_downloads")
    assert "write failed" in result["object_op_error"] and list(outside.iterdir()) == []


def test_object_prefix_file_collision_keeps_both_objects(monkeypatch, tmp_path):
    first = download(monkeypatch, tmp_path, key="course", body=b"file, not a directory")
    second = download(monkeypatch, tmp_path, key="course/lecture.pdf")
    paths = [Path(result["object_downloads"][0]["path"]) for result in (first, second)]
    assert paths[0].read_bytes() == b"file, not a directory" and paths[1].read_bytes() == pdf_bytes()
    assert paths[0] != paths[1] and paths[1].suffix == ".pdf"


@pytest.mark.parametrize(
    "content_range",
    ["bytes 0-99/1000", "bytes 50-149/150", "bytes 0-100/*", "bytes broken", None],
)
def test_incomplete_206_is_never_saved_as_a_complete_pdf(monkeypatch, tmp_path, content_range):
    headers = {"Content-Range": content_range} if content_range is not None else {}
    result = download(monkeypatch, tmp_path, status=206, headers=headers, body=pdf_bytes()[:100])
    assert not result.get("object_downloads")
    assert result["object_dump_partial"] is True and "incomplete object response" in result["object_op_error"]
    assert not (tmp_path / "minio-downloads").exists()


def test_complete_206_remains_downloadable(monkeypatch, tmp_path):
    payload = pdf_bytes()
    result = download(
        monkeypatch,
        tmp_path,
        status=206,
        headers={"content-range": f"bytes 0-{len(payload) - 1}/{len(payload)}", "Content-Length": str(len(payload))},
    )
    assert Path(result["object_downloads"][0]["path"]).read_bytes() == payload


@pytest.mark.parametrize("key", ["lecture notes/Введение.pdf", "app/.env", "a" * 300 + ".pdf"])
def test_unicode_dotfiles_and_long_names_preserve_bytes_and_extension(monkeypatch, tmp_path, key):
    result = download(monkeypatch, tmp_path, key=key)
    path = Path(result["object_downloads"][0]["path"])
    assert path.read_bytes() == pdf_bytes()
    if len(key) < 300:
        assert path == Path("minio-downloads") / identity_component(ENDPOINT) / "bulk" / key
    else:
        assert path.suffix == ".pdf" and len(path.name.encode()) <= 255


def test_existing_leaf_symlink_is_never_overwritten_or_followed(monkeypatch, tmp_path):
    outside = tmp_path / "outside.pdf"
    outside.write_bytes(b"untouched")
    parent = tmp_path / "minio-downloads" / identity_component(ENDPOINT) / "bulk/course"
    parent.mkdir(parents=True)
    (parent / "segment1_rust_lifetime-1.pdf").symlink_to(outside)
    result = download(monkeypatch, tmp_path)
    saved = Path(result["object_downloads"][0]["path"])
    assert outside.read_bytes() == b"untouched" and saved.read_bytes() == pdf_bytes()
    assert not saved.is_symlink() and saved.suffix == ".pdf"


@pytest.mark.parametrize("header", ["Content-Range", "Content-Length"])
def test_oversized_range_numbers_are_reported_without_a_crash(monkeypatch, tmp_path, header):
    payload = pdf_bytes()
    headers = {"Content-Range": f"bytes 0-{len(payload) - 1}/{len(payload)}"}
    headers[header] = "bytes 0-" + "9" * 5000 + "/100" if header == "Content-Range" else "9" * 5000
    result = download(monkeypatch, tmp_path, status=206, headers=headers)
    assert not result.get("object_downloads") and result["object_dump_partial"] is True
    assert "incomplete object response" in result["object_op_error"]


def test_actual_http_pdf_download_is_byte_exact(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    payload = pdf_bytes()
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload[:131])
            self.wfile.write(payload[131:])

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    pool = HttpSessionPool(timeout=2)
    try:
        client = MinioClient(pool, scheme="http", host="127.0.0.1", port=server.server_port)
        result = {}
        actions._run_object_op(
            client,
            result,
            object_ref="bulk/course/fixture pdf.pdf",
            bucket=None,
            want_dump=False,
            want_download=True,
            max_bytes=100000,
        )
        saved = Path(result["object_downloads"][0]["path"])
        assert saved == Path("minio-downloads") / identity_component(client.base_url) / "bulk/course/fixture pdf.pdf"
        assert hashlib.sha256(saved.read_bytes()).digest() == hashlib.sha256(payload).digest()
        assert requests == ["/bulk/course/fixture%20pdf.pdf"]
    finally:
        pool.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert not thread.is_alive()


@pytest.mark.parametrize("fault", ["transport", "truncated", "denied"])
def test_failed_or_truncated_response_never_publishes_a_download(monkeypatch, tmp_path, fault):
    monkeypatch.chdir(tmp_path)
    response = MinioResponse(
        403 if fault == "denied" else 200,
        {},
        pdf_bytes()[:100],
        transport_error="connection reset" if fault == "transport" else None,
        truncated=fault == "truncated",
    )
    result = {}
    actions._run_object_op(
        Client(response),
        result,
        object_ref="bulk/doc.pdf",
        bucket=None,
        want_dump=False,
        want_download=True,
        max_bytes=100000,
    )
    assert not result.get("object_downloads") and result["object_dump_partial"] is True
    assert not (tmp_path / "minio-downloads").exists()


def test_failed_disk_write_removes_only_its_own_partial_file(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    real_fdopen = download_paths.os.fdopen

    class FailedWrite:
        def __init__(self, descriptor, mode, *, closefd=True):
            self.handle = real_fdopen(descriptor, mode, closefd=closefd)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.handle.close()

        def write(self, body):
            self.handle.write(body[:10])
            self.handle.flush()
            raise OSError("controlled disk full")

    monkeypatch.setattr(download_paths.os, "fdopen", FailedWrite)
    result = download(monkeypatch, tmp_path)
    assert not result.get("object_downloads") and "controlled disk full" in result["object_op_error"]
    assert not list((tmp_path / "minio-downloads").rglob("*.pdf"))
