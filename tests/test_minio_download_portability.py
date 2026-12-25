"""Exercise the portable download branch without pretending to run Windows."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from redposture_core import download_paths
from tests.test_minio_download_tree import ENDPOINT, download, pdf_bytes


def remove_capability(monkeypatch, capability):
    if capability in {"O_NOFOLLOW", "O_DIRECTORY"}:
        monkeypatch.delattr(download_paths.os, capability)
        return
    original = getattr(download_paths.os, capability)

    def without_dir_fd(*args, **kwargs):
        if "dir_fd" in kwargs:
            raise NotImplementedError("controlled platform without dir_fd")
        return original(*args, **kwargs)

    monkeypatch.setattr(download_paths.os, capability, without_dir_fd)


@pytest.mark.parametrize("capability", ["O_NOFOLLOW", "O_DIRECTORY", "open", "mkdir", "stat", "unlink"])
def test_missing_directory_capability_preserves_pdf_and_tree(monkeypatch, tmp_path, capability):
    remove_capability(monkeypatch, capability)
    result = download(monkeypatch, tmp_path, key="course/Введение.pdf")
    path = Path(result["object_downloads"][0]["path"])
    expected = Path("minio-downloads") / download_paths.identity_component(ENDPOINT) / "bulk/course/Введение.pdf"
    assert path == expected and path.read_bytes() == pdf_bytes() and path.suffix == ".pdf"


@pytest.fixture(params=["O_NOFOLLOW", "open"])
def portable(monkeypatch, request):
    remove_capability(monkeypatch, request.param)


def test_portable_collisions_preserve_pdf_extension_and_both_files(monkeypatch, tmp_path, portable):
    first = download(monkeypatch, tmp_path, body=b"original")
    second = download(monkeypatch, tmp_path)
    a, b = [Path(row["object_downloads"][0]["path"]) for row in (first, second)]
    assert a.read_bytes() == b"original" and b.read_bytes() == pdf_bytes()
    assert b.name == "segment1_rust_lifetime-1-2.pdf"


@pytest.mark.parametrize("key", ["../../outside.pdf", "/absolute/object.pdf", r"..\outside.pdf"])
def test_portable_traversal_cannot_leave_the_root(monkeypatch, tmp_path, portable, key):
    result = download(monkeypatch, tmp_path, key=key)
    path = Path(result["object_downloads"][0]["path"])
    assert path.resolve().is_relative_to((tmp_path / "minio-downloads").resolve())
    assert path.read_bytes() == pdf_bytes() and not (tmp_path / "outside.pdf").exists()


@pytest.mark.parametrize("position", ["root", "nested"])
def test_portable_existing_directory_symlink_is_rejected(monkeypatch, tmp_path, portable, position):
    outside = tmp_path / "outside"
    outside.mkdir()
    if position == "root":
        link = tmp_path / "minio-downloads"
    else:
        parent = tmp_path / "minio-downloads" / download_paths.identity_component(ENDPOINT) / "bulk"
        parent.mkdir(parents=True)
        link = parent / "course"
    link.symlink_to(outside, target_is_directory=True)
    result = download(monkeypatch, tmp_path)
    assert not result.get("object_downloads") and "write failed" in result["object_op_error"]
    assert list(outside.iterdir()) == []


def test_portable_junction_signal_is_rejected(monkeypatch, tmp_path, portable):
    monkeypatch.setattr(Path, "is_junction", lambda path: path.name == "course")
    result = download(monkeypatch, tmp_path)
    assert not result.get("object_downloads") and "write failed" in result["object_op_error"]
    assert not list((tmp_path / "minio-downloads").rglob("*.pdf"))


def test_portable_partial_write_is_cleaned_without_overwriting_an_existing_file(monkeypatch, tmp_path, portable):
    first = download(monkeypatch, tmp_path, body=b"existing")
    old_path = Path(first["object_downloads"][0]["path"])
    real_fdopen = os.fdopen

    class FailedWrite:
        def __init__(self, fd, mode, *, closefd=True):
            self.file = real_fdopen(fd, mode, closefd=closefd)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.file.close()

        def write(self, body):
            self.file.write(body[:10])
            self.file.flush()
            raise OSError("controlled disk full")

    monkeypatch.setattr(download_paths.os, "fdopen", FailedWrite)
    second = download(monkeypatch, tmp_path)
    assert not second.get("object_downloads") and "controlled disk full" in second["object_op_error"]
    assert old_path.read_bytes() == b"existing"
    assert list((tmp_path / "minio-downloads").rglob("*.pdf")) == [old_path.resolve()]


@pytest.mark.parametrize("capability", [None, "O_NOFOLLOW", "open"], ids=["default", "portable-flag", "portable-dirfd"])
def test_short_write_removes_incomplete_download_and_keeps_existing_file(monkeypatch, tmp_path, capability):
    if capability is not None:
        remove_capability(monkeypatch, capability)
    original = download(monkeypatch, tmp_path, body=b"existing")
    old_path = Path(original["object_downloads"][0]["path"])
    real_fdopen = os.fdopen

    class ShortWrite:
        def __init__(self, fd, mode, *, closefd=True):
            self.file = real_fdopen(fd, mode, closefd=closefd)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.file.close()

        def write(self, body):
            count = max(1, len(body) // 2)
            self.file.write(body[:count])
            self.file.flush()
            return count

    monkeypatch.setattr(download_paths.os, "fdopen", ShortWrite)
    result = download(monkeypatch, tmp_path)

    assert not result.get("object_downloads")
    assert "write failed" in result["object_op_error"]
    assert "incomplete download write" in result["object_op_error"]
    assert old_path.read_bytes() == b"existing"
    assert list((tmp_path / "minio-downloads").rglob("*.pdf")) == [old_path.resolve()]


@pytest.mark.parametrize("name", ["CON.pdf", "NUL.pdf", "AUX.txt", "COM1.pdf", "LPT9.pdf", "COM¹.pdf", "LPT².pdf"])
def test_windows_reserved_components_are_not_emitted_as_reserved_paths(monkeypatch, tmp_path, portable, name):
    result = download(monkeypatch, tmp_path, key="course/" + name)
    path = Path(result["object_downloads"][0]["path"])
    assert path.name != name and path.suffix == Path(name).suffix
    assert path.read_bytes() == pdf_bytes()
