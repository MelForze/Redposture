"""Offline download writer failures at binary flush and close boundaries."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline download boundary cases", allow_module_level=True)

from redposture_core import download_paths  # noqa: E402

ENDPOINT = "http://local.invalid:9000"


@pytest.mark.parametrize("portable", [False, True], ids=["dirfd", "portable"])
@pytest.mark.parametrize("boundary", ["flush", "close"])
def test_object_download_flush_or_close_failure_removes_only_new_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, portable: bool, boundary: str
) -> None:
    monkeypatch.chdir(tmp_path)
    if portable:
        monkeypatch.setattr(download_paths, "_object_directory_handles_supported", lambda: False)
    old_path = Path(download_paths.write_object_download(ENDPOINT, "bucket", "notes/data.bin", b"old\x00\xff"))
    real_fdopen = os.fdopen
    failure = OSError(f"controlled {boundary} failure")

    class FailedBoundary:
        def __init__(self, descriptor: int, mode: str, *, closefd: bool = True) -> None:
            self.handle = real_fdopen(descriptor, mode, closefd=closefd)

        def __enter__(self) -> FailedBoundary:
            return self

        def __exit__(self, *_args: object) -> None:
            if boundary == "flush":
                try:
                    raise failure
                finally:
                    self.handle.close()
            self.handle.close()
            raise failure

        def write(self, body: bytes) -> int:
            return self.handle.write(body)

    monkeypatch.setattr(download_paths.os, "fdopen", FailedBoundary)
    with pytest.raises(OSError) as raised:
        download_paths.write_object_download(ENDPOINT, "bucket", "notes/data.bin", b"new\x00\xffpayload")

    assert raised.value is failure
    assert old_path.read_bytes() == b"old\x00\xff"
    assert sorted(path.name for path in old_path.parent.iterdir()) == ["data.bin"]


@pytest.mark.parametrize("boundary", ["flush", "close"])
def test_unique_file_flush_or_close_failure_removes_only_new_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, boundary: str
) -> None:
    destination = tmp_path / "artifact.bin"
    destination.write_bytes(b"old\x00\xff")
    real_open = Path.open
    failure = OSError(f"controlled {boundary} failure")

    class FailedBoundary:
        def __init__(self, path: Path, mode: str) -> None:
            self.handle = real_open(path, mode)

        def __enter__(self) -> FailedBoundary:
            return self

        def __exit__(self, *_args: object) -> None:
            if boundary == "flush":
                try:
                    raise failure
                finally:
                    self.handle.close()
            self.handle.close()
            raise failure

        def fileno(self) -> int:
            return self.handle.fileno()

        def write(self, body: bytes) -> int:
            return self.handle.write(body)

    def controlled_open(path: Path, mode: str = "r", *args: object, **kwargs: object):
        if path.name.startswith("artifact") and mode == "xb":
            return FailedBoundary(path, mode)
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", controlled_open)
    with pytest.raises(OSError) as raised:
        download_paths.write_unique_file(str(destination), b"new\x00\xffpayload")

    assert raised.value is failure
    assert destination.read_bytes() == b"old\x00\xff"
    assert not (tmp_path / "artifact.bin-2").exists()


@pytest.mark.parametrize("portable", [False, True], ids=["dirfd", "portable"])
def test_object_download_fstat_failure_does_not_replace_existing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, portable: bool
) -> None:
    monkeypatch.chdir(tmp_path)
    if portable:
        monkeypatch.setattr(download_paths, "_object_directory_handles_supported", lambda: False)
    old_path = Path(download_paths.write_object_download(ENDPOINT, "bucket", "notes/data.bin", b"old"))
    failure = OSError("controlled fstat failure")

    def failed_fstat(_descriptor: int) -> os.stat_result:
        raise failure

    monkeypatch.setattr(download_paths.os, "fstat", failed_fstat)
    with pytest.raises(OSError) as raised:
        download_paths.write_object_download(ENDPOINT, "bucket", "notes/data.bin", b"new")

    assert raised.value is failure
    assert old_path.read_bytes() == b"old"
    partial_path = old_path.with_name("data-2.bin")
    assert partial_path.exists() and partial_path.read_bytes() == b""
