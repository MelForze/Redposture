"""Opt-in offline failures at inventory and unique-download output boundaries."""

from __future__ import annotations

import errno
import os
from io import StringIO
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline output boundary cases", allow_module_level=True)

from redposture_core import download_paths, inventory_output  # noqa: E402


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_inventory_report_write_failure_removes_partial_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fmt: str
) -> None:
    destination = tmp_path / f"report.{fmt}"
    failure = OSError("controlled inventory report write failure")

    if fmt == "txt":

        def partial_write(stream: Any, _module: str, _row: Any, *, color: bool) -> None:
            _ = color
            stream.write("partial inventory record\n")
            raise failure

        monkeypatch.setattr(inventory_output, "write_objects", partial_write)
    else:

        def interrupted_chunks(_report: Any):
            yield '{"partial":'
            raise failure

        monkeypatch.setattr(inventory_output, "iter_json_chunks", interrupted_chunks)

    with pytest.raises(OSError) as raised:
        inventory_output.emit_report(
            {"targets": [{"host": "local", "port": 7000}]},
            module="demo",
            fmt=fmt,
            output=str(destination),
            color=False,
            render_metadata=lambda _row: "",
        )

    assert raised.value is failure
    assert not destination.exists()


def test_repeated_unique_directory_allocation_preserves_both_outputs(tmp_path: Path) -> None:
    destination = str(tmp_path / "downloads" / "same-result")
    first = Path(download_paths.unique_directory(destination))
    (first / "fixture.txt").write_text("first", encoding="utf-8")

    second = Path(download_paths.unique_directory(destination))
    (second / "fixture.txt").write_text("second", encoding="utf-8")

    assert first != second
    assert (first / "fixture.txt").read_text(encoding="utf-8") == "first"
    assert (second / "fixture.txt").read_text(encoding="utf-8") == "second"


@pytest.mark.parametrize(
    ("status_field", "expected"),
    [({}, "unavailable"), ({"status": None}, "unavailable"), ({"status": "partial"}, "partial")],
    ids=["omitted", "null", "partial"],
)
def test_inventory_summary_status_uses_unavailable_fallback(status_field: dict[str, object], expected: str) -> None:
    stream = StringIO()
    inventory_output.write_discovery(
        stream,
        "demo",
        {"host": "local", "port": 7000, "content_discovery": {**status_field, "findings": []}},
        color=False,
    )

    text = stream.getvalue()
    assert f"(status:{expected})" in text
    assert "\x1b" not in text


@pytest.mark.parametrize("write_mode", ["short", "raise"])
def test_unique_file_write_failure_removes_only_its_partial_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, write_mode: str
) -> None:
    destination = tmp_path / "bundle.bin"
    destination.write_bytes(b"pre-existing")
    failure = OSError("controlled unique file write failure")
    real_open = Path.open

    class BrokenHandle:
        def __init__(self, path: Path, mode: str) -> None:
            self.handle = real_open(path, mode)

        def __enter__(self) -> BrokenHandle:
            return self

        def __exit__(self, *_args: object) -> None:
            self.handle.close()

        def fileno(self) -> int:
            return self.handle.fileno()

        def write(self, body: bytes) -> int:
            self.handle.write(body[:2])
            self.handle.flush()
            if write_mode == "raise":
                raise failure
            return min(2, len(body))

    def controlled_open(path: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if path.name.startswith("bundle") and mode == "xb":
            return BrokenHandle(path, mode)
        return real_open(path, mode, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", controlled_open)
        with pytest.raises(OSError) as raised:
            download_paths.write_unique_file(str(destination), b"complete payload")

    assert "incomplete download write" in str(raised.value) if write_mode == "short" else raised.value is failure
    assert destination.read_bytes() == b"pre-existing"
    assert not (tmp_path / "bundle-2").exists()


@pytest.mark.parametrize("portable", [False, True], ids=["dirfd", "portable"])
def test_object_download_closes_descriptor_when_file_wrapper_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, portable: bool
) -> None:
    if not portable and not download_paths._object_directory_handles_supported():
        pytest.skip("directory descriptors are unavailable")
    endpoint = "http://local.invalid:9000"
    monkeypatch.chdir(tmp_path)
    if portable:
        monkeypatch.setattr(download_paths, "_object_directory_handles_supported", lambda: False)
    old_path = Path(download_paths.write_object_download(endpoint, "bucket", "notes/data.bin", b"existing"))
    captured: list[int] = []
    failure = OSError("controlled failure opening a file wrapper")

    def failed_fdopen(descriptor: int, *_args: Any, **_kwargs: Any) -> Any:
        captured.append(descriptor)
        raise failure

    try:
        with monkeypatch.context() as patch:
            patch.setattr(download_paths.os, "fdopen", failed_fdopen)
            with pytest.raises(OSError) as raised:
                download_paths.write_object_download(endpoint, "bucket", "notes/data.bin", b"replacement")
        assert raised.value is failure
        assert old_path.read_bytes() == b"existing"
        assert list(old_path.parent.iterdir()) == [old_path]
        (descriptor,) = captured
        with pytest.raises(OSError) as closed:
            os.fstat(descriptor)
        assert closed.value.errno == errno.EBADF
    finally:
        for descriptor in captured:
            try:
                os.close(descriptor)
            except OSError:
                pass

    retry = Path(download_paths.write_object_download(endpoint, "bucket", "notes/data.bin", b"replacement"))
    assert retry.name == "data-2.bin"
    assert retry.read_bytes() == b"replacement"
    assert old_path.read_bytes() == b"existing"
