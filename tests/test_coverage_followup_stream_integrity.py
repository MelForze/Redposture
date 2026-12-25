"""Opt-in range integrity regressions using only neutral local byte fixtures."""

from __future__ import annotations

import io
import os
import tarfile
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run stream integrity follow-up", allow_module_level=True)

from redposture_core.discovery_sources import SourceManifest  # noqa: E402
from redposture_core.discovery_tar import open_tar_stream  # noqa: E402
from redposture_core.storage_discovery import DiscoveryCollector, _download_http_ranges  # noqa: E402


def _number(value: int, width: int = 12) -> bytes:
    return f"{value:0{width - 1}o}".encode("ascii") + b"\0"


def _old_sparse_header(
    name: str, stored_size: int, logical_size: int, extent: tuple[int, int], *, extended: bool = False
) -> bytes:
    member = tarfile.TarInfo(name)
    member.type = tarfile.GNUTYPE_SPARSE
    member.size = stored_size
    block = bytearray(member.tobuf(format=tarfile.GNU_FORMAT))
    block[386:398] = _number(extent[0])
    block[398:410] = _number(extent[1])
    block[482] = 1 if extended else 0
    block[483:495] = _number(logical_size)
    block[148:156] = b" " * 8
    block[148:156] = f"{sum(block):06o}\0 ".encode("ascii")
    return bytes(block)


def test_old_gnu_sparse_extent_cannot_read_across_next_member_header() -> None:
    sparse = _old_sparse_header("sparse.dat", stored_size=1, logical_size=520, extent=(0, 520))
    following = tarfile.TarInfo("following.txt")
    following.size = 1
    following_header = following.tobuf(format=tarfile.GNU_FORMAT)
    raw = sparse + b"x" + b"\0" * 511 + following_header + b"y" + b"\0" * 511 + b"\0" * 1024

    with open_tar_stream(io.BytesIO(raw)) as archive:
        with pytest.raises((tarfile.ReadError, EOFError, OSError)):
            next(archive)


def test_old_gnu_sparse_zero_offset_extent_and_following_member_stay_exact() -> None:
    header = _old_sparse_header("sparse.dat", stored_size=1, logical_size=5, extent=(0, 1))
    following = tarfile.TarInfo("following.txt")
    following.size = 1
    raw = header + b"x" + b"\0" * 511 + following.tobuf(format=tarfile.GNU_FORMAT) + b"y" + b"\0" * 511
    raw += b"\0" * 1024

    with open_tar_stream(io.BytesIO(raw)) as archive:
        member = next(archive)
        assert archive.extractfile(member).read() == b"x\0\0\0\0"
        member = next(archive)
        assert member.name == "following.txt"
        assert archive.extractfile(member).read() == b"y"


def test_old_gnu_sparse_invalid_extension_number_is_not_silently_accepted(tmp_path, monkeypatch) -> None:
    import redposture_core.discovery_tar as module

    monkeypatch.setattr(module.tempfile, "tempdir", str(tmp_path))
    header = _old_sparse_header("sparse.dat", stored_size=2, logical_size=16, extent=(1, 1), extended=True)
    extension = bytearray(tarfile.BLOCKSIZE)
    extension[:12] = b"not-a-number"
    extension[12:24] = _number(1)
    following = tarfile.TarInfo("following.txt")
    following.size = 1
    raw = (
        header
        + bytes(extension)
        + b"xy"
        + b"\0" * 510
        + following.tobuf(format=tarfile.GNU_FORMAT)
        + b"z"
        + b"\0" * 511
        + b"\0" * 1024
    )

    with open_tar_stream(io.BytesIO(raw)) as archive:
        spool_path = Path(archive._spool.temporary.name)
        with pytest.raises(tarfile.ReadError, match="invalid GNU sparse extent"):
            next(archive)
    assert not spool_path.exists()


def _collector(*, budget: int = 64) -> DiscoveryCollector:
    context = SimpleNamespace(
        args=SimpleNamespace(discover_max_bytes=budget, discover_time=30), host="fixture", port=80
    )
    return DiscoveryCollector("gitlab", context, {"status": "open_no_auth"})


def test_stable_etag_with_changed_content_range_total_is_rejected() -> None:
    collector = _collector()

    def get(_path: str, _cap: int, start: int) -> tuple[int, bytes, dict[str, str], None]:
        end = min(start + 4, 8)
        total = 8 if start == 0 else 9
        return (
            206,
            b"abcdefgh"[start:end],
            {"content-range": f"bytes {start}-{end - 1}/{total}", "etag": '"stable-version"'},
            None,
        )

    with tempfile.SpooledTemporaryFile() as spool:
        assert not _download_http_ranges(collector, get, "/neutral", "object", spool, require_validator=True)
        spool.seek(0)
        assert spool.read() == b"abcd"

    assert collector.result()["partial_reasons"] == ["object: invalid_content_range"]


def test_stable_total_and_etag_accept_exact_consecutive_ranges() -> None:
    collector = _collector()
    body = b"abcdefgh"

    def get(_path: str, _cap: int, start: int) -> tuple[int, bytes, dict[str, str], None]:
        end = min(start + 4, len(body))
        return (
            206,
            body[start:end],
            {"content-range": f"bytes {start}-{end - 1}/{len(body)}", "etag": '"stable-version"'},
            None,
        )

    with tempfile.SpooledTemporaryFile() as spool:
        assert _download_http_ranges(collector, get, "/neutral", "object", spool, require_validator=True)
        spool.seek(0)
        assert spool.read() == body

    assert collector.result()["partial_reasons"] == []


def test_bad_object_is_not_scanned_and_neighbor_counts_as_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    import redposture_core.storage_discovery as storage

    collector = _collector()
    collector.source_manifest = SourceManifest()
    scanned: list[tuple[str, bytes]] = []

    def record_scan(_collector: DiscoveryCollector, spool: Any, source: str, _media_type: str, **_kwargs: Any) -> None:
        spool.seek(0)
        scanned.append((source, spool.read()))

    monkeypatch.setattr(storage, "_scan_spooled_blob", record_scan)

    def read_object(name: str, body: bytes, *, changed_total: bool) -> None:
        with collector.source_attempt("gitlab.repository_files", scope="selected_projects") as evidence:

            def get(_path: str, _cap: int, start: int) -> tuple[int, bytes, dict[str, str], None]:
                end = min(start + 4, len(body))
                total = len(body) + int(changed_total and start > 0)
                return (
                    206,
                    body[start:end],
                    {"content-range": f"bytes {start}-{end - 1}/{total}", "etag": '"same-version"'},
                    None,
                )

            with tempfile.SpooledTemporaryFile() as spool:
                if _download_http_ranges(collector, get, "/neutral/" + name, name, spool, require_validator=True):
                    storage._scan_spooled_blob(collector, spool, name, "text/plain")
                    evidence.accept()

    read_object("first", b"first123", changed_total=True)
    read_object("neighbor", b"next4567", changed_total=False)

    result = collector.result()
    assert scanned == [("neighbor", b"next4567")]
    assert result["partial_reasons"] == ["first: invalid_content_range"]
    assert result["sources"] == [
        {
            "id": "gitlab.repository_files",
            "implemented": True,
            "requested": 2,
            "read": 1,
            "denied": 0,
            "unsupported": False,
            "complete": False,
            "scope": "selected_projects",
        }
    ]
