"""Opt-in local regression fixtures for old GNU sparse TAR streams."""

from __future__ import annotations

import gzip
import io
import os
import tarfile
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline GNU sparse TAR cases", allow_module_level=True)

from redposture_core.discovery_tar import StreamingTarArchive, open_tar_stream  # noqa: E402


def _number(value: int, width: int = 12) -> bytes:
    encoded = f"{value:0{width - 1}o}".encode("ascii") + b"\0"
    assert len(encoded) == width
    return encoded


def _old_sparse_header(
    name: str,
    stored_size: int,
    logical_size: int,
    extents: list[tuple[int, int]],
    *,
    extended: bool,
) -> bytes:
    member = tarfile.TarInfo(name)
    member.type = tarfile.GNUTYPE_SPARSE
    member.size = stored_size
    block = bytearray(member.tobuf(format=tarfile.GNU_FORMAT))
    assert len(block) == tarfile.BLOCKSIZE
    for index, (offset, length) in enumerate(extents):
        start = 386 + index * 24
        block[start : start + 12] = _number(offset)
        block[start + 12 : start + 24] = _number(length)
    block[482] = 1 if extended else 0
    block[483:495] = _number(logical_size)
    block[148:156] = b" " * 8
    checksum = sum(block)
    block[148:156] = f"{checksum:06o}\0 ".encode("ascii")
    return bytes(block)


def _extension_block(extents: list[tuple[int, int]], *, extended: bool) -> bytes:
    assert len(extents) <= 21
    block = bytearray(tarfile.BLOCKSIZE)
    for index, (offset, length) in enumerate(extents):
        start = index * 24
        block[start : start + 12] = _number(offset)
        block[start + 12 : start + 24] = _number(length)
    block[504] = 1 if extended else 0
    return bytes(block)


def _regular_member(name: str, data: bytes) -> bytes:
    header = tarfile.TarInfo(name)
    header.size = len(data)
    return header.tobuf(format=tarfile.GNU_FORMAT) + data + b"\0" * (-len(data) % tarfile.BLOCKSIZE)


def _sparse_member(
    name: str,
    extents: list[tuple[int, int]],
    logical_size: int,
    stored: bytes,
    *,
    extension_blocks: list[tuple[list[tuple[int, int]], bool]] | None = None,
) -> bytes:
    blocks = extension_blocks or []
    header = _old_sparse_header(name, len(stored), logical_size, extents[:4], extended=bool(blocks))
    extra = b"".join(_extension_block(rows, extended=more) for rows, more in blocks)
    return header + extra + stored + b"\0" * (-len(stored) % tarfile.BLOCKSIZE)


def _end() -> bytes:
    return b"\0" * (2 * tarfile.BLOCKSIZE)


class _ShortInput(io.BytesIO):
    def __init__(self, value: bytes, limit: int) -> None:
        super().__init__(value)
        self.limit = limit
        self.max_read = 0

    def read(self, size: int | None = -1) -> bytes:
        assert size is not None and size >= 0
        self.max_read = max(self.max_read, size)
        return super().read(min(size, self.limit))


def _spool_path(archive: StreamingTarArchive) -> Path:
    spool = archive._spool
    assert spool is not None and spool.temporary is not None
    path = Path(spool.temporary.name)
    assert path.is_dir()
    return path


def test_old_gnu_sparse_without_extension_blocks_preserves_trailing_holes() -> None:
    extents = [(4, 3), (15, 2)]
    stored = b"abcde"
    logical_size = 27
    data = _sparse_member("plain-sparse.dat", extents, logical_size, stored) + _end()
    expected = bytearray(logical_size)
    expected[4:7] = b"abc"
    expected[15:17] = b"de"

    with open_tar_stream(io.BytesIO(data)) as archive:
        member = next(iter(archive))
        assert [extent for extent in member.sparse if extent != (0, 0)] == extents
        assert archive.extractfile(member).read() == bytes(expected)
        assert list(archive) == []


@pytest.mark.parametrize("short_read", [1, 7, 37])
def test_old_gnu_sparse_extension_chain_reconstructs_and_keeps_next_member(short_read: int) -> None:
    extents = [(index * 3 + 1, 1) for index in range(28)]
    stored = bytes(65 + index for index in range(len(extents)))
    logical_size = extents[-1][0] + 9
    first_extensions = [(offset, length) for offset, length in extents[4:25]]
    last_extensions = [(offset, length) for offset, length in extents[25:]]
    data = (
        _sparse_member(
            "sparse.dat",
            extents,
            logical_size,
            stored,
            extension_blocks=[(first_extensions, True), (last_extensions, False)],
        )
        + _regular_member("after.dat", b"next-record")
        + _end()
    )
    expected = bytearray(logical_size)
    for (offset, length), value in zip(extents, stored, strict=True):
        assert length == 1
        expected[offset] = value

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as reference:
        by_name = reference.extractfile("sparse.dat")
        assert by_name is not None
        with by_name:
            assert by_name.read() == bytes(expected)
        assert reference.getnames() == ["sparse.dat", "after.dat"]

    source = _ShortInput(data, short_read)
    with open_tar_stream(source) as archive:
        sparse = next(iter(archive))
        assert sparse.name == "sparse.dat"
        assert sparse.size == logical_size
        assert list(sparse.sparse) == extents
        reader = archive.extractfile(sparse)
        assert reader.read(11) + reader.read(23) + reader.read() == bytes(expected)

        following = next(iter(archive))
        assert following.name == "after.dat"
        assert archive.extractfile(following).read() == b"next-record"
        assert list(archive) == []
    assert not source.closed
    assert source.max_read <= 65536


def test_old_gnu_sparse_extension_chain_also_works_in_gzip_stream() -> None:
    extents = [(2, 2), (9, 1), (15, 2), (24, 1), (31, 2)]
    stored = b"ABXYZ!12"
    logical_size = 40
    sparse = _sparse_member(
        "compressed-sparse.dat",
        extents[:4],
        logical_size,
        stored,
        extension_blocks=[(extents[4:], False)],
    )
    source = _ShortInput(gzip.compress(sparse + _end()), 5)
    expected = bytearray(logical_size)
    for (offset, length), value in zip(extents, (b"AB", b"X", b"YZ", b"!", b"12"), strict=True):
        expected[offset : offset + length] = value

    with open_tar_stream(source) as archive:
        member = next(iter(archive))
        assert [extent for extent in member.sparse if extent != (0, 0)] == extents
        assert archive.extractfile(member).read() == bytes(expected)
        assert list(archive) == []
    assert not source.closed


@pytest.mark.parametrize(
    "trailer",
    [
        pytest.param(b"\0" * 170, id="first-extension-truncated"),
        pytest.param(_extension_block([(10, 2)], extended=True), id="second-extension-missing"),
    ],
)
def test_old_gnu_sparse_truncated_extension_block_is_deterministic_and_cleans_spool(trailer: bytes) -> None:
    header = _old_sparse_header("truncated.dat", 0, 20, [(2, 3)], extended=True)
    source = _ShortInput(header + trailer, 13)

    with pytest.raises(tarfile.ReadError, match="unexpected end of data"), open_tar_stream(source) as archive:
        spool_path = _spool_path(archive)
        next(iter(archive))

    assert not spool_path.exists()
    assert not source.closed


def test_old_gnu_sparse_truncated_header_is_deterministic_and_cleans_spool() -> None:
    header = _old_sparse_header("truncated-header.dat", 0, 20, [(2, 3)], extended=False)
    source = _ShortInput(header[: tarfile.BLOCKSIZE - 1], 17)

    with pytest.raises(tarfile.ReadError, match="truncated (TAR )?header"), open_tar_stream(source) as archive:
        spool_path = _spool_path(archive)
        next(iter(archive))

    assert not spool_path.exists()
    assert not source.closed


def test_old_gnu_sparse_truncated_data_follows_a_readable_prior_member_and_cleans_spool() -> None:
    prior = _regular_member("prior.dat", b"complete")
    broken = _old_sparse_header("broken.dat", 5, 12, [(3, 5)], extended=False) + b"xy"
    source = _ShortInput(prior + broken, 9)

    with pytest.raises(tarfile.ReadError, match="unexpected end of data"), open_tar_stream(source) as archive:
        spool_path = _spool_path(archive)
        first = next(iter(archive))
        assert first.name == "prior.dat"
        assert archive.extractfile(first).read() == b"complete"
        second = next(iter(archive))
        assert second.name == "broken.dat"
        archive.extractfile(second).read()

    # A retained member owns its disk-backed extent metadata after close.
    assert [extent for extent in second.sparse if extent != (0, 0)] == [(3, 5)]
    del first, second
    assert not spool_path.exists()
    assert not source.closed


def test_old_gnu_sparse_abort_at_extension_read_boundary_cleans_spool() -> None:
    data = (
        _sparse_member(
            "abort.dat",
            [(1, 1), (3, 1), (5, 1), (7, 1), (9, 1)],
            12,
            b"abcde",
            extension_blocks=[([(9, 1)], False)],
        )
        + _end()
    )
    source = _ShortInput(data, 19)

    def check() -> None:
        if source.tell() > tarfile.BLOCKSIZE:
            raise TimeoutError("fixture deadline inside a sparse extension block")

    with pytest.raises(TimeoutError, match="fixture deadline"), open_tar_stream(source, check=check) as archive:
        spool_path = _spool_path(archive)
        next(iter(archive))

    assert tarfile.BLOCKSIZE < source.tell() < tarfile.BLOCKSIZE * 2
    assert not spool_path.exists()
    assert not source.closed
