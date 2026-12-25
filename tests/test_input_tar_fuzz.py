"""Opt-in offline fuzzing for TAR input boundaries and archive integrity."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import tarfile
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline input fuzz cases", allow_module_level=True)

from hypothesis import example, given  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from redposture_core.discovery_tar import open_tar_stream  # noqa: E402


def _archive(entries: list[tuple[str, bytes]]) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as writer:
        for name, body in entries:
            member = tarfile.TarInfo(name)
            member.size = len(body)
            writer.addfile(member, io.BytesIO(body))
    return output.getvalue()


def _encode(data: bytes, compression: str) -> bytes:
    if compression == "none":
        return data
    if compression == "gz":
        return gzip.compress(data, mtime=0)
    if compression == "bz2":
        return bz2.compress(data)
    return lzma.compress(data, preset=0)


@contextmanager
def _spool_directory() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as directory, pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(tempfile, "tempdir", directory)
        yield Path(directory)


class _FragmentedInput(io.BytesIO):
    def __init__(self, value: bytes, fragment: int) -> None:
        super().__init__(value)
        self.fragment = fragment

    def read(self, size: int | None = -1) -> bytes:
        assert size is not None and size >= 0
        return super().read(min(size, self.fragment))

    def seek(self, *_args: object) -> int:
        raise AssertionError("the TAR reader must not seek its caller-owned stream")


class _PrefixThenError(io.BytesIO):
    def __init__(self, prefix: bytes, error: OSError) -> None:
        super().__init__(prefix)
        self.error = error
        self._raised = False

    def read(self, size: int | None = -1) -> bytes:
        if self._raised:
            raise self.error
        prefix = super().read(size)
        if prefix:
            self._raised = True
            return prefix
        raise self.error


def _read_members(source: _FragmentedInput) -> list[tuple[str, bytes]]:
    actual = []
    with open_tar_stream(source) as archive:
        for member in archive:
            assert isinstance(member.name, str)
            stream = archive.extractfile(member)
            assert stream is not None
            with stream:
                actual.append((member.name, stream.read()))
    return actual


_name = st.one_of(
    st.text(alphabet="abcXYZ012_-", min_size=1, max_size=48).map(lambda value: "nested/" + value),
    st.sampled_from(("unicode/λ-file", "unicode/東京", "long/" + "n" * 180)),
)
_entry = st.tuples(_name, st.binary(max_size=1400))
_entries = st.lists(_entry, min_size=1, max_size=5)


@given(
    compression=st.sampled_from(("none", "gz", "bz2", "xz")),
    entries=_entries,
    fragment=st.integers(min_value=1, max_value=257),
)
@example(
    compression="none",
    entries=[("unicode/λ-file", b""), ("padding/" + "n" * 180, b"a" * 511), ("last", b"z" * 513)],
    fragment=1,
)
@example(
    compression="gz",
    entries=[("nested/one", b"x" * 512), ("unicode/東京", b"y" * 1400)],
    fragment=3,
)
@example(compression="bz2", entries=[("entry", b"first"), ("entry", b"second")], fragment=2)
@example(compression="xz", entries=[("unicode/東京", b""), ("entry", b"last")], fragment=5)
def test_synthetic_tar_roundtrips_members_across_short_reads(
    compression: str, entries: list[tuple[str, bytes]], fragment: int
) -> None:
    with _spool_directory() as spool_dir:
        source = _FragmentedInput(_encode(_archive(entries), compression), fragment)

        assert _read_members(source) == entries
        assert not source.closed
        assert list(spool_dir.iterdir()) == []


@given(
    first_length=st.sampled_from((0, 1, 511, 512, 513)),
    cut_offset=st.one_of(st.integers(min_value=1, max_value=511), st.integers(min_value=512, max_value=1023)),
    fragment=st.integers(min_value=1, max_value=17),
)
@example(first_length=0, cut_offset=511, fragment=1)
@example(first_length=511, cut_offset=512, fragment=7)
@example(first_length=512, cut_offset=513, fragment=13)
def test_truncated_second_member_preserves_first_and_raises(first_length: int, cut_offset: int, fragment: int) -> None:
    with _spool_directory() as spool_dir:
        first_body = b"f" * first_length
        second_body = b"second member has a longer synthetic body" * 20
        data = _archive([("first", first_body), ("second", second_body)])
        second_header = 512 + ((len(first_body) + 511) // 512) * 512
        source = _FragmentedInput(data[: second_header + cut_offset], fragment)

        with open_tar_stream(source) as archive:
            first = next(archive)
            assert first.name == "first"
            first_stream = archive.extractfile(first)
            assert first_stream is not None
            with first_stream:
                assert first_stream.read() == first_body
            # Retained members keep their metadata readable beyond archive close.
            del first, first_stream

            if cut_offset < 512:
                with pytest.raises(tarfile.ReadError):
                    next(archive)
            else:
                second = next(archive)
                assert second.name == "second"
                second_stream = archive.extractfile(second)
                assert second_stream is not None
                with second_stream, pytest.raises(tarfile.ReadError):
                    second_stream.read()
                del second, second_stream

        assert not source.closed
        assert list(spool_dir.iterdir()) == []


def test_bad_header_checksum_is_rejected_and_spool_is_removed() -> None:
    data = bytearray(_archive([("neutral", b"small inert bytes")]))
    data[0] ^= 1
    source = _FragmentedInput(bytes(data), 13)

    with _spool_directory() as spool_dir:
        with pytest.raises(tarfile.ReadError):
            _read_members(source)
        assert not source.closed
        assert list(spool_dir.iterdir()) == []


def test_corrupt_gzip_footer_is_rejected_and_spool_is_removed() -> None:
    data = bytearray(_encode(_archive([("neutral", b"x" * 513)]), "gz"))
    data[-8] ^= 1
    source = _FragmentedInput(bytes(data), 5)

    with _spool_directory() as spool_dir:
        with pytest.raises(gzip.BadGzipFile):
            _read_members(source)
        assert not source.closed
        assert list(spool_dir.iterdir()) == []


def test_unsupported_explicit_compression_cleans_up_initialization_spool() -> None:
    source = _FragmentedInput(b"tiny neutral fixture", 2)

    with _spool_directory() as spool_dir:
        with pytest.raises(ValueError, match="unsupported TAR compression") as raised:
            with open_tar_stream(source, compression="unsupported"):
                pytest.fail("unsupported compression must fail during initialization")

        # Keep the exception alive while checking cleanup, as callers may retain it.
        assert str(raised.value) == "unsupported TAR compression"
        assert not source.closed
        assert list(spool_dir.iterdir()) == []


def test_header_sniff_read_error_cleans_up_initialization_spool() -> None:
    error = OSError("controlled header sniff failure")
    source = _PrefixThenError(b"tiny", error)

    with _spool_directory() as spool_dir:
        with pytest.raises(OSError) as raised:
            with open_tar_stream(source):
                pytest.fail("header sniff failure must fail during initialization")

        assert raised.value is error
        assert not source.closed
        assert list(spool_dir.iterdir()) == []
