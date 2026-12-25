"""Collision-resistant local names and exclusive download destinations."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from contextlib import ExitStack
from pathlib import Path
from typing import BinaryIO


def identity_component(value: str) -> str:
    """Retain exact identity even when readable filesystem slugs coincide."""
    label = re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("._-")[:64] or "item"
    return f"{label}-{hashlib.sha256(value.encode('utf-8')).hexdigest()}"


def write_unique_file(destination: str, body: bytes) -> str:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in range(1, 1000000):
        candidate = path if suffix == 1 else path.with_name(f"{path.name}-{suffix}")
        try:
            handle = candidate.open("xb")
        except FileExistsError:
            continue
        created: os.stat_result | None = None
        try:
            with handle:
                created = os.fstat(handle.fileno())
                _write_object_body(handle, body)
        except BaseException:
            if created is not None:
                try:
                    existing = candidate.lstat()
                    if (existing.st_dev, existing.st_ino) == (created.st_dev, created.st_ino):
                        candidate.unlink()
                except OSError:
                    pass
            raise
        return str(candidate)
    raise OSError("download destination suffix limit exceeded")


def unique_directory(destination: str) -> str:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in range(1, 1000000):
        candidate = path if suffix == 1 else path.with_name(f"{path.name}-{suffix}")
        try:
            candidate.mkdir()
            return str(candidate)
        except FileExistsError:
            continue
    raise OSError("download destination suffix limit exceeded")


_OBJECT_ENCODED_PREFIX = ".redposture-object-"
_WINDOWS_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{number}" for prefix in ("COM", "LPT") for number in "123456789¹²³"
}


def _object_component(value: str, *, force_encoded: bool = False) -> str:
    """Keep ordinary S3 names; encode non-portable/ambiguous components."""
    if (
        not force_encoded
        and value not in {"", ".", ".."}
        and not value.startswith(_OBJECT_ENCODED_PREFIX)
        and value.split(".", 1)[0].upper() not in _WINDOWS_RESERVED_NAMES
        and not value.endswith((".", " "))
        and len(value.encode("utf-8", errors="surrogatepass")) <= 180
        and all(ord(char) >= 32 and ord(char) != 127 and not 0xD800 <= ord(char) <= 0xDFFF for char in value)
        and not any(char in value for char in '/\\:<>"|?*')
    ):
        return value
    suffix = Path(value).suffix
    suffix = suffix if re.fullmatch(r"\.[a-zA-Z0-9]{1,16}", suffix) else ""
    digest = hashlib.sha256(value.encode("utf-8", errors="surrogatepass")).hexdigest()
    return f"{_OBJECT_ENCODED_PREFIX}{digest}{suffix}"


def _file_collision_name(name: str, number: int) -> str:
    if number == 1:
        return name
    suffix = Path(name).suffix
    stem = name[: -len(suffix)] if suffix else name
    return f"{stem}-{number}{suffix}"


def _object_directory_handles_supported() -> bool:
    return (
        hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and all(operation in os.supports_dir_fd for operation in (os.open, os.mkdir, os.stat, os.unlink))
    )


def _portable_object_parent(base: Path, components: list[str]) -> Path:
    current = base
    for component in components:
        current = current / component
        if current.is_symlink() or current.is_junction() or not current.is_dir():
            raise OSError("unsafe download directory: symlink, junction or non-directory")
        if current.resolve(strict=True) != current:
            raise OSError("download directory leaves the expected object tree")
    return current


def _write_object_body(handle: BinaryIO, body: bytes) -> None:
    written = handle.write(body)
    if written != len(body):
        raise OSError(f"incomplete download write ({written} of {len(body)} bytes)")


def _write_object_download_portable(endpoint: str, bucket: str, key: str, body: bytes) -> str:
    """Keep exclusive creation on platforms without directory handles.

    Existing symlinks/junctions are rejected and parents are rechecked before
    writing. Unlike the POSIX dirfd branch, these path checks cannot provide
    the same guarantee against concurrent directory replacement.
    """
    base = Path.cwd().resolve()
    pieces = ["minio-downloads", identity_component(endpoint), _object_component(bucket)]
    key_parts = key.split("/")
    pieces.extend(_object_component(part) for part in key_parts[:-1])
    filename = _object_component(key_parts[-1])
    actual: list[str] = []
    for index, component in enumerate(pieces):
        selected = component
        for collision in range(1, 1000000):
            parent = _portable_object_parent(base, actual)
            candidate = parent / selected
            if candidate.is_symlink() or candidate.is_junction():
                raise OSError("unsafe download directory: symlink or junction")
            try:
                candidate.mkdir(mode=0o700)
            except FileExistsError:
                if candidate.is_symlink() or candidate.is_junction():
                    raise OSError("unsafe download directory: symlink or junction") from None
                if not candidate.is_dir():
                    if index < 3 or not stat.S_ISREG(candidate.lstat().st_mode):
                        raise OSError("download directory is occupied by a non-directory") from None
                    encoded = _object_component(component, force_encoded=True)
                    selected = encoded if collision == 1 else f"{encoded}-{collision}"
                    continue
            _portable_object_parent(base, [*actual, selected])
            actual.append(selected)
            break
        else:
            raise OSError("download directory collision limit exceeded")
    for number in range(1, 1000000):
        selected = _file_collision_name(filename, number)
        candidate = _portable_object_parent(base, actual) / selected
        try:
            descriptor = os.open(
                candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode=0o600
            )
        except FileExistsError:
            continue
        created: os.stat_result | None = None
        try:
            with ExitStack() as owner:
                # Retain descriptor ownership even if the file wrapper fails.
                owner.callback(os.close, descriptor)
                created = os.fstat(descriptor)
                with os.fdopen(descriptor, "wb", closefd=False) as handle:
                    _portable_object_parent(base, actual)
                    _write_object_body(handle, body)
        except BaseException:
            if created is not None:
                try:
                    existing = candidate.lstat()
                    if (existing.st_dev, existing.st_ino) == (created.st_dev, created.st_ino):
                        candidate.unlink()
                except OSError:
                    pass
            raise
        return str(Path(*actual, selected))
    raise OSError("download destination suffix limit exceeded")


def write_object_download(endpoint: str, bucket: str, key: str, body: bytes) -> str:
    """Write a MinIO object tree without following directory symlinks.

    Endpoint namespaces remain exact and collision-resistant. Safe bucket/key
    names retain their spelling and separators; only unsafe components and
    actual file/directory collisions need a different local name.
    """
    if not _object_directory_handles_supported():
        return _write_object_download_portable(endpoint, bucket, key, body)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    pieces = ["minio-downloads", identity_component(endpoint), _object_component(bucket)]
    key_parts = key.split("/")
    pieces.extend(_object_component(part) for part in key_parts[:-1])
    filename = _object_component(key_parts[-1])
    with ExitStack() as stack:
        current = os.open(".", flags)
        stack.callback(os.close, current)
        actual: list[str] = []
        for index, component in enumerate(pieces):
            selected = component
            for collision in range(1, 1000000):
                try:
                    os.mkdir(selected, mode=0o700, dir_fd=current)
                except FileExistsError:
                    pass
                try:
                    child = os.open(selected, flags, dir_fd=current)
                    break
                except NotADirectoryError:
                    existing = os.stat(selected, dir_fd=current, follow_symlinks=False)
                    # S3 permits both "prefix" and "prefix/file". A local
                    # regular file is preserved, but a symlink is never used.
                    if index < 3 or not stat.S_ISREG(existing.st_mode):
                        raise
                    encoded = _object_component(component, force_encoded=True)
                    selected = encoded if collision == 1 else f"{encoded}-{collision}"
            else:
                raise OSError("download directory collision limit exceeded")
            stack.callback(os.close, child)
            current = child
            actual.append(selected)
        for number in range(1, 1000000):
            selected = _file_collision_name(filename, number)
            try:
                descriptor = os.open(
                    selected, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode=0o600, dir_fd=current
                )
            except FileExistsError:
                continue
            created: os.stat_result | None = None
            try:
                with ExitStack() as owner:
                    owner.callback(os.close, descriptor)
                    created = os.fstat(descriptor)
                    with os.fdopen(descriptor, "wb", closefd=False) as handle:
                        _write_object_body(handle, body)
            except BaseException:
                if created is not None:
                    try:
                        existing = os.stat(selected, dir_fd=current, follow_symlinks=False)
                        if (existing.st_dev, existing.st_ino) == (created.st_dev, created.st_ino):
                            os.unlink(selected, dir_fd=current)
                    except OSError:
                        pass
                raise
            return str(Path(*actual, selected))
    raise OSError("download destination suffix limit exceeded")
