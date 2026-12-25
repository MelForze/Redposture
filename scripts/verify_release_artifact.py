#!/usr/bin/env python3
"""Fail closed when a RedPosture wheel misses runtime data or CLI metadata."""

from __future__ import annotations

import argparse
import base64
import configparser
import csv
import hashlib
import io
import json
import re
import zipfile
from email.parser import Parser
from pathlib import Path

_VERSION_RE = re.compile(r'^version\s*=\s*["\']([^"\']+)["\']\s*$', re.MULTILINE)
_RECORD_CHUNK_SIZE = 1024 * 1024
_RECORD_HASH_ALGORITHMS = frozenset(
    {"sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512", "blake2b", "blake2s"}
)


def _project_version(root: Path) -> str:
    match = _VERSION_RE.search((root / "pyproject.toml").read_text(encoding="utf-8"))
    if match is None:
        raise ValueError("project version is missing from pyproject.toml")
    return match.group(1)


def _dist_info_root(name: str) -> str | None:
    parent, separator, _filename = name.rpartition("/")
    if not separator or "/" in parent or not parent.endswith(".dist-info"):
        return None
    return parent


def _validate_member_path(name: str) -> None:
    """Reject non-relative or non-canonical wheel member paths."""
    path = name[:-1] if name.endswith("/") else name
    parts = path.split("/")
    if (
        not path
        or "\x00" in name
        or "\\" in name
        or name.startswith("/")
        or re.match(r"^[A-Za-z]:", path)
        or any(part in {"", ".", ".."} for part in parts)
    ):
        raise ValueError(f"wheel contains an invalid member path: {name!r}")


def _record_hash(archive: zipfile.ZipFile, member: zipfile.ZipInfo, algorithm: str) -> tuple[str, int]:
    normalized_algorithm = algorithm.casefold()
    if normalized_algorithm not in _RECORD_HASH_ALGORITHMS:
        raise ValueError(f"wheel RECORD uses unsupported hash algorithm for {member.filename}")
    try:
        digest = hashlib.new(normalized_algorithm)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"wheel RECORD uses unsupported hash algorithm for {member.filename}") from exc

    size = 0
    try:
        with archive.open(member) as source:
            while chunk := source.read(_RECORD_CHUNK_SIZE):
                digest.update(chunk)
                size += len(chunk)
    except Exception as exc:  # noqa: BLE001 - malformed ZIP streams can raise codec-specific exceptions
        raise ValueError(f"wheel file could not be read for RECORD verification: {member.filename}") from exc
    return base64.urlsafe_b64encode(digest.digest()).decode("ascii").rstrip("="), size


def _verify_record(archive: zipfile.ZipFile, members: list[zipfile.ZipInfo], record_path: str) -> None:
    member_by_name = {member.filename: member for member in members if not member.is_dir()}
    record_root = _dist_info_root(record_path)
    signature_paths = {
        f"{record_root}/RECORD.jws",
        f"{record_root}/RECORD.p7s",
    }
    expected_names = set(member_by_name) - signature_paths
    entries: dict[str, tuple[str, str]] = {}
    try:
        with archive.open(member_by_name[record_path]) as raw_record:
            with io.TextIOWrapper(raw_record, encoding="utf-8", newline="") as text_record:
                for row in csv.reader(text_record, strict=True):
                    if len(row) != 3 or not row[0]:
                        raise ValueError("wheel RECORD rows must contain a path, hash and size")
                    name, file_hash, file_size = row
                    if name in entries:
                        raise ValueError(f"wheel RECORD contains duplicate entry: {name}")
                    entries[name] = (file_hash, file_size)
    except UnicodeDecodeError as exc:
        raise ValueError("wheel RECORD is malformed or unreadable") from exc
    except ValueError:
        raise
    except Exception as exc:  # noqa: BLE001 - report malformed RECORD and ZIP stream failures uniformly
        raise ValueError("wheel RECORD is malformed or unreadable") from exc

    missing = sorted(expected_names - set(entries))
    extra = sorted(set(entries) - expected_names)
    if missing:
        raise ValueError(f"wheel RECORD is missing files: {', '.join(missing)}")
    if extra:
        raise ValueError(f"wheel RECORD lists files that are not in the archive: {', '.join(extra)}")

    for name in sorted(expected_names):
        file_hash, file_size = entries[name]
        if name == record_path:
            if file_hash or file_size:
                raise ValueError("wheel RECORD self-entry must have empty hash and size")
            continue
        if not file_hash:
            raise ValueError(f"wheel RECORD has no hash for {name}")
        if not file_size:
            raise ValueError(f"wheel RECORD has no size for {name}")
        if not file_size.isascii() or not file_size.isdecimal():
            raise ValueError(f"wheel RECORD has an invalid size for {name}")
        algorithm, separator, recorded_digest = file_hash.partition("=")
        if not separator or not algorithm or not recorded_digest or "=" in recorded_digest:
            raise ValueError(f"wheel RECORD has an invalid hash for {name}")
        actual_digest, actual_size = _record_hash(archive, member_by_name[name], algorithm)
        if (file_size.lstrip("0") or "0") != str(actual_size):
            raise ValueError(f"wheel RECORD size mismatch for {name}")
        if recorded_digest != actual_digest:
            raise ValueError(f"wheel RECORD hash mismatch for {name}")


class _EntryPointParser(configparser.ConfigParser):
    def optionxform(self, optionstr: str) -> str:
        return optionstr


def _has_console_script(entry_points: str) -> bool:
    parser = _EntryPointParser(interpolation=None, delimiters=("=",), strict=True)
    try:
        parser.read_file(io.StringIO(entry_points))
        parser[parser.default_section].clear()
        group = parser["console_scripts"]
        value = group.get("redposture")
    except (configparser.Error, KeyError):
        return False
    return value is not None and re.fullmatch(r"\s*redposture_core\.cli\s*:\s*main\s*", value) is not None


def verify_wheel(path: Path, *, expected_version: str) -> None:
    if not path.is_file() or path.suffix != ".whl":
        raise ValueError(f"wheel does not exist: {path}")
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        names = [member.filename for member in members]
        metadata_names = [name for name in names if name.endswith(".dist-info/METADATA")]
        entry_point_names = [name for name in names if name.endswith(".dist-info/entry_points.txt")]
        record_names = [name for name in names if name.endswith(".dist-info/RECORD")]
        if len(metadata_names) != 1 or len(entry_point_names) != 1 or len(record_names) != 1:
            raise ValueError("wheel must contain exactly one METADATA, entry_points.txt and RECORD")
        wheel_names = [name for name in names if name.endswith(".dist-info/WHEEL")]
        if len(wheel_names) != 1:
            raise ValueError("wheel must contain exactly one WHEEL")
        dist_info_roots = {
            _dist_info_root(name) for name in (*metadata_names, *entry_point_names, *record_names, *wheel_names)
        }
        if None in dist_info_roots or len(dist_info_roots) != 1:
            raise ValueError("wheel metadata files must share one top-level .dist-info directory")

        seen_names: set[str] = set()
        duplicate_names: set[str] = set()
        for member in members:
            _validate_member_path(member.filename)
            if member.is_dir():
                continue
            if member.filename in seen_names:
                duplicate_names.add(member.filename)
            seen_names.add(member.filename)
        if duplicate_names:
            raise ValueError(f"wheel contains duplicate archive files: {', '.join(sorted(duplicate_names))}")

        required = {
            "redposture_core/cli.py",
            "redposture_core/module_registry.py",
            "redposture_core/cve.py",
            "redposture_core/data/cve_catalog.json",
        }
        missing = sorted(required.difference(names))
        if missing:
            raise ValueError(f"wheel is missing runtime files: {', '.join(missing)}")

        metadata = Parser().parsestr(archive.read(metadata_names[0]).decode("utf-8"))
        if metadata.get("Name", "").casefold() != "redposture":
            raise ValueError("wheel project name is not redposture")
        if metadata.get("Version") != expected_version:
            raise ValueError(
                f"wheel version {metadata.get('Version')!r} does not match pyproject version {expected_version!r}"
            )
        entry_points = archive.read(entry_point_names[0]).decode("utf-8")
        if not _has_console_script(entry_points):
            raise ValueError("wheel does not expose the redposture console script")

        _verify_record(archive, members, record_names[0])

        catalog = json.loads(archive.read("redposture_core/data/cve_catalog.json"))
        if not isinstance(catalog, dict) or not catalog.get("catalog_version"):
            raise ValueError("bundled CVE catalog has no catalog_version")
        entries = catalog.get("entries")
        if not isinstance(entries, list) or not entries:
            raise ValueError("bundled CVE catalog has no entries")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheels", nargs="+", type=Path)
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    expected_version = _project_version(root)
    for wheel in args.wheels:
        verify_wheel(wheel, expected_version=expected_version)
        print(f"[+] verified release wheel: {wheel}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
