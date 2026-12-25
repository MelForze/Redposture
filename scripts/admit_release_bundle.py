#!/usr/bin/env python3
"""Validate the exact source and wheel set admitted for a tagged release."""

from __future__ import annotations

import argparse
import gzip
import sys
import tarfile
import zlib
from email.parser import Parser
from pathlib import Path
from typing import Final

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.verify_release_artifact import _project_version, verify_wheel  # noqa: E402

_PACKAGE: Final = "redposture"


def admit_release_bundle(tag: str, dist_dir: Path, *, project_root: Path) -> tuple[Path, Path]:
    version = _project_version(project_root)
    expected_tag = f"v{version}"
    if tag != expected_tag:
        raise ValueError(f"release tag {tag!r} does not match project version tag {expected_tag!r}")
    if not dist_dir.is_dir():
        raise ValueError(f"distribution directory does not exist: {dist_dir}")

    artifacts = sorted(dist_dir.iterdir())
    expected_artifacts = f"{_PACKAGE}-{version}-*.whl and {_PACKAGE}-{version}.tar.gz"
    artifact_error = (
        f"release distribution {dist_dir} must contain exactly {expected_artifacts}; "
        f"found {[path.name for path in artifacts]}"
    )
    if len(artifacts) != 2 or any(path.is_symlink() or not path.is_file() for path in artifacts):
        raise ValueError(artifact_error)
    wheels = [path for path in artifacts if path.suffix == ".whl"]
    sdists = [path for path in artifacts if path.name.endswith(".tar.gz")]
    if len(wheels) != 1 or len(sdists) != 1:
        raise ValueError(artifact_error)

    wheel = wheels[0]
    sdist = sdists[0]
    if not wheel.name.startswith(f"{_PACKAGE}-{version}-") or sdist.name != f"{_PACKAGE}-{version}.tar.gz":
        raise ValueError("release artifact filenames do not match the tagged project version")
    try:
        verify_wheel(wheel, expected_version=version)
    except ValueError as exc:
        raise ValueError(f"{wheel.name}: {exc}") from exc
    try:
        _verify_sdist(sdist, version)
    except ValueError as exc:
        raise ValueError(f"{sdist.name}: {exc}") from exc
    return wheel, sdist


def _verify_sdist(path: Path, version: str) -> None:
    expected_root = f"{_PACKAGE}-{version}"
    metadata_names: list[str] = []
    try:
        # TarFile can finish walking member headers without consuming the gzip
        # trailer. Drain the compressed stream separately so CRC, size, and
        # late decompression errors cannot be hidden by otherwise valid tar
        # headers. Discard fixed-size chunks to keep memory use bounded.
        with gzip.open(path, mode="rb") as compressed:
            while compressed.read(1024 * 1024):
                pass
        with tarfile.open(path, mode="r:gz") as archive:
            for member in archive.getmembers():
                parts = member.name.split("/")
                if (
                    member.name.startswith("/")
                    or "\\" in member.name
                    or any(part in {"", ".", ".."} for part in parts)
                    or parts[0] != expected_root
                    or not (member.isdir() or member.isfile())
                ):
                    raise ValueError(f"source archive contains an invalid member: {member.name!r}")
                if member.name == f"{expected_root}/PKG-INFO" and member.isfile():
                    metadata_names.append(member.name)
            if len(metadata_names) != 1:
                raise ValueError("source archive must contain exactly one top-level PKG-INFO")
            stream = archive.extractfile(metadata_names[0])
            if stream is None:
                raise ValueError("source archive PKG-INFO is unreadable")
            metadata = Parser().parsestr(stream.read().decode("utf-8"))
    except (OSError, EOFError, tarfile.TarError, UnicodeDecodeError, zlib.error) as exc:
        raise ValueError(f"source archive is invalid: {path.name}") from exc
    if metadata.get("Name", "").casefold() != _PACKAGE or metadata.get("Version") != version:
        raise ValueError("source archive metadata does not match the tagged project version")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("dist_dir", type=Path)
    args = parser.parse_args(argv)
    wheel, sdist = admit_release_bundle(args.tag, args.dist_dir, project_root=ROOT)
    print(f"[+] admitted release bundle: {wheel.name}, {sdist.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
