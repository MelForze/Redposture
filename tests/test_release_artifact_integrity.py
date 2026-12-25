"""Opt-in release-wheel integrity scenarios using inert local ZIP files."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import os
import zipfile
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run release integrity scenarios", allow_module_level=True)

from scripts.verify_release_artifact import verify_wheel  # noqa: E402


def _record_bytes(members: dict[str, bytes], *, record_path: str, record_mode: str) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for name, data in members.items():
        if record_mode == "missing_member" and name == "redposture_core/cve.py":
            continue
        if record_mode == "sha512":
            algorithm = "sha512"
        elif record_mode == "unsupported_hash":
            algorithm = "sha999"
        else:
            algorithm = "sha256"
        digest_algorithm = "sha256" if algorithm == "sha999" else algorithm
        digest = base64.urlsafe_b64encode(hashlib.new(digest_algorithm, data).digest()).decode("ascii").rstrip("=")
        size = len(data)
        if name == "redposture_core/cli.py":
            if record_mode == "bad_hash":
                digest = "A" * len(digest)
            if record_mode == "bad_size":
                size += 1
            if record_mode == "zero_size":
                size = 0
        writer.writerow((name, f"{algorithm}={digest}", str(size)))
    writer.writerow((record_path, "sha256=fixture" if record_mode == "bad_self" else "", ""))
    return output.getvalue().encode("utf-8")


def _wheel(
    path: Path,
    *,
    record_mode: str = "valid",
    metadata_dir: str = "redposture-1.2.3.dist-info",
    entry_points_dir: str | None = None,
    entry_point: str = "redposture = redposture_core.cli:main",
    entry_point_group: str = "console_scripts",
    entry_point_in_default: bool = False,
    include_wheel_metadata: bool = True,
    include_legacy_signatures: bool = False,
) -> Path:
    entry_points_dir = entry_points_dir or metadata_dir
    members = {
        "redposture_core/cli.py": b"# inert fixture\n",
        "redposture_core/module_registry.py": b"# inert fixture\n",
        "redposture_core/cve.py": b"# inert fixture\n",
        "redposture_core/data/cve_catalog.json": b'{"catalog_version":"fixture","entries":[{"id":"fixture"}]}',
        f"{metadata_dir}/METADATA": b"Metadata-Version: 2.4\nName: redposture\nVersion: 1.2.3\n",
        f"{entry_points_dir}/entry_points.txt": (
            f"[DEFAULT]\n{entry_point}\n[{entry_point_group}]\n"
            if entry_point_in_default
            else f"[{entry_point_group}]\n{entry_point}\n"
        ).encode(),
    }
    if include_wheel_metadata:
        members[f"{metadata_dir}/WHEEL"] = (
            b"Wheel-Version: 1.0\nGenerator: local-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        )
    record_path = f"{metadata_dir}/RECORD"
    record = b"" if record_mode == "empty" else _record_bytes(members, record_path=record_path, record_mode=record_mode)
    if record_mode == "duplicate_row":
        record += record.splitlines(keepends=True)[0]
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
        if include_legacy_signatures:
            archive.writestr(f"{metadata_dir}/RECORD.jws", b"neutral legacy signature fixture")
            archive.writestr(f"{metadata_dir}/RECORD.p7s", b"neutral legacy signature fixture")
        archive.writestr(record_path, record)
    return path


def test_release_artifact_integrity_accepts_coherent_neutral_wheel(tmp_path: Path) -> None:
    verify_wheel(_wheel(tmp_path / "redposture-1.2.3-py3-none-any.whl"), expected_version="1.2.3")


def test_release_artifact_integrity_accepts_unlisted_legacy_signature_files(tmp_path: Path) -> None:
    path = _wheel(tmp_path / "signed-legacy-fixture.whl", include_legacy_signatures=True)
    verify_wheel(path, expected_version="1.2.3")


def test_release_artifact_integrity_accepts_sha512_record_hashes(tmp_path: Path) -> None:
    verify_wheel(_wheel(tmp_path / "sha512-record.whl", record_mode="sha512"), expected_version="1.2.3")


def test_release_artifact_integrity_rejects_duplicate_record_rows(tmp_path: Path) -> None:
    path = _wheel(tmp_path / "duplicate-record-row.whl", record_mode="duplicate_row")
    with pytest.raises(ValueError, match="duplicate entry"):
        verify_wheel(path, expected_version="1.2.3")


def test_release_artifact_integrity_requires_empty_record_self_entry(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="self-entry"):
        verify_wheel(_wheel(tmp_path / "bad-record-self.whl", record_mode="bad_self"), expected_version="1.2.3")


def test_release_artifact_integrity_rejects_zero_record_size_for_nonempty_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="size mismatch"):
        verify_wheel(_wheel(tmp_path / "zero-size-record.whl", record_mode="zero_size"), expected_version="1.2.3")


def test_release_artifact_integrity_rejects_unsupported_record_hash_algorithm(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unsupported hash algorithm"):
        verify_wheel(
            _wheel(tmp_path / "unsupported-hash.whl", record_mode="unsupported_hash"), expected_version="1.2.3"
        )


@pytest.mark.parametrize("record_mode", ["empty", "missing_member", "bad_hash", "bad_size"])
def test_release_artifact_integrity_rejects_empty_or_inconsistent_record(tmp_path: Path, record_mode: str) -> None:
    with pytest.raises(ValueError, match="RECORD"):
        verify_wheel(_wheel(tmp_path / f"{record_mode}.whl", record_mode=record_mode), expected_version="1.2.3")


def test_release_artifact_integrity_rejects_split_dist_info_directories(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="dist-info"):
        verify_wheel(
            _wheel(
                tmp_path / "split-dist-info.whl",
                metadata_dir="redposture-1.2.3.dist-info",
                entry_points_dir="other-1.2.3.dist-info",
            ),
            expected_version="1.2.3",
        )


def test_release_artifact_integrity_requires_wheel_metadata(tmp_path: Path) -> None:
    path = _wheel(tmp_path / "missing-wheel-metadata.whl", include_wheel_metadata=False)
    with pytest.raises(ValueError, match="WHEEL"):
        verify_wheel(path, expected_version="1.2.3")


@pytest.mark.parametrize(
    ("group", "name"),
    [("console_scripts", "otherredposture"), ("gui_scripts", "redposture")],
    ids=["wrong-name", "wrong-group"],
)
def test_release_artifact_integrity_requires_exact_console_script(tmp_path: Path, group: str, name: str) -> None:
    with pytest.raises(ValueError, match="console script"):
        verify_wheel(
            _wheel(
                tmp_path / "misnamed-script.whl",
                entry_point=f"{name} = redposture_core.cli:main",
                entry_point_group=group,
            ),
            expected_version="1.2.3",
        )


def test_release_artifact_integrity_does_not_inherit_console_script_from_default_section(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="console script"):
        verify_wheel(
            _wheel(tmp_path / "default-section-script.whl", entry_point_in_default=True),
            expected_version="1.2.3",
        )


@pytest.mark.parametrize(
    "assignment", ["redposture=redposture_core.cli:main", "redposture = redposture_core.cli : main"]
)
def test_release_artifact_integrity_accepts_equivalent_console_script_spacing(tmp_path: Path, assignment: str) -> None:
    path = _wheel(tmp_path / "redposture-1.2.3-py3-none-any.whl", entry_point=assignment)
    verify_wheel(path, expected_version="1.2.3")
