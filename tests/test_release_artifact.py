from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import io
import json
import os
import zipfile
from pathlib import Path
from types import ModuleType

import pytest
import tomlkit

ROOT = Path(__file__).resolve().parents[1]
PROJECT_VERSION = str(tomlkit.parse((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"])


def _load_verifier() -> ModuleType:
    path = ROOT / "scripts" / "verify_release_artifact.py"
    spec = importlib.util.spec_from_file_location("verify_release_artifact", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _wheel(path: Path, *, include_catalog: bool = True, version: str = PROJECT_VERSION) -> Path:
    dist_info = f"redposture-{version}.dist-info"
    members = {
        "redposture_core/cli.py": b"",
        "redposture_core/module_registry.py": b"",
        "redposture_core/cve.py": b"",
        f"{dist_info}/METADATA": f"Metadata-Version: 2.4\nName: redposture\nVersion: {version}\n".encode(),
        f"{dist_info}/WHEEL": (
            b"Wheel-Version: 1.0\nGenerator: local-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        ),
        f"{dist_info}/entry_points.txt": b"[console_scripts]\nredposture = redposture_core.cli:main\n",
    }
    if include_catalog:
        members["redposture_core/data/cve_catalog.json"] = json.dumps(
            {"catalog_version": "test", "entries": [{"id": "CVE-2000-0001"}]}
        ).encode("utf-8")

    record_path = f"{dist_info}/RECORD"
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for name, data in members.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
        writer.writerow((name, f"sha256={digest}", str(len(data))))
    writer.writerow((record_path, "", ""))

    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
        archive.writestr(record_path, output.getvalue().encode("utf-8"))
    return path


def test_release_artifact_verifier_accepts_complete_wheel(tmp_path: Path) -> None:
    verifier = _load_verifier()
    verifier.verify_wheel(_wheel(tmp_path / "redposture.whl"), expected_version=PROJECT_VERSION)


def test_release_artifact_verifier_rejects_missing_catalog_and_version_drift(tmp_path: Path) -> None:
    verifier = _load_verifier()
    with pytest.raises(ValueError, match="cve_catalog"):
        verifier.verify_wheel(
            _wheel(tmp_path / "missing.whl", include_catalog=False),
            expected_version=PROJECT_VERSION,
        )
    with pytest.raises(ValueError, match="does not match"):
        verifier.verify_wheel(_wheel(tmp_path / "stale.whl", version="0.0.0"), expected_version=PROJECT_VERSION)


@pytest.mark.skipif(os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1", reason="Advanced quality scenario")
@pytest.mark.parametrize("member", ["METADATA", "entry_points.txt", "RECORD"])
def test_release_artifact_verifier_rejects_duplicate_required_members(tmp_path: Path, member: str) -> None:
    verifier = _load_verifier()
    path = _wheel(tmp_path / "duplicate.whl")
    name = f"redposture-{PROJECT_VERSION}.dist-info/{member}"
    with zipfile.ZipFile(path, "a") as archive, pytest.warns(UserWarning, match="Duplicate name"):
        archive.writestr(name, archive.read(name))

    with pytest.raises(ValueError, match="exactly one METADATA, entry_points.txt and RECORD"):
        verifier.verify_wheel(path, expected_version=PROJECT_VERSION)
