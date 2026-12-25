"""Opt-in adversarial tests for local release source archives and admission."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run Advanced release archive cases", allow_module_level=True)

from scripts.verify_release_artifact import _project_version  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def _wheel(path: Path, version: str) -> None:
    """Write a neutral, RECORD-consistent wheel accepted by the release verifier."""
    info = f"redposture-{version}.dist-info"
    members = {
        "redposture_core/cli.py": b"# neutral fixture\n",
        "redposture_core/module_registry.py": b"# neutral fixture\n",
        "redposture_core/cve.py": b"# neutral fixture\n",
        "redposture_core/data/cve_catalog.json": b'{"catalog_version":"fixture","entries":[{}]}',
        f"{info}/METADATA": f"Metadata-Version: 2.4\nName: redposture\nVersion: {version}\n".encode(),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{info}/entry_points.txt": b"[console_scripts]\nredposture = redposture_core.cli:main\n",
    }
    record_path = f"{info}/RECORD"
    output = io.StringIO(newline="")
    rows = csv.writer(output, lineterminator="\n")
    for name, body in members.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).decode().rstrip("=")
        rows.writerow((name, "sha256=" + digest, str(len(body))))
    rows.writerow((record_path, "", ""))
    members[record_path] = output.getvalue().encode()
    import zipfile

    with zipfile.ZipFile(path, "w") as archive:
        for name, body in members.items():
            archive.writestr(name, body)


def _tar_member(archive: tarfile.TarFile, name: str, body: bytes = b"", *, kind: bytes = tarfile.REGTYPE) -> None:
    member = tarfile.TarInfo(name)
    member.type = kind
    member.size = len(body) if kind in (tarfile.REGTYPE, tarfile.AREGTYPE) else 0
    archive.addfile(member, io.BytesIO(body) if member.size else None)


def _sdist(path: Path, version: str, *, members: list[tuple[str, bytes, bytes]] | None = None) -> None:
    root = f"redposture-{version}"
    metadata = f"Metadata-Version: 2.4\nName: redposture\nVersion: {version}\n".encode()
    contents = members if members is not None else [(f"{root}/PKG-INFO", metadata, tarfile.REGTYPE)]
    with tarfile.open(path, "w:gz") as archive:
        for name, body, kind in contents:
            _tar_member(archive, name, body, kind=kind)


def _workflow_admission_command() -> str:
    workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    step = workflow.split("      - name: Admit exact tagged distribution set\n", 1)[1].split("\n      - name:", 1)[0]
    command = next(line.strip()[len("run: ") :] for line in step.splitlines() if line.strip().startswith("run: "))
    assert workflow.index(command) < workflow.index("uses: actions/upload-artifact@")
    return command


def _run_admission(
    tmp_path: Path, *, sdist: bytes | None = None, extra: tuple[str, bytes] | None = None
) -> tuple[subprocess.CompletedProcess[str], list[str], Path]:
    version = _project_version(ROOT)
    repo = tmp_path / "repo"
    scripts, dist, bin_dir = repo / "scripts", repo / "dist", tmp_path / "bin"
    scripts.mkdir(parents=True)
    dist.mkdir()
    bin_dir.mkdir()
    shutil.copy2(ROOT / "scripts/admit_release_bundle.py", scripts / "admit_release_bundle.py")
    shutil.copy2(ROOT / "scripts/verify_release_artifact.py", scripts / "verify_release_artifact.py")
    shutil.copy2(ROOT / "pyproject.toml", repo / "pyproject.toml")
    _wheel(dist / f"redposture-{version}-py3-none-any.whl", version)
    sdist_path = dist / f"redposture-{version}.tar.gz"
    if sdist is None:
        _sdist(sdist_path, version)
    else:
        sdist_path.write_bytes(sdist)
    if extra is not None:
        (dist / extra[0]).write_bytes(extra[1])

    python_shim = bin_dir / "python"
    python_shim.write_text('#!/bin/sh\nexec "$FOLLOWUP7_REAL_PYTHON" "$@"\n', encoding="utf-8")
    python_shim.chmod(0o755)
    publisher = tmp_path / "fake-publisher.py"
    publisher.write_text(
        "import json, os, sys\nfrom pathlib import Path\n"
        "Path(os.environ['FOLLOWUP7_PUBLISHED_SET']).write_text(json.dumps([Path(x).name for x in sys.argv[1:]]))\n",
        encoding="utf-8",
    )
    marker = tmp_path / "published-set.json"
    command = _workflow_admission_command()
    script = (
        "set -euo pipefail\n"
        f"export RELEASE_TAG={shlex.quote('v' + version)}\n"
        f"{command}\n"
        '"$FOLLOWUP7_REAL_PYTHON" "$FOLLOWUP7_FAKE_PUBLISHER" dist/*\n'
    )
    result = subprocess.run(
        ["bash", "-c", script],
        cwd=repo,
        env={
            **os.environ,
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "FOLLOWUP7_REAL_PYTHON": sys.executable,
            "FOLLOWUP7_FAKE_PUBLISHER": str(publisher),
            "FOLLOWUP7_PUBLISHED_SET": str(marker),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    published = json.loads(marker.read_text(encoding="utf-8")) if marker.exists() else []
    return result, published, sdist_path


def _archive_bytes(version: str, members: list[tuple[str, bytes, bytes]]) -> bytes:
    stream = io.BytesIO()
    root = f"redposture-{version}"
    metadata = f"Metadata-Version: 2.4\nName: redposture\nVersion: {version}\n".encode()
    contents = members or [(f"{root}/PKG-INFO", metadata, tarfile.REGTYPE)]
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, body, kind in contents:
            _tar_member(archive, name, body, kind=kind)
    return stream.getvalue()


@pytest.mark.parametrize(
    ("case", "members", "diagnostic"),
    [
        ("duplicate-pkg-info", "duplicate", "exactly one top-level PKG-INFO"),
        ("wrong-root", "wrong-root", "invalid member"),
        ("parent-path", "parent", "invalid member"),
        ("absolute-path", "absolute", "invalid member"),
        ("symlink", "symlink", "invalid member"),
        ("fifo", "fifo", "invalid member"),
        ("invalid-utf8", "utf8", "invalid"),
    ],
)
def test_sdist_member_and_metadata_adversaries_are_rejected_before_publication(
    tmp_path: Path, case: str, members: str, diagnostic: str
) -> None:
    version = _project_version(ROOT)
    root = f"redposture-{version}"
    good = f"Metadata-Version: 2.4\nName: redposture\nVersion: {version}\n".encode()
    if members == "duplicate":
        rows = [(f"{root}/PKG-INFO", good, tarfile.REGTYPE), (f"{root}/PKG-INFO", good, tarfile.REGTYPE)]
    elif members == "wrong-root":
        rows = [("other-1.0/PKG-INFO", good, tarfile.REGTYPE)]
    elif members == "parent":
        rows = [(f"{root}/../escape", b"neutral", tarfile.REGTYPE), (f"{root}/PKG-INFO", good, tarfile.REGTYPE)]
    elif members == "absolute":
        rows = [(f"/{root}/PKG-INFO", good, tarfile.REGTYPE)]
    elif members == "symlink":
        rows = [(f"{root}/PKG-INFO", b"", tarfile.SYMTYPE)]
    elif members == "fifo":
        rows = [(f"{root}/odd", b"", tarfile.FIFOTYPE), (f"{root}/PKG-INFO", good, tarfile.REGTYPE)]
    else:
        rows = [(f"{root}/PKG-INFO", b"Name: redposture\nVersion: \xff\n", tarfile.REGTYPE)]
    result, published, _ = _run_admission(tmp_path, sdist=_archive_bytes(version, rows))
    assert result.returncode != 0, (case, result.stdout, result.stderr)
    assert published == []
    assert f"redposture-{version}.tar.gz:" in result.stderr
    assert diagnostic in result.stderr


@pytest.mark.parametrize("damage", ["truncated-gzip", "bad-gzip-trailer", "late-member-crc"])
def test_corrupt_or_late_damaged_sdist_is_rejected_before_publication(tmp_path: Path, damage: str) -> None:
    version = _project_version(ROOT)
    root = f"redposture-{version}"
    metadata = f"Metadata-Version: 2.4\nName: redposture\nVersion: {version}\n".encode()
    payload = b"neutral late payload " * 65536
    valid = bytearray(
        _archive_bytes(
            version,
            [(f"{root}/PKG-INFO", metadata, tarfile.REGTYPE), (f"{root}/later-data", payload, tarfile.REGTYPE)],
        )
    )
    if damage == "truncated-gzip":
        damaged = bytes(valid[:-11])
    elif damage == "bad-gzip-trailer":
        valid[-8] ^= 0x80
        damaged = bytes(valid)
    else:
        # Flip a byte in the compressed stream after the early PKG-INFO member.
        valid[len(valid) // 2] ^= 0x40
        damaged = bytes(valid)
    result, published, _ = _run_admission(tmp_path, sdist=damaged)
    assert result.returncode != 0, (damage, result.stdout, result.stderr)
    assert published == []
    assert f"redposture-{version}.tar.gz:" in result.stderr
    assert "source archive is invalid" in result.stderr or "invalid member" in result.stderr


@pytest.mark.parametrize(
    ("filename", "extra"),
    [
        ("unexpected.txt", b"neutral extra"),
        ("redposture-other.tar.gz", b"neutral misnamed distribution"),
    ],
)
def test_extra_or_misnamed_distribution_is_rejected_before_publication(
    tmp_path: Path, filename: str, extra: bytes
) -> None:
    result, published, _ = _run_admission(tmp_path, extra=(filename, extra))
    assert result.returncode != 0
    assert published == []
    assert "must contain exactly" in result.stderr
    assert filename in result.stderr


def test_valid_sdist_with_large_regular_member_is_admitted(tmp_path: Path) -> None:
    version = _project_version(ROOT)
    root = f"redposture-{version}"
    metadata = f"Metadata-Version: 2.4\nName: redposture\nVersion: {version}\n".encode()
    archive = _archive_bytes(
        version,
        [
            (f"{root}/PKG-INFO", metadata, tarfile.REGTYPE),
            (f"{root}/large-neutral-file", b"x" * (2 * 1024 * 1024), tarfile.REGTYPE),
        ],
    )
    result, published, _ = _run_admission(tmp_path, sdist=archive)
    assert result.returncode == 0, result.stderr
    assert len(published) == 2
    assert f"redposture-{version}.tar.gz" in published
