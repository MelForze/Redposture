"""Opt-in release admission and QA wrapper lifecycle boundary cases."""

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
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run item 55 release and handoff cases", allow_module_level=True)

from scripts.verify_release_artifact import _project_version  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def _wheel(path: Path, version: str) -> Path:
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
    return path


def _sdist(path: Path, version: str, *, metadata_version: str | None = None) -> Path:
    root = f"redposture-{version}"
    metadata = f"Metadata-Version: 2.4\nName: redposture\nVersion: {metadata_version or version}\n".encode()
    with tarfile.open(path, "w:gz") as archive:
        item = tarfile.TarInfo(f"{root}/PKG-INFO")
        item.size = len(metadata)
        archive.addfile(item, io.BytesIO(metadata))
    return path


def _workflow_admission_command() -> tuple[str, str]:
    workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    step = workflow.split("      - name: Admit exact tagged distribution set\n", 1)[1].split("\n      - name:", 1)[0]
    command = next(line.strip()[len("run: ") :] for line in step.splitlines() if line.strip().startswith("run: "))
    assert workflow.index(command) < workflow.index("uses: actions/upload-artifact@")
    publish_job = workflow.split("\n  publish:\n", 1)[1]
    assert "    needs: build\n" in publish_job
    assert "always()" not in publish_job and "failure()" not in publish_job and "cancelled()" not in publish_job
    assert "continue-on-error: true" not in workflow
    return command, workflow


def _run_release_chain(tmp_path: Path, *, mutation: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    version = _project_version(ROOT)
    repo = tmp_path / "release-repo"
    scripts = repo / "scripts"
    dist = repo / "dist"
    bin_dir = tmp_path / "bin"
    scripts.mkdir(parents=True)
    dist.mkdir()
    bin_dir.mkdir()
    shutil.copy2(ROOT / "scripts/admit_release_bundle.py", scripts / "admit_release_bundle.py")
    shutil.copy2(ROOT / "scripts/verify_release_artifact.py", scripts / "verify_release_artifact.py")
    shutil.copy2(ROOT / "pyproject.toml", repo / "pyproject.toml")
    _wheel(dist / f"redposture-{version}-py3-none-any.whl", "0.0.0" if mutation == "wheel-metadata" else version)
    if mutation != "missing-sdist":
        _sdist(
            dist / f"redposture-{version}.tar.gz",
            version,
            metadata_version="0.0.0" if mutation == "sdist-metadata" else version,
        )

    python_shim = bin_dir / "python"
    python_shim.write_text('#!/bin/sh\nexec "$ITEM55_REAL_PYTHON" "$@"\n', encoding="utf-8")
    python_shim.chmod(0o755)
    publisher = tmp_path / "fake-publisher.py"
    publisher.write_text(
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "names = [Path(value).name for value in sys.argv[1:]]\n"
        "Path(os.environ['ITEM55_PUBLISHED_SET']).write_text(json.dumps(names))\n",
        encoding="utf-8",
    )
    marker = tmp_path / "published-set.json"
    admission_command, workflow = _workflow_admission_command()
    publish_job = workflow.split("\n  publish:\n", 1)[1]
    assert "pypa/gh-action-pypi-publish" in publish_job
    tag = f"v{version}-wrong" if mutation == "tag" else f"v{version}"
    script = (
        "set -euo pipefail\n"
        f"export RELEASE_TAG={shlex.quote(tag)}\n"
        f"{admission_command}\n"
        '"$ITEM55_REAL_PYTHON" "$ITEM55_FAKE_PUBLISHER" dist/*\n'
    )
    result = subprocess.run(
        ["bash", "-c", script],
        cwd=repo,
        env={
            **os.environ,
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "ITEM55_REAL_PYTHON": sys.executable,
            "ITEM55_FAKE_PUBLISHER": str(publisher),
            "ITEM55_PUBLISHED_SET": str(marker),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    published = json.loads(marker.read_text(encoding="utf-8")) if marker.exists() else []
    return result, published


def test_release_workflow_runs_actual_admission_command_before_one_exact_fake_publication(tmp_path: Path) -> None:
    version = _project_version(ROOT)
    result, published = _run_release_chain(tmp_path, mutation="coherent")

    assert result.returncode == 0, result.stderr
    assert len(published) == 2
    assert set(published) == {f"redposture-{version}-py3-none-any.whl", f"redposture-{version}.tar.gz"}


@pytest.mark.parametrize("mutation", ["tag", "missing-sdist", "wheel-metadata", "sdist-metadata"])
def test_release_workflow_rejects_incoherent_bundle_before_fake_publication(tmp_path: Path, mutation: str) -> None:
    result, published = _run_release_chain(tmp_path, mutation=mutation)

    assert result.returncode != 0
    assert published == []
    version = _project_version(ROOT)
    if mutation == "tag":
        assert "does not match project version tag" in result.stderr
        assert f"v{version}" in result.stderr
    elif mutation == "missing-sdist":
        assert "must contain exactly" in result.stderr
        assert f"redposture-{version}.tar.gz" in result.stderr
    elif mutation == "wheel-metadata":
        assert f"redposture-{version}-py3-none-any.whl:" in result.stderr
        assert "wheel version" in result.stderr
        assert "does not match pyproject version" in result.stderr
    else:
        assert f"redposture-{version}.tar.gz:" in result.stderr
        assert "metadata does not match" in result.stderr


def _copy_handoff(tmp_path: Path) -> Path:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy2(ROOT / "scripts/run_qa_handoff.sh", scripts / "run_qa_handoff.sh")
    runner = scripts / "run_full_local_qa.sh"
    runner.write_text('#!/usr/bin/env bash\necho "fake full QA complete"\nexit 0\n', encoding="utf-8")
    runner.chmod(0o755)
    return scripts / "run_qa_handoff.sh"


def test_handoff_refuses_occupied_output_without_changing_owner_data(tmp_path: Path) -> None:
    wrapper = _copy_handoff(tmp_path)
    destination = tmp_path / "occupied"
    destination.mkdir()
    sentinel = destination / "owner.txt"
    sentinel.write_text("keep this artifact", encoding="utf-8")

    result = subprocess.run(
        ["bash", str(wrapper), "full", str(destination)], capture_output=True, text=True, check=False
    )

    assert result.returncode == 2
    assert "not empty" in result.stderr
    assert sentinel.read_text(encoding="utf-8") == "keep this artifact"
    assert not (destination / "console.log").exists()


def test_handoff_reports_console_tee_failure_and_keeps_summary(tmp_path: Path) -> None:
    wrapper = _copy_handoff(tmp_path)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    count = tmp_path / "tee-count"
    real_tee = shutil.which("tee")
    assert real_tee is not None
    fake_tee = bin_dir / "tee"
    fake_tee.write_text(
        "#!/usr/bin/env bash\n"
        f"count_file={str(count)!r}\n"
        'count=0; [[ ! -f "$count_file" ]] || count=$(<"$count_file")\n'
        'count=$((count + 1)); printf \'%s\' "$count" > "$count_file"\n'
        "if [[ $count -eq 1 ]]; then cat >/dev/null; exit 44; fi\n"
        f'exec {real_tee!r} "$@"\n',
        encoding="utf-8",
    )
    fake_tee.chmod(0o755)
    destination = tmp_path / "artifacts"
    result = subprocess.run(
        ["bash", str(wrapper), "full", str(destination)],
        env={**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", "")},
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 44
    summary = (destination / "summary.txt").read_text(encoding="utf-8")
    assert "exit_code=44" in summary
    assert "last_console_lines:" in summary
    assert not (destination / "console.log").exists()


def _write_version_project(
    repo: Path, *, boundary_exit: int = 29, extended_mode: str = "valid", compatibility_mode: str = "valid"
) -> None:
    scripts = repo / "scripts"
    services = repo / "lab/services"
    scripts.mkdir(parents=True)
    services.mkdir(parents=True)
    shutil.copy2(ROOT / "scripts/run_version_qa.sh", scripts / "run_version_qa.sh")
    (scripts / "run_real_cve_matrix.sh").write_text(
        f'#!/usr/bin/env bash\necho "partial cve stage"\nexit {boundary_exit}\n', encoding="utf-8"
    )
    extended_write = (
        "(out/'results.json').write_text('{\"partial\":')\n"
        if extended_mode == "truncated"
        else "(out/'results.json').write_text(json.dumps([{'status':'passed'} for _ in range(5)]))\n"
    )
    (scripts / "run_extended_version_matrix.py").write_text(
        "import json, pathlib, sys\n"
        "out=pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)\n"
        + extended_write
        + "(out/'report.md').write_text('extended completed')\n",
        encoding="utf-8",
    )
    compatibility_write = (
        "(out/'report.json').write_text('[]')\n"
        if compatibility_mode == "invalid-top-level"
        else "(out/'report.json').write_text(json.dumps({'results':[{'case':cases[0]}],'interrupted':False}))\n"
        if compatibility_mode == "missing-status"
        else "(out/'report.json').write_text(json.dumps({'results':rows,'interrupted':False}))\n"
    )
    (scripts / "run_service_version_matrix.py").write_text(
        "import json, pathlib, sys\n"
        "out=pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)\n"
        "cases=json.loads(pathlib.Path('lab/services/version_matrix.json').read_text())['cases']\n"
        "rows=[{'case': case, 'status':'passed'} for case in cases]\n"
        + compatibility_write
        + "(out/'report.md').write_text('compatibility completed')\n",
        encoding="utf-8",
    )
    (scripts / "run_real_cve_matrix.sh").chmod(0o755)
    (services / "version_matrix.json").write_text(
        '{"cases":[{"id":"fixture","module":"fixture","expected_version":"1.0","fixture":"fixture"}]}',
        encoding="utf-8",
    )
    (services / "coverage.json").write_text('{"modules":{}}', encoding="utf-8")


def _run_version_wrapper(
    tmp_path: Path, *, boundary_exit: int = 29, extended_mode: str = "valid", compatibility_mode: str = "valid"
) -> tuple[subprocess.CompletedProcess[str], Path]:
    repo = tmp_path / "repo"
    _write_version_project(
        repo,
        boundary_exit=boundary_exit,
        extended_mode=extended_mode,
        compatibility_mode=compatibility_mode,
    )
    artifacts = tmp_path / "versions"
    result = subprocess.run(
        ["bash", str(repo / "scripts/run_version_qa.sh"), str(artifacts)],
        cwd=repo,
        env={**os.environ, "PYTHON_BIN": sys.executable},
        capture_output=True,
        text=True,
        check=False,
    )
    return result, artifacts


def test_version_wrapper_retains_later_sections_and_exact_earlier_failure(tmp_path: Path) -> None:
    result, artifacts = _run_version_wrapper(tmp_path)

    assert result.returncode == 1
    report = json.loads((artifacts / "report.json").read_text(encoding="utf-8"))
    assert report["status"] == "failed"
    assert report["cve_boundary_exit_code"] == 29
    assert report["extended_exit_code"] == 0
    assert report["compatibility_exit_code"] == 0
    assert len(report["extended_results"]) == 5
    assert len(report["compatibility_results"]["results"]) == 1
    assert "partial cve stage" in (artifacts / "cve-boundaries.log").read_text(encoding="utf-8")
    assert (artifacts / "extended/report.md").is_file()
    assert (artifacts / "compatibility/report.md").is_file()


@pytest.mark.parametrize(
    ("corrupt", "extended_mode", "compatibility_mode", "extended_rc", "compatibility_rc"),
    [
        ("extended", "truncated", "valid", 1, 0),
        ("compatibility", "valid", "invalid-top-level", 0, 1),
    ],
    ids=["truncated-extended-json", "invalid-compatibility-top-level"],
)
def test_version_wrapper_reports_corrupt_section_and_preserves_completed_sibling(
    tmp_path: Path,
    corrupt: str,
    extended_mode: str,
    compatibility_mode: str,
    extended_rc: int,
    compatibility_rc: int,
) -> None:
    result, artifacts = _run_version_wrapper(
        tmp_path, extended_mode=extended_mode, compatibility_mode=compatibility_mode
    )

    assert result.returncode == 1
    report = json.loads((artifacts / "report.json").read_text(encoding="utf-8"))
    assert report["status"] == "failed"
    assert report["cve_boundary_exit_code"] == 29
    assert report["extended_exit_code"] == extended_rc
    assert report["compatibility_exit_code"] == compatibility_rc
    errors = report["section_errors"]
    assert any(error["section"] == corrupt and error["path"].endswith(".json") for error in errors)
    if corrupt == "extended":
        assert (artifacts / "extended/results.json").read_text(encoding="utf-8") == '{"partial":'
        assert len(report["compatibility_results"]["results"]) == 1
        assert report["compatibility_exit_code"] == 0
    else:
        assert report["extended_exit_code"] == 0
        assert len(report["extended_results"]) == 5
        assert (artifacts / "compatibility/report.json").read_text(encoding="utf-8") == "[]"


def test_version_wrapper_fails_zero_exit_with_truncated_json_and_keeps_valid_success_control(
    tmp_path: Path,
) -> None:
    failed_result, failed_artifacts = _run_version_wrapper(
        tmp_path / "malformed", boundary_exit=0, extended_mode="truncated"
    )
    assert failed_result.returncode == 1
    failed = json.loads((failed_artifacts / "report.json").read_text(encoding="utf-8"))
    assert failed["status"] == "failed"
    assert failed["cve_boundary_exit_code"] == 0
    assert failed["extended_exit_code"] == 1
    assert failed["compatibility_exit_code"] == 0
    assert (failed_artifacts / "extended/results.json").read_text(encoding="utf-8") == '{"partial":'

    success_result, success_artifacts = _run_version_wrapper(tmp_path / "success", boundary_exit=0)
    assert success_result.returncode == 0
    success = json.loads((success_artifacts / "report.json").read_text(encoding="utf-8"))
    assert success["status"] == "passed"
    assert success["cve_boundary_exit_code"] == 0
    assert success["extended_exit_code"] == 0
    assert success["compatibility_exit_code"] == 0
    assert len(success["extended_results"]) == 5
    assert len(success["compatibility_results"]["results"]) == 1
    assert "section_errors" not in success


def test_version_wrapper_records_missing_status_without_losing_other_sections(tmp_path: Path) -> None:
    result, artifacts = _run_version_wrapper(tmp_path, boundary_exit=0, compatibility_mode="missing-status")

    assert result.returncode == 1
    report_path = artifacts / "report.json"
    assert report_path.is_file(), result.stdout + result.stderr
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["status"] == "failed"
    assert report["extended_exit_code"] == 0 and len(report["extended_results"]) == 5
    assert report["compatibility_exit_code"] == 1
    assert any(error["section"] == "compatibility" and "status" in error["error"] for error in report["section_errors"])


_FAKE_DOCKER = r"""
import json, os, sys
from pathlib import Path

path = Path(os.environ["ITEM55_CVE_STATE"])
state = json.loads(path.read_text())
args = sys.argv[1:]
state["events"].append(args)

def save(code=0, output=""):
    path.write_text(json.dumps(state))
    if output:
        print(output)
    raise SystemExit(code)

if args[:2] == ["ps", "-aq"]:
    selector = args[args.index("--filter") + 1] if "--filter" in args else ""
    if selector.startswith("label=com.docker.compose.project="):
        project = selector.split("=", 2)[2]
        rows = [key for key, row in state["containers"].items()
                if row["Config"]["Labels"].get("com.docker.compose.project") == project]
        save(output="\n".join(rows))
    if selector.startswith("volume="):
        volume = selector.split("=", 1)[1]
        save(output="\n".join(key for key, row in state["containers"].items()
                                if volume in row.get("volumes", [])))
    save(output="\n".join(state["containers"]))
if args[:3] == ["volume", "ls", "-q"]:
    if "--filter" in args:
        selector = args[args.index("--filter") + 1]
        project = selector.split("=", 2)[2]
        save(output="\n".join(name for name, row in state["volumes"].items()
                                if row["Labels"].get("com.docker.compose.project") == project))
    save(output="\n".join(state["volumes"]))
if args[:2] == ["volume", "inspect"]:
    save(output=json.dumps([state["volumes"][name] for name in args[2:]]))
if args[:2] == ["volume", "rm"]:
    name = args[2]
    state["removed"].append(name)
    state["volumes"].pop(name, None)
    save(output=name)
if args and args[0] == "inspect":
    save(output=json.dumps([state["containers"][name] for name in args[1:]]))
if args[:2] == ["image", "inspect"]:
    save()
if args[:2] == ["compose", "--project-name"]:
    project = args[args.index("--project-name") + 1]
    if "config" in args:
        if "--images" in args:
            save(output="fixture.local/cve:inert")
        save(output=json.dumps({"name": project, "services": {"service": {"image": "fixture.local/cve:inert"}}}))
    action = next(value for value in args if value in {"up", "down"})
    if action == "up":
        volume = project + "_owned"
        state["volumes"][volume] = {
            "Name": volume, "CreatedAt": "fixture-created", "Driver": "local",
            "Mountpoint": "/fixture/" + volume,
            "Labels": {"com.docker.compose.project": project},
        }
        container = "owned-" + project
        state["containers"][container] = {
            "Id": container, "State": {"Running": True},
            "Config": {"Labels": {"com.docker.compose.project": project}},
            "HostConfig": {"Mounts": []},
            "Mounts": [{"Type": "volume", "Name": volume, "Destination": "/data"}],
            "volumes": [volume],
        }
        state["owned_created"] = True
        save(code=int(os.environ.get("ITEM55_CVE_UP_EXIT", "31")))
    if "--volumes" in args:
        raise SystemExit("guard failed to remove --volumes")
    state["containers"] = {
        key: row for key, row in state["containers"].items()
        if row["Config"]["Labels"].get("com.docker.compose.project") != project
    }
    save()
raise SystemExit("unexpected fake Docker command: " + repr(args))
"""


def _cve_state() -> dict[str, Any]:
    return {
        "containers": {
            "foreign-container": {
                "Id": "foreign-container",
                "State": {"Running": True},
                "Config": {"Labels": {"com.docker.compose.project": "foreign-project"}},
                "Mounts": [],
                "volumes": [],
            }
        },
        "volumes": {
            "foreign-volume": {
                "Name": "foreign-volume",
                "CreatedAt": "before",
                "Driver": "local",
                "Mountpoint": "/fixture/foreign",
                "Labels": {"com.docker.compose.project": "foreign-project"},
            }
        },
        "removed": [],
        "events": [],
        "owned_created": False,
    }


def test_real_cve_wrapper_readiness_failure_cleans_owned_project_and_keeps_foreign_resource(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    fixture = repo / "tests/fixtures/cve_version_matrix"
    bin_dir = tmp_path / "bin"
    scripts.mkdir(parents=True)
    fixture.mkdir(parents=True)
    bin_dir.mkdir()
    for name in ("run_real_cve_matrix.sh", "qa_volume_guard.sh", "qa_owned_volumes.py"):
        shutil.copy2(ROOT / "scripts" / name, scripts / name)
    shutil.copy2(ROOT / "tests/fixtures/cve_version_matrix/docker-compose.yml", fixture / "docker-compose.yml")
    fake_source = tmp_path / "fake-docker.py"
    fake_source.write_text(_FAKE_DOCKER, encoding="utf-8")
    fake = bin_dir / "docker"
    fake.write_text('#!/bin/sh\nexec "$ITEM55_PYTHON" "$ITEM55_FAKE_DOCKER" "$@"\n', encoding="utf-8")
    fake.chmod(0o755)
    state_path = tmp_path / "docker-state.json"
    state_path.write_text(json.dumps(_cve_state()), encoding="utf-8")
    prefix = "item55-cve-readiness"
    project = prefix + "-cve-matrix"

    result = subprocess.run(
        ["bash", str(scripts / "run_real_cve_matrix.sh")],
        cwd=repo,
        env={
            **os.environ,
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "PYTHON": sys.executable,
            "ITEM55_PYTHON": sys.executable,
            "ITEM55_FAKE_DOCKER": str(fake_source),
            "ITEM55_CVE_STATE": str(state_path),
            "ITEM55_CVE_UP_EXIT": "31",
            "REDPOSTURE_QA_PROJECT_PREFIX": prefix,
            "QA_VOLUME_LEDGER_DIR": str(tmp_path / "ledger"),
        },
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    state = json.loads(state_path.read_text(encoding="utf-8"))

    assert result.returncode == 31
    assert state["owned_created"] is True
    assert set(state["containers"]) == {"foreign-container"}
    assert set(state["volumes"]) == {"foreign-volume"}
    assert state["removed"] == [project + "_owned"]
