"""Opt-in lifecycle checks for the real MinIO/KubeAPI shell wrapper."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run item 55 MinIO wrapper fixtures", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]

_FAKE_DOCKER = r"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

state_path = Path(os.environ["ITEM55_MINIO_STATE"])
state = json.loads(state_path.read_text())
args = sys.argv[1:]
state["events"].append(args)

def save(code: int = 0, output: str = "") -> None:
    state_path.write_text(json.dumps(state))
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
        rows = [key for key, row in state["containers"].items() if volume in row.get("volumes", [])]
        save(output="\n".join(rows))
    save(output="\n".join(state["containers"]))

if args[:3] == ["volume", "ls", "-q"]:
    if "--filter" in args:
        selector = args[args.index("--filter") + 1]
        project = selector.split("=", 2)[2]
        names = [name for name, row in state["volumes"].items()
                 if row["Labels"].get("com.docker.compose.project") == project]
        save(output="\n".join(names))
    save(output="\n".join(state["volumes"]))

if args[:2] == ["volume", "inspect"]:
    save(output=json.dumps([state["volumes"][name] for name in args[2:]]))

if args[:2] == ["volume", "rm"]:
    name = args[2]
    state["removed_volumes"].append(name)
    state["volumes"].pop(name, None)
    save(output=name)

if args and args[0] == "inspect":
    save(output=json.dumps([state["containers"][name] for name in args[1:]]))

if args[:2] == ["info", "--format"]:
    save(output="amd64")
if args[:2] == ["image", "inspect"]:
    save()
if args and args[0] == "run":
    executable = args[args.index("--entrypoint") + 1]
    version = "RELEASE.2025-04-22T22-12-26Z" if executable.endswith("/minio") else "RELEASE.2025-04-16T18-13-26Z"
    save(output=version)

if args[:2] == ["compose", "--project-name"]:
    project = args[args.index("--project-name") + 1]
    if "config" in args:
        save(output=json.dumps({"name": project, "services": {}}))
    action = next(value for value in args if value in {"up", "down"})
    if action == "up":
        volume = project + "_owned"
        state["volumes"][volume] = {
            "Name": volume,
            "CreatedAt": "fixture-created",
            "Driver": "local",
            "Mountpoint": "/fixture/" + volume,
            "Labels": {"com.docker.compose.project": project},
        }
        container = "owned-" + project
        state["containers"][container] = {
            "Id": container,
            "State": {"Running": True},
            "Config": {"Labels": {"com.docker.compose.project": project}},
            "HostConfig": {"Mounts": []},
            "Mounts": [{"Type": "volume", "Name": volume, "Destination": "/data"}],
            "volumes": [volume],
        }
        state["owned_created"] = True
        save()
    if "--volumes" in args:
        raise SystemExit("qa_owned_volumes guard did not remove --volumes")
    state["containers"] = {
        key: row for key, row in state["containers"].items()
        if row["Config"]["Labels"].get("com.docker.compose.project") != project
    }
    save()

raise SystemExit("unexpected fake docker args: " + repr(args))
"""

_FAKE_VERIFIER = r"""
import json
import os
from pathlib import Path

path = Path(os.environ["ITEM55_MINIO_STATE"])
state = json.loads(path.read_text())
state["verifier_calls"] += 1
state["certs_dir"] = os.environ["MINIO_CERTS_DIR"]
failure_stage = os.environ.get("ITEM55_FAIL_STAGE", "")
state["checks"].append("minio-readiness")
if failure_stage == "readiness":
    path.write_text(json.dumps(state))
    raise SystemExit(int(os.environ["ITEM55_FAIL_EXIT"]))
state["checks"].append("minio-seed-verification")
if failure_stage == "seed":
    path.write_text(json.dumps(state))
    raise SystemExit(int(os.environ["ITEM55_FAIL_EXIT"]))
state["checks"].append("kubeapi-readiness-and-discovery")
path.write_text(json.dumps(state))
"""


def _initial_state() -> dict[str, Any]:
    return {
        "containers": {
            "foreign-container": {
                "Id": "foreign-container",
                "State": {"Running": True},
                "Config": {"Labels": {"com.docker.compose.project": "unrelated-project"}},
                "Mounts": [],
                "volumes": [],
            }
        },
        "volumes": {
            "foreign-volume": {
                "Name": "foreign-volume",
                "CreatedAt": "before",
                "Driver": "local",
                "Mountpoint": "/fixture/foreign-volume",
                "Labels": {"com.docker.compose.project": "unrelated-project"},
            }
        },
        "removed_volumes": [],
        "events": [],
        "checks": [],
        "verifier_calls": 0,
        "owned_created": False,
    }


def _run_wrapper(
    tmp_path: Path, *, case: str, fail_stage: str = "", fail_exit: int = 0
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any], str]:
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    fixture = repo / "tests/fixtures/minio_kubeapi_lab"
    bin_dir = tmp_path / "bin"
    scripts.mkdir(parents=True)
    fixture.mkdir(parents=True)
    bin_dir.mkdir()
    for name in ("run_minio_kubeapi_lab.sh", "qa_volume_guard.sh", "qa_owned_volumes.py", "prepare_minio_qa_image.py"):
        shutil.copy2(ROOT / "scripts" / name, scripts / name)
    shutil.copy2(ROOT / "tests/fixtures/minio_kubeapi_lab/docker-compose.yml", fixture / "docker-compose.yml")
    (scripts / "verify_minio_kubeapi_lab.py").write_text(_FAKE_VERIFIER, encoding="utf-8")

    docker_script = tmp_path / "fake-docker.py"
    docker_script.write_text(_FAKE_DOCKER, encoding="utf-8")
    fake_docker = bin_dir / "docker"
    fake_docker.write_text('#!/bin/sh\nexec "$ITEM55_PYTHON" "$ITEM55_FAKE_DOCKER" "$@"\n', encoding="utf-8")
    fake_docker.chmod(0o755)

    prefix = "item55-" + case
    project = prefix + "-minio-kubeapi"
    state_path = tmp_path / "engine-state.json"
    state_path.write_text(json.dumps(_initial_state()), encoding="utf-8")
    env = {
        **os.environ,
        "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
        "PYTHON": sys.executable,
        "ITEM55_PYTHON": sys.executable,
        "ITEM55_FAKE_DOCKER": str(docker_script),
        "ITEM55_MINIO_STATE": str(state_path),
        "ITEM55_FAIL_STAGE": fail_stage,
        "ITEM55_FAIL_EXIT": str(fail_exit),
        "REDPOSTURE_QA_PROJECT_PREFIX": prefix,
        "QA_VOLUME_LEDGER_DIR": str(tmp_path / "volume-ledger"),
    }
    result = subprocess.run(
        ["bash", str(scripts / "run_minio_kubeapi_lab.sh")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return result, json.loads(state_path.read_text()), project


def _assert_only_owned_project_was_cleaned(state: dict[str, Any], project: str) -> None:
    assert state["owned_created"] is True
    assert set(state["containers"]) == {"foreign-container"}
    assert set(state["volumes"]) == {"foreign-volume"}
    assert state["removed_volumes"] == [project + "_owned"]
    assert not Path(state["certs_dir"]).exists()


def test_actual_minio_wrapper_verifies_both_services_and_cleans_only_owned_resources(tmp_path: Path) -> None:
    result, state, project = _run_wrapper(tmp_path, case="success")

    assert result.returncode == 0, result.stderr
    assert state["verifier_calls"] == 1
    assert state["checks"] == [
        "minio-readiness",
        "minio-seed-verification",
        "kubeapi-readiness-and-discovery",
    ]
    _assert_only_owned_project_was_cleaned(state, project)


@pytest.mark.parametrize(
    ("stage", "exit_code", "completed_checks"),
    [
        ("readiness", 17, ["minio-readiness"]),
        ("seed", 23, ["minio-readiness", "minio-seed-verification"]),
    ],
    ids=["readiness-failed", "seed-verification-failed"],
)
def test_actual_minio_wrapper_preserves_verifier_failure_and_cleans_owned_resources(
    tmp_path: Path, stage: str, exit_code: int, completed_checks: list[str]
) -> None:
    result, state, project = _run_wrapper(tmp_path, case=stage, fail_stage=stage, fail_exit=exit_code)

    assert result.returncode == exit_code, result.stderr
    assert state["owned_created"] is True
    assert state["verifier_calls"] == 1
    assert state["checks"] == completed_checks
    _assert_only_owned_project_was_cleaned(state, project)
