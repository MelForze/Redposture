"""Opt-in actual shell-wrapper lifecycle tests with a local fake Docker executable."""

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
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run item 55 shell lifecycle fixtures", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]

_FAKE_DOCKER = r"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

state_path = Path(os.environ["ITEM55_STATE"])
state = json.loads(state_path.read_text())
args = sys.argv[1:]
state["events"].append(args)

def save(code: int = 0, output: str = "") -> None:
    state_path.write_text(json.dumps(state))
    if output:
        print(output)
    raise SystemExit(code)

def selected_project() -> str:
    return args[args.index("--project-name") + 1]

if args[:2] == ["ps", "-aq"]:
    selector = args[args.index("--filter") + 1] if "--filter" in args else ""
    if selector.startswith("label=com.docker.compose.project="):
        project = selector.split("=", 2)[2]
        ids = [
            key for key, row in state["containers"].items()
            if row["Config"].get("Labels", {}).get("com.docker.compose.project") == project
        ]
        save(output="\n".join(ids))
    if selector.startswith("volume="):
        volume = selector.split("=", 1)[1]
        ids = [key for key, row in state["containers"].items() if volume in row.get("volumes", [])]
        save(output="\n".join(ids))
    save(output="\n".join(state["containers"]))

if args[:3] == ["volume", "ls", "-q"]:
    if "--filter" in args:
        selector = args[args.index("--filter") + 1]
        project = selector.split("=", 2)[2]
        names = [
            name for name, row in state["volumes"].items()
            if row["Labels"].get("com.docker.compose.project") == project
        ]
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

if args[:2] == ["compose", "--project-name"]:
    project = selected_project()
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
        code = int(os.environ.get("ITEM55_UP_EXIT", "0"))
        save(code=code)
    if "--volumes" in args:
        raise SystemExit("qa_owned_volumes guard did not remove --volumes")
    state["containers"] = {
        key: row for key, row in state["containers"].items()
        if row["Config"].get("Labels", {}).get("com.docker.compose.project") != project
    }
    save()

raise SystemExit("unexpected fake docker args: " + repr(args))
"""

_FAKE_VERIFIER = r"""
import os
from pathlib import Path

path = Path(os.environ["ITEM55_STATE"])
state = __import__("json").loads(path.read_text())
state["verifier_calls"] += 1
path.write_text(__import__("json").dumps(state))
raise SystemExit(int(os.environ.get("ITEM55_VERIFIER_EXIT", "0")))
"""


def _initial_state(*, occupied_project: str | None = None) -> dict[str, Any]:
    containers = {
        "foreign-container": {
            "Id": "foreign-container",
            "State": {"Running": True},
            "Config": {"Labels": {"com.docker.compose.project": "unrelated-project"}},
            "Mounts": [],
            "volumes": [],
        }
    }
    volumes = {
        "foreign-volume": {
            "Name": "foreign-volume",
            "CreatedAt": "before",
            "Driver": "local",
            "Mountpoint": "/fixture/foreign-volume",
            "Labels": {"com.docker.compose.project": "unrelated-project"},
        }
    }
    if occupied_project is not None:
        containers["occupied-container"] = {
            "Id": "occupied-container",
            "State": {"Running": True},
            "Config": {"Labels": {"com.docker.compose.project": occupied_project}},
            "Mounts": [],
            "volumes": [],
        }
        volumes[occupied_project + "_foreign"] = {
            "Name": occupied_project + "_foreign",
            "CreatedAt": "before",
            "Driver": "local",
            "Mountpoint": "/fixture/occupied-volume",
            "Labels": {"com.docker.compose.project": occupied_project},
        }
    return {"containers": containers, "volumes": volumes, "removed_volumes": [], "events": [], "verifier_calls": 0}


def _run_wrapper(
    tmp_path: Path,
    *,
    case: str,
    up_exit: int = 0,
    verifier_exit: int = 0,
    occupied: bool = False,
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any], str]:
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    fixture = repo / "tests/fixtures/auth_service_matrix"
    bin_dir = tmp_path / "bin"
    scripts.mkdir(parents=True)
    fixture.mkdir(parents=True)
    bin_dir.mkdir()
    for name in ("run_auth_service_matrix.sh", "qa_volume_guard.sh", "qa_owned_volumes.py"):
        shutil.copy2(ROOT / "scripts" / name, scripts / name)
    shutil.copy2(ROOT / "tests/fixtures/auth_service_matrix/docker-compose.yml", fixture / "docker-compose.yml")
    verifier = scripts / "verify_auth_service_matrix.py"
    verifier.write_text(_FAKE_VERIFIER, encoding="utf-8")
    docker_script = tmp_path / "fake-docker.py"
    docker_script.write_text(_FAKE_DOCKER, encoding="utf-8")
    fake_docker = bin_dir / "docker"
    fake_docker.write_text('#!/bin/sh\nexec "$ITEM55_PYTHON" "$ITEM55_FAKE_DOCKER" "$@"\n', encoding="utf-8")
    fake_docker.chmod(0o755)

    prefix = "item55-" + case
    project = prefix + "-auth-matrix"
    state_path = tmp_path / "engine-state.json"
    state = _initial_state(occupied_project=project if occupied else None)
    state_path.write_text(json.dumps(state), encoding="utf-8")
    env = {
        **os.environ,
        "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
        "PYTHON": sys.executable,
        "ITEM55_PYTHON": sys.executable,
        "ITEM55_FAKE_DOCKER": str(docker_script),
        "ITEM55_STATE": str(state_path),
        "ITEM55_UP_EXIT": str(up_exit),
        "ITEM55_VERIFIER_EXIT": str(verifier_exit),
        "REDPOSTURE_QA_PROJECT_PREFIX": prefix,
        "QA_VOLUME_LEDGER_DIR": str(tmp_path / "volume-ledger"),
    }
    result = subprocess.run(
        ["bash", str(scripts / "run_auth_service_matrix.sh")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result, json.loads(state_path.read_text()), project


@pytest.mark.parametrize(
    ("case", "up_exit", "verifier_exit", "expected_exit", "expected_verifier_calls"),
    [
        ("success", 0, 0, 0, 1),
        ("readiness-failure", 0, 7, 7, 1),
        ("start-failure", 23, 0, 23, 0),
    ],
    ids=["ready", "readiness-failed", "compose-start-failed"],
)
def test_actual_shell_wrapper_preserves_failure_code_and_cleans_only_its_project(
    tmp_path: Path,
    case: str,
    up_exit: int,
    verifier_exit: int,
    expected_exit: int,
    expected_verifier_calls: int,
) -> None:
    result, state, project = _run_wrapper(tmp_path, case=case, up_exit=up_exit, verifier_exit=verifier_exit)

    assert result.returncode == expected_exit, result.stderr
    assert state["verifier_calls"] == expected_verifier_calls
    assert set(state["containers"]) == {"foreign-container"}
    assert set(state["volumes"]) == {"foreign-volume"}
    assert state["removed_volumes"] == [project + "_owned"]
    assert any("up" in event for event in state["events"]) is (expected_verifier_calls == 1 or up_exit != 0)
    assert any("down" in event for event in state["events"])


def test_actual_shell_wrapper_refuses_occupied_foreign_project_without_cleanup(tmp_path: Path) -> None:
    result, state, project = _run_wrapper(tmp_path, case="occupied", occupied=True)

    assert result.returncode == 2
    assert f"Compose project already exists: {project}" in result.stderr
    assert "occupied-container" in state["containers"]
    assert project + "_foreign" in state["volumes"]
    assert state["removed_volumes"] == []
    assert not any("up" in event or "down" in event for event in state["events"])
