"""Opt-in offline lifecycle checks for the exporter auth profile lab wrapper."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run exporter wrapper fixtures", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = "exporter_auth_profile_lab.sh"
CONTAINER = "redposture-elastic-auth-profile-lab"

_FAKE_DOCKER = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

path = Path(os.environ["EXPORTER_STATE"])
state = json.loads(path.read_text())
args = sys.argv[1:]
state["events"].append(args)
code = 0
if args[:2] == ["ps", "-aq"]:
    path.write_text(json.dumps(state))
    # This wrapper asks for its exact fixed name, not every container.
    name = os.environ["EXPORTER_CONTAINER"]
    if name in state["containers"]:
        print(name)
    raise SystemExit(0)
elif args[:1] == ["run"]:
    code = int(os.environ.get("EXPORTER_RUN_EXIT", "0"))
    if code == 0:
        label = next((value for value in args if value.startswith("io.redposture.qa.root=")), "io.redposture.qa.root=")
        state["containers"][os.environ["EXPORTER_CONTAINER"]] = {
            "id": "synthetic-id", "running": True, "owner": label.split("=", 1)[1]
        }
        print("synthetic-id")
elif args[:1] == ["inspect"]:
    row = state["containers"].get(args[-1])
    if row is None:
        code = 1
    else:
        print(row["id"] + "|" + row["owner"])
elif args[:1] == ["stop"]:
    name = next((name for name, row in state["containers"].items() if row.get("id") == args[1]), args[1])
    code = int(os.environ.get("EXPORTER_STOP_EXIT", "0"))
    if code == 0 and name in state["containers"]:
        del state["containers"][name]
elif args[:1] == ["logs"]:
    print("synthetic container log")
path.write_text(json.dumps(state))
raise SystemExit(code)
"""

# Readiness is an exit-code stub: shell builtins avoid 60 Python startups.
# Retain a trace so the failure control still proves the complete retry loop.
_FAKE_CURL = r"""#!/bin/sh
printf '%s\n' "$*" >> "$EXPORTER_CURL_TRACE"
if [ "$EXPORTER_READY" = "1" ]; then exit 0; fi
exit 22
"""


def _fixture(tmp_path: Path, *, foreign: bool = False) -> tuple[Path, Path, dict[str, Any], dict[str, str]]:
    repo = tmp_path / "project copy"
    scripts = repo / "scripts"
    bindir = tmp_path / "fake bin"
    scripts.mkdir(parents=True)
    bindir.mkdir()
    shutil.copy2(ROOT / "scripts" / SCRIPT, scripts / SCRIPT)

    docker = bindir / "docker"
    docker.write_text(_FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    curl = bindir / "curl"
    curl.write_text(_FAKE_CURL, encoding="utf-8")
    curl.chmod(0o755)
    sleep = bindir / "sleep"
    sleep.write_text(
        '#!/bin/sh\nif [ -n "$EXPORTER_SIGNAL" ]; then kill -"$EXPORTER_SIGNAL" "$PPID"; fi\nexit 0\n',
        encoding="utf-8",
    )
    sleep.chmod(0o755)

    containers = {CONTAINER: {"id": "foreign-id", "running": True, "owner": "foreign"}} if foreign else {}
    state: dict[str, Any] = {"containers": containers, "events": []}
    state_path = tmp_path / "state.json"
    state_path.write_text(json.dumps(state), encoding="utf-8")
    env = {
        **os.environ,
        "PATH": str(bindir) + os.pathsep + os.environ.get("PATH", ""),
        "EXPORTER_STATE": str(state_path),
        "EXPORTER_CONTAINER": CONTAINER,
        "EXPORTER_CURL_TRACE": str(tmp_path / "curl-calls.txt"),
    }
    return repo, state_path, state, env


def _run(repo: Path, env: dict[str, str], action: str, **overrides: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(repo / "scripts" / SCRIPT), action],
        cwd=repo,
        env={**env, **overrides},
        capture_output=True,
        text=True,
        timeout=10,
    )


def _state(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _curl_calls(env: dict[str, str]) -> list[str]:
    path = Path(env["EXPORTER_CURL_TRACE"])
    return path.read_text().splitlines() if path.exists() else []


def test_exporter_wrapper_up_returns_zero_after_synthetic_readiness(tmp_path: Path) -> None:
    repo, state_path, _initial, env = _fixture(tmp_path)

    result = _run(repo, env, "up", EXPORTER_READY="1")

    assert result.returncode == 0, result.stderr
    assert "is ready" in result.stdout
    assert _curl_calls(env) == ["-fsS --max-time 2 http://127.0.0.1:19114/metrics"]
    state = _state(state_path)
    assert state["containers"][CONTAINER] == {"id": "synthetic-id", "running": True, "owner": str(repo.resolve())}
    assert state["events"][1][0] == "run"


def test_exporter_wrapper_up_refuses_foreign_container_name_without_touching_it(tmp_path: Path) -> None:
    repo, state_path, _initial, env = _fixture(tmp_path, foreign=True)

    result = _run(repo, env, "up", EXPORTER_READY="1")

    assert result.returncode == 2, result.stderr
    state = _state(state_path)
    assert state["containers"][CONTAINER] == {"id": "foreign-id", "running": True, "owner": "foreign"}
    assert [event[0] for event in state["events"]] == ["ps"]
    assert not (repo / ".redposture/qa/exporter-auth-profile-lab/elasticsearch-exporter.yml").exists()


def test_exporter_wrapper_up_refuses_existing_config_without_overwriting(tmp_path: Path) -> None:
    repo, state_path, _initial, env = _fixture(tmp_path)
    config = repo / ".redposture/qa/exporter-auth-profile-lab/elasticsearch-exporter.yml"
    config.parent.mkdir(parents=True)
    config.write_text("foreign config", encoding="utf-8")

    result = _run(repo, env, "up")

    assert result.returncode == 2, result.stderr
    assert config.read_text(encoding="utf-8") == "foreign config"
    assert _state(state_path)["events"] == []


@pytest.mark.parametrize(
    ("case", "run_exit", "ready", "expected"),
    [("start-failure", "23", "1", 23), ("readiness-failure", "0", "0", 1)],
    ids=["start-failure-preserves-docker-code", "readiness-failure-returns-one"],
)
def test_exporter_wrapper_up_reports_start_and_readiness_failures(
    tmp_path: Path, case: str, run_exit: str, ready: str, expected: int
) -> None:
    repo, state_path, _initial, env = _fixture(tmp_path)

    result = _run(repo, env, "up", EXPORTER_RUN_EXIT=run_exit, EXPORTER_READY=ready)

    assert result.returncode == expected, (case, result.stderr)
    assert _curl_calls(env) == ["-fsS --max-time 2 http://127.0.0.1:19114/metrics"] * (
        60 if case == "readiness-failure" else 0
    )
    state = _state(state_path)
    config = repo / ".redposture/qa/exporter-auth-profile-lab/elasticsearch-exporter.yml"
    if expected == 23:
        assert state["containers"] == {}
        assert not config.exists()
    else:
        assert state["containers"] == {}
        assert not config.exists()
    assert state["events"][-1][0] == ("stop" if expected == 1 else "run")
    if expected == 1:
        assert ["logs", "synthetic-id"] in state["events"]
        assert not state["containers"], "failed readiness must stop the newly started exporter"
        assert ["stop", "synthetic-id"] in state["events"]


def test_exporter_wrapper_down_stops_container_and_removes_its_config(tmp_path: Path) -> None:
    repo, state_path, _initial, env = _fixture(tmp_path)
    config = repo / ".redposture/qa/exporter-auth-profile-lab/elasticsearch-exporter.yml"
    config.parent.mkdir(parents=True)
    config.write_text(
        f"# redposture-exporter-auth-profile-lab-root={repo.resolve()}\nsynthetic config", encoding="utf-8"
    )
    initial = _state(state_path)
    initial["containers"][CONTAINER] = {"id": "synthetic-id", "running": True, "owner": str(repo.resolve())}
    state_path.write_text(json.dumps(initial), encoding="utf-8")

    result = _run(repo, env, "down")

    assert result.returncode == 0, result.stderr
    assert not config.exists()
    state = _state(state_path)
    assert state["containers"] == {}
    assert state["events"][0][0] == "inspect"
    assert state["events"][-1] == ["stop", "synthetic-id"]


def test_exporter_wrapper_down_preserves_config_and_exit_code_when_stop_fails(tmp_path: Path) -> None:
    repo, state_path, _initial, env = _fixture(tmp_path)
    config = repo / ".redposture/qa/exporter-auth-profile-lab/elasticsearch-exporter.yml"
    config.parent.mkdir(parents=True)
    config.write_text(
        f"# redposture-exporter-auth-profile-lab-root={repo.resolve()}\nsynthetic config", encoding="utf-8"
    )
    initial = _state(state_path)
    initial["containers"][CONTAINER] = {"id": "synthetic-id", "running": True, "owner": str(repo.resolve())}
    state_path.write_text(json.dumps(initial), encoding="utf-8")

    result = _run(repo, env, "down", EXPORTER_STOP_EXIT="37")

    assert result.returncode == 37, result.stderr
    assert config.exists()
    assert _state(state_path)["containers"][CONTAINER]["running"] is True


def test_exporter_wrapper_down_preserves_foreign_same_name_container(tmp_path: Path) -> None:
    repo, state_path, _initial, env = _fixture(tmp_path, foreign=True)

    result = _run(repo, env, "down")

    assert result.returncode == 2, result.stderr
    state = _state(state_path)
    assert state["containers"][CONTAINER] == {"id": "foreign-id", "running": True, "owner": "foreign"}
    assert state["events"][0][0] == "inspect"
    assert len(state["events"]) == 1


def test_exporter_wrapper_readiness_cleanup_failure_retains_owned_config_and_reports_it(
    tmp_path: Path,
) -> None:
    repo, state_path, _initial, env = _fixture(tmp_path)

    result = _run(repo, env, "up", EXPORTER_READY="0", EXPORTER_STOP_EXIT="37")

    config = repo / ".redposture/qa/exporter-auth-profile-lab/elasticsearch-exporter.yml"
    state = _state(state_path)
    assert result.returncode == 1, result.stderr
    assert "Failed to stop owned exporter container synthetic-id" in result.stderr
    assert _curl_calls(env) == ["-fsS --max-time 2 http://127.0.0.1:19114/metrics"] * 60
    assert config.exists()
    assert state["containers"][CONTAINER]["running"] is True


@pytest.mark.parametrize(("signal", "expected"), [("INT", 130), ("TERM", 143)])
def test_exporter_wrapper_signal_cleans_only_captured_container_id(tmp_path: Path, signal: str, expected: int) -> None:
    repo, state_path, initial, env = _fixture(tmp_path)
    initial["containers"]["unrelated-foreign"] = {"id": "foreign-id", "running": True, "owner": "foreign"}
    state_path.write_text(json.dumps(initial), encoding="utf-8")

    result = _run(repo, env, "up", EXPORTER_READY="0", EXPORTER_SIGNAL=signal)

    config = repo / ".redposture/qa/exporter-auth-profile-lab/elasticsearch-exporter.yml"
    state = _state(state_path)
    assert result.returncode == expected, result.stderr
    assert not config.exists()
    assert "unrelated-foreign" in state["containers"]
    assert "synthetic-id" in [event[-1] for event in state["events"] if event[0] == "stop"]
