"""Opt-in shell-chain coverage for matrix, MinIO seed, and ZooKeeper scale setup."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run item 55 matrix/seed fixtures", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]


def test_ordinary_matrix_entrypoint_forwards_profile_failure_and_arguments(tmp_path: Path) -> None:
    env = {**os.environ, "REDPOSTURE_MATRIX_PROFILE": "unsupported-fixture"}
    direct = subprocess.run(
        ["bash", str(ROOT / "scripts/run_lab_matrix_sequential.sh"), str(tmp_path / "direct")],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
    )
    ordinary = subprocess.run(
        ["bash", str(ROOT / "scripts/run_lab_matrix.sh"), str(tmp_path / "ordinary")],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert direct.returncode == ordinary.returncode == 2
    assert direct.stderr == ordinary.stderr
    assert "unsupported REDPOSTURE_MATRIX_PROFILE=unsupported-fixture" in ordinary.stderr

    direct_out = tmp_path / "direct-out"
    ordinary_out = tmp_path / "ordinary-out"
    for path in (direct_out, ordinary_out):
        path.mkdir()
        (path / "stale").write_text("preserve", encoding="utf-8")
    env["REDPOSTURE_MATRIX_PROFILE"] = "balanced"
    direct = subprocess.run(
        ["bash", str(ROOT / "scripts/run_lab_matrix_sequential.sh"), str(direct_out)],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
    )
    ordinary = subprocess.run(
        ["bash", str(ROOT / "scripts/run_lab_matrix.sh"), str(ordinary_out)],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert direct.returncode == ordinary.returncode == 2
    assert str(direct_out) in direct.stderr and str(ordinary_out) in ordinary.stderr
    assert "matrix output directory is not empty" in direct.stderr
    assert "matrix output directory is not empty" in ordinary.stderr


def test_actual_matrix_stage_chain_continues_after_middle_readiness_failure(tmp_path: Path) -> None:
    source = (ROOT / "scripts/run_lab_matrix_sequential.sh").read_text(encoding="utf-8")
    marker = "set -e\npreflight_lab_environment\ncleanup_harbor_prepare_image\n"
    dispatch_start = source.index(marker)
    dispatch_end = source.index('if [ "${REDPOSTURE_REVIEW_CAPTURE_TXT:-0}" = "1" ]; then', dispatch_start)
    fixture_dispatch = r"""set -e
CURRENT_SERVICE=""
SERVICE_SUMMARY="${OUT_DIR}/service-summary.tsv"
MATRIX_FAILURES=()
events="${OUT_DIR}/events.tsv"
preflight_lab_environment() { :; }
preflight_lab_environment
cleanup_harbor_prepare_image() { :; }
cleanup_harbor_prepare_image
cleanup_current_service() {
  if [ -n "${CURRENT_SERVICE}" ]; then
    printf 'cleanup\t%s\n' "${CURRENT_SERVICE}" >> "${events}"
    CURRENT_SERVICE=""
  fi
}
start_service() {
  CURRENT_SERVICE="$1"
  printf 'start\t%s\n' "$1" >> "${events}"
  printf 'readiness\t%s\n' "$1" >> "${events}"
  if [ "$1" = middle ]; then return 7; fi
  return 0
}
stop_service() {
  printf 'stop\t%s\n' "$1" >> "${events}"
  CURRENT_SERVICE=""
}
run_fixture_cases() {
  printf 'case\t%s\n' "${CURRENT_SERVICE}" >> "${events}"
  printf '%s\t%s\t0\t0\t-\t-\n' "${CURRENT_SERVICE}" "${CURRENT_SERVICE}_fixture" >> "${STATUS_FILE}"
}
printf 'module\tlabel\texpected_exit\texit_code\tjson_path\tlog_path\n' > "${STATUS_FILE}"
printf 'service\tstatus\texit_code\tduration_seconds\n' > "${SERVICE_SUMMARY}"
run_matrix_service first run_fixture_cases
run_matrix_service middle run_fixture_cases
run_matrix_service third run_fixture_cases

"""
    sequential = source[:dispatch_start] + fixture_dispatch + source[dispatch_end:]
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    scripts.mkdir(parents=True)
    (repo / "lab/services").mkdir(parents=True)
    (scripts / "run_lab_matrix_sequential.sh").write_text(sequential, encoding="utf-8")
    shutil.copy2(ROOT / "scripts/run_lab_matrix.sh", scripts / "run_lab_matrix.sh")
    shutil.copy2(ROOT / "scripts/qa_volume_guard.sh", scripts / "qa_volume_guard.sh")
    out_dir = tmp_path / "out"
    result = subprocess.run(
        ["bash", str(scripts / "run_lab_matrix.sh"), str(out_dir)],
        env={**os.environ, "REDPOSTURE_MATRIX_PROFILE": "balanced", "REDPOSTURE_REVIEW_CAPTURE_TXT": "1"},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 1, result.stderr
    assert (out_dir / "events.tsv").read_text(encoding="utf-8").splitlines() == [
        "start\tfirst",
        "readiness\tfirst",
        "case\tfirst",
        "stop\tfirst",
        "start\tmiddle",
        "readiness\tmiddle",
        "cleanup\tmiddle",
        "start\tthird",
        "readiness\tthird",
        "case\tthird",
        "stop\tthird",
    ]
    rows = (out_dir / "service-summary.tsv").read_text(encoding="utf-8").splitlines()
    assert rows[0] == "service\tstatus\texit_code\tduration_seconds"
    assert ["\t".join(row.split("\t")[:3]) for row in rows[1:]] == [
        "first\tpassed\t0",
        "middle\tfailed\t7",
        "third\tpassed\t0",
    ]


def _fake_mc(tmp_path: Path) -> tuple[Path, Path, Path]:
    executable = tmp_path / "mc"
    executable.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "payload = sys.stdin.buffer.read()\n"
        "Path(os.environ['ITEM55_MC_CALLS']).open('a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "mode = os.environ.get('ITEM55_MC_MODE', 'success')\n"
        "destination = Path(os.environ['ITEM55_MC_STORE'])\n"
        "if mode == 'deny': raise SystemExit(13)\n"
        "if mode == 'partial': destination.write_bytes(payload[:128]); raise SystemExit(17)\n"
        "destination.write_bytes(payload)\n",
        encoding="utf-8",
    )
    executable.chmod(0o755)
    return executable, tmp_path / "calls.txt", tmp_path / "object.bin"


def _run_minio_seed(tmp_path: Path, *, mode: str = "success") -> subprocess.CompletedProcess[bytes]:
    executable, calls, store = _fake_mc(tmp_path)
    env = {
        **os.environ,
        "PATH": str(tmp_path) + os.pathsep + os.environ.get("PATH", ""),
        "ITEM55_MC_CALLS": str(calls),
        "ITEM55_MC_STORE": str(store),
        "ITEM55_MC_MODE": mode,
    }
    assert executable.exists()
    return subprocess.run(
        ["sh", str(ROOT / "scripts/seed_minio_binary_control.sh")], env=env, capture_output=True, timeout=5
    )


def test_minio_binary_seed_repeat_is_idempotent_and_denial_or_partial_failure_stays_visible(tmp_path: Path) -> None:
    success_dir = tmp_path / "success"
    success_dir.mkdir()
    first = _run_minio_seed(success_dir)
    expected_args = "pipe local/secrets-corpus/misc/blob.bin\n"
    assert first.returncode == 0, first.stderr
    first_body = (success_dir / "object.bin").read_bytes()
    assert first_body == bytes(4096)
    second = _run_minio_seed(success_dir)
    assert second.returncode == 0, second.stderr
    assert (success_dir / "object.bin").read_bytes() == first_body
    assert (success_dir / "calls.txt").read_text(encoding="utf-8") == expected_args * 2

    for mode, expected_exit, partial_size in (("deny", 13, None), ("partial", 17, 128)):
        case_dir = tmp_path / mode
        case_dir.mkdir()
        result = _run_minio_seed(case_dir, mode=mode)
        assert result.returncode == expected_exit
        store = case_dir / "object.bin"
        if partial_size is None:
            assert not store.exists()
        else:
            assert store.read_bytes() == bytes(partial_size)


_FAKE_ZK_DOCKER = r"""#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

state_path = Path(os.environ["ITEM55_ZK_STATE"])
remote_dir = Path(os.environ["ITEM55_ZK_REMOTE"])
state = json.loads(state_path.read_text())
args = sys.argv[1:]
state["events"].append(args)

def save(code=0, output=""):
    state_path.write_text(json.dumps(state))
    if output:
        print(output)
    raise SystemExit(code)

if args and args[0] == "compose":
    project = args[args.index("-p") + 1]
    action = next(value for value in args if value in {"up", "down", "ps"})
    if action == "down":
        state["down_projects"].append(project)
        if "-v" in args:
            state["nodes"] = 0
            state["items"] = []
            state["seed_batches"] = 0
            state["namespace_created"] = False
        state["containers"] = [row for row in state["containers"] if row["project"] != project]
        save()
    if action == "up":
        state["containers"] = [row for row in state["containers"] if row["project"] != project]
        state["containers"].append({"id": "owned-" + project, "project": project})
        save()
    save(output="owned-" + project if "-q" in args else "")

if args and args[0] == "cp":
    source = Path(args[1])
    remote = args[2].split(":", 1)[1]
    remote_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, remote_dir / Path(remote).name)
    save()

if args and args[0] == "exec":
    command = " ".join(args[2:])
    match = re.search(r"/tmp/(rp_zk_[A-Za-z0-9_.-]+\.zk)", command)
    if not match:
        save(2, "fixture could not locate copied command file")
    script = (remote_dir / match.group(1)).read_text()
    item_ids = [
        "item_" + line.split("/item_", 1)[1].split(" ", 1)[0]
        for line in script.splitlines()
        if line.startswith("create /redposture/scale_") and "/item_" in line
    ]
    if item_ids:
        state["seed_batches"] += 1
        if state.get("fail_batch") == state["seed_batches"]:
            save(output="KeeperErrorCode = ConnectionLoss")
        known = set(state["items"])
        repeated = [item for item in item_ids if item in known]
        state["items"].extend(item for item in item_ids if item not in known)
        state["nodes"] = len(state["items"])
        state["node_exists_reports"] += int(bool(repeated))
        save(output="NodeExists: fixture item already existed" if repeated else "")
    if any(line.startswith("create /redposture") for line in script.splitlines()):
        if state["namespace_created"]:
            state["node_exists_reports"] += 1
            save(output="NodeExists: fixture namespace already existed")
        state["namespace_created"] = True
        save(output="created")
    if "numChildren" in script or any(line.startswith("stat ") for line in script.splitlines()):
        save(output="numChildren = " + str(state["nodes"]))
    save(output="created")

raise SystemExit("unexpected fake docker args: " + repr(args))
"""


def _make_zookeeper_scale_project(tmp_path: Path) -> tuple[Path, Path, dict[str, str], str, Path]:
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    compose_dir = repo / "lab/services/zookeeper-scale"
    bin_dir = tmp_path / "bin"
    scripts.mkdir(parents=True)
    compose_dir.mkdir(parents=True)
    bin_dir.mkdir()
    shutil.copy2(ROOT / "scripts/setup_zookeeper_scale_lab.sh", scripts / "setup_zookeeper_scale_lab.sh")
    (compose_dir / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    docker = bin_dir / "docker"
    docker.write_text(_FAKE_ZK_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    state_path = tmp_path / "zk-state.json"
    state: dict[str, Any] = {
        "nodes": 0,
        "items": [],
        "namespace_created": False,
        "seed_batches": 0,
        "node_exists_reports": 0,
        "fail_batch": 0,
        "containers": [{"id": "foreign-container", "project": "other-project"}],
        "down_projects": [],
        "events": [],
    }
    state_path.write_text(json.dumps(state), encoding="utf-8")
    project = "item55-zookeeper-scale"
    env = {
        **os.environ,
        "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
        "ITEM55_ZK_STATE": str(state_path),
        "ITEM55_ZK_REMOTE": str(tmp_path / "remote"),
        "ZK_SCALE_PROJECT": project,
        "ZK_SCALE_CHUNK_SIZE": "60000",
        "ZK_SCALE_PORT": "32181",
    }
    return repo, scripts / "setup_zookeeper_scale_lab.sh", env, project, state_path


def _invoke_zookeeper_scale(
    repo: Path,
    script: Path,
    env: dict[str, str],
    state_path: Path,
    *,
    fail_batch: int,
    keep_data: bool = False,
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    state = json.loads(state_path.read_text())
    state["fail_batch"] = fail_batch
    state_path.write_text(json.dumps(state), encoding="utf-8")
    command = ["bash", str(script), "100k"]
    if keep_data:
        command.append("--keep-data")
    result = subprocess.run(
        command,
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=45,
    )
    return result, json.loads(state_path.read_text())


def test_zookeeper_aborted_batch_restart_reseeds_exact_count_and_preserves_foreign_project(tmp_path: Path) -> None:
    repo, script, env, project, state_path = _make_zookeeper_scale_project(tmp_path)
    first, partial = _invoke_zookeeper_scale(repo, script, env, state_path, fail_batch=2)
    assert first.returncode == 1
    assert partial["seed_batches"] == 2 and partial["nodes"] == 60000
    assert any(row["id"] == "foreign-container" for row in partial["containers"])
    assert any(row["project"] == project for row in partial["containers"])

    second, complete = _invoke_zookeeper_scale(repo, script, env, state_path, fail_batch=0)
    assert second.returncode == 0, second.stderr
    assert partial["down_projects"] == [project]
    assert complete["down_projects"] == [project, project]
    assert complete["seed_batches"] == 2 and complete["nodes"] == 100000
    assert "target_count:   100000" in second.stdout
    assert "actual_count:   100000" in second.stdout
    assert [row for row in complete["containers"] if row["id"] == "foreign-container"] == [
        {"id": "foreign-container", "project": "other-project"}
    ]
    assert all(row["project"] == project or row["id"] == "foreign-container" for row in complete["containers"])


def test_zookeeper_keep_data_retry_preserves_completed_batch_and_does_not_double_count(tmp_path: Path) -> None:
    repo, script, env, project, state_path = _make_zookeeper_scale_project(tmp_path)
    first, partial = _invoke_zookeeper_scale(repo, script, env, state_path, fail_batch=2)
    assert first.returncode == 1
    assert partial["nodes"] == 60000
    assert len(partial["items"]) == 60000 and len(set(partial["items"])) == 60000

    retry, complete = _invoke_zookeeper_scale(repo, script, env, state_path, fail_batch=0, keep_data=True)
    assert retry.returncode == 0, retry.stderr
    assert "target_count:   100000" in retry.stdout
    assert "actual_count:   100000" in retry.stdout
    assert complete["down_projects"] == [project]
    assert complete["nodes"] == 100000
    assert len(complete["items"]) == len(set(complete["items"])) == 100000
    final_items = set(complete["items"])
    assert all(f"item_{index:07d}" in final_items for index in range(1, 60001))
    assert complete["node_exists_reports"] >= 2
    assert [row for row in complete["containers"] if row["id"] == "foreign-container"] == [
        {"id": "foreign-container", "project": "other-project"}
    ]
    assert all(row["project"] == project or row["id"] == "foreign-container" for row in complete["containers"])
