#!/usr/bin/env python3
"""Run deferred release QA and write a compact, local handoff report."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.qa_owned_images import compose_images, missing_images, remove_images  # noqa: E402
from scripts.qa_owned_volumes import guarded_command  # noqa: E402
from scripts.qa_process_group import child_exited_unreaped, stop_process_group  # noqa: E402

GITLAB_COMPOSE = ROOT / "lab/services/gitlab-real/docker-compose.yml"
GITLAB_REGISTRY = "http://127.0.0.1:15003"
GITLAB_IMAGE = "gitlab/project-api:latest"
LAB_TOKEN = "glpat-redposture-lab-root-2026"  # Isolated, seeded QA credential.
STAGE_NAMES = ("full", "versions", "gitlab-blob", "python-matrix")


class QAInterrupted(Exception):
    def __init__(self, signum: int) -> None:
        super().__init__(f"QA handoff interrupted by signal {signum}")
        self.signum = signum


def _safe_command(command: list[str]) -> str:
    return " ".join(part.replace(LAB_TOKEN, "<lab-token>") for part in command)


def _stop_process_group(child: subprocess.Popen[bytes], first_signal: int, *, grace: float = 2.0) -> None:
    """Stop our session's descendants even when its leader has already exited."""
    stop_process_group(child, first_signal, grace=grace)


def _run_logged(
    command: list[str],
    log: Path,
    *,
    timeout: int,
    env: dict[str, str] | None = None,
) -> tuple[int, float]:
    command = guarded_command(command, log.parent)
    log.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    last_progress = started
    print(f"[start] {_safe_command(command)}", flush=True)
    with log.open("wb") as output:
        child: subprocess.Popen[bytes] | None = None
        pending_signal: int | None = None

        def terminate(signum: int, _frame: Any) -> None:
            nonlocal pending_signal
            if pending_signal is None:
                pending_signal = signum

        def raise_for_signal(signum: int) -> None:
            if signum == signal.SIGINT:
                raise KeyboardInterrupt
            if child is not None:
                _stop_process_group(child, signum)
            raise QAInterrupted(signum)

        previous = {sig: signal.signal(sig, terminate) for sig in (signal.SIGINT, signal.SIGTERM)}
        try:
            try:
                if pending_signal is not None:
                    raise_for_signal(pending_signal)
                child = subprocess.Popen(
                    command,
                    cwd=ROOT,
                    env=env,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            except OSError as exc:
                output.write(f"could not start: {exc}\n".encode())
                return 127, time.monotonic() - started
            while True:
                if pending_signal is not None:
                    raise_for_signal(pending_signal)
                if child_exited_unreaped(child):
                    if pending_signal is not None:
                        raise_for_signal(pending_signal)
                    _stop_process_group(child, signal.SIGTERM, grace=0.25)
                    code = child.wait()
                    break
                remaining = max(0.01, timeout - (time.monotonic() - started))
                if child_exited_unreaped(child, min(0.1, remaining)) or pending_signal is not None:
                    continue
                elapsed = int(time.monotonic() - started)
                if elapsed >= timeout:
                    _stop_process_group(child, signal.SIGTERM)
                    output.write(f"\nQA command timed out after {timeout}s\n".encode())
                    code = 124
                    break
                if time.monotonic() - last_progress >= 30:
                    print(f"[running] {log.name}: {elapsed}s; log={log}", flush=True)
                    last_progress = time.monotonic()
        except KeyboardInterrupt:
            if child is not None:
                _stop_process_group(child, signal.SIGINT)
            raise
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
    duration = round(time.monotonic() - started, 2)
    print(f"[done] exit={code} elapsed={duration}s log={log}", flush=True)
    return code, duration


def _docker_project_is_empty(project: str) -> bool:
    for command in (
        ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"],
        ["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"],
    ):
        output = subprocess.check_output(command, cwd=ROOT, text=True, timeout=30)
        if output.strip():
            return False
    return True


def _gitlab_ports_are_free(compose: list[str]) -> tuple[bool, list[int]]:
    config = json.loads(subprocess.check_output([*compose, "config", "--format", "json"], cwd=ROOT, timeout=30))
    ports = sorted(
        {
            int(port["published"])
            for service in config.get("services", {}).values()
            for port in service.get("ports", [])
            if port.get("published")
        }
    )
    busy: list[int] = []
    for port in ports:
        with socket.socket() as probe:
            probe.settimeout(0.2)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                busy.append(port)
    return not busy, busy


def _json_record(log: Path) -> dict[str, Any] | None:
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            registry = item.get("container_registry")
            if isinstance(item.get("download_result"), dict) or (
                isinstance(registry, dict) and isinstance(registry.get("download_result"), dict)
            ):
                return item
    return None


def validate_gitlab_download(record: dict[str, Any] | None, artifact_dir: Path) -> tuple[bool, str]:
    """Require a real GitLab fingerprint and every seeded OCI blob by digest."""
    if not record or record.get("is_gitlab") is not True:
        return False, "GitLab product was not confirmed"
    result = record.get("download_result")
    if not isinstance(result, dict):
        registry = record.get("container_registry")
        if not isinstance(registry, dict) or registry.get("is_gitlab") is not True:
            return False, "GitLab Container Registry was not confirmed"
        result = registry.get("download_result")
    if not isinstance(result, dict) or result.get("status") != "ok":
        return False, f"download_result={result!r}"
    path = Path(str(result.get("path") or "")).resolve()
    if not path.is_relative_to(artifact_dir.resolve()) or not path.is_dir():
        return False, "download path is missing or outside the QA artifact directory"
    manifest_file = path / "manifest.json"
    if not manifest_file.is_file():
        return False, "downloaded manifest.json is missing"
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        descriptors = [manifest["config"], *manifest["layers"]]
        expected = {str(item["digest"]) for item in descriptors}
        actual = {
            "sha256:" + hashlib.sha256(blob.read_bytes()).hexdigest()
            for blob in [*path.glob("*.blob"), *path.glob("*.layer")]
        }
    except (OSError, TypeError, ValueError, KeyError) as exc:
        return False, f"invalid downloaded image: {exc}"
    if not expected or actual != expected:
        return False, f"blob digests differ: expected={sorted(expected)} actual={sorted(actual)}"
    return True, f"GitLab OCI blob download verified: {len(actual)} SHA-256 digest(s)"


def _gitlab_blob_qa(destination: Path, project: str, python: str) -> dict[str, Any]:
    destination.mkdir(parents=True, exist_ok=True)
    compose = ["docker", "compose", "-p", project, "-f", str(GITLAB_COMPOSE)]
    new_images: list[str] = []
    try:
        if not _docker_project_is_empty(project):
            return {"status": "blocked", "reason": f"Compose project {project} already exists"}
        free, busy = _gitlab_ports_are_free(compose)
        if not free:
            return {"status": "blocked", "reason": f"GitLab loopback ports already occupied: {busy}"}
        new_images = missing_images(compose_images(compose))
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError) as exc:
        return {"status": "blocked", "reason": f"Docker preflight failed: {exc}"}

    checks: list[dict[str, Any]] = []
    outcome: dict[str, Any] = {"status": "failed", "reason": "GitLab run did not finish", "checks": checks}
    try:
        for name, command, timeout in (
            ("up", [*compose, "up", "-d", "--wait", "--wait-timeout", "2400"], 2700),
            (
                "seed",
                [
                    python,
                    str(ROOT / "scripts/bootstrap_gitlab_lab.py"),
                    str(destination / "seed"),
                    "--compose",
                    str(GITLAB_COMPOSE),
                    "--project",
                    project,
                ],
                1200,
            ),
            (
                "download",
                [
                    python,
                    str(ROOT / "redposture.py"),
                    "gitlab",
                    "-t",
                    GITLAB_REGISTRY,
                    "-u",
                    "root",
                    "-p",
                    LAB_TOKEN,
                    "--image",
                    GITLAB_IMAGE,
                    "--inspect",
                    "--download",
                    "--download-dir",
                    str(destination / "downloads"),
                    "--timeout",
                    "30",
                    "--format",
                    "json",
                ],
                240,
            ),
        ):
            code, duration = _run_logged(command, destination / f"{name}.log", timeout=timeout)
            checks.append({"name": name, "exit_code": code, "duration_seconds": duration, "log": f"{name}.log"})
            if code:
                outcome.update(reason=f"GitLab {name} failed")
                break
        else:
            passed, reason = validate_gitlab_download(_json_record(destination / "download.log"), destination)
            outcome.update(status="passed" if passed else "failed", reason=reason)
    finally:
        code, duration = _run_logged(
            [*compose, "down", "--volumes", "--remove-orphans"], destination / "down.log", timeout=240
        )
        checks.append({"name": "down", "exit_code": code, "duration_seconds": duration, "log": "down.log"})
        if code:
            outcome.update(status="failed", reason=f"GitLab cleanup failed (exit {code}); inspect project {project}")
        else:
            try:
                errors = remove_images(new_images)
                if errors:
                    outcome.update(status="failed", reason=f"GitLab image cleanup failed: {errors}")
            except (OSError, subprocess.TimeoutExpired) as exc:
                outcome.update(status="failed", reason=f"GitLab image cleanup failed: {exc}")
    return outcome


def _run_stage(name: str, destination: Path, prefix: str, python: str) -> dict[str, Any]:
    if name == "gitlab-blob":
        return _gitlab_blob_qa(destination, f"{prefix}-gitlabblob", python)
    command = [
        "bash",
        str(ROOT / "scripts/run_full_local_qa.sh" if name == "full" else ROOT / "scripts/run_version_qa.sh"),
        str(destination / "artifacts"),
    ]
    env = {
        **os.environ,
        "REDPOSTURE_QA_PROJECT_PREFIX": f"{prefix}-{name}",
        "REDPOSTURE_QA_CLEAN_IMAGES": "1",
        "PYTHON_BIN": python,
    }
    code, duration = _run_logged(command, destination / "run.log", timeout=14400, env=env)
    return {
        "status": "passed" if code == 0 else "failed",
        "exit_code": code,
        "duration_seconds": duration,
        "log": "run.log",
    }


def _python_matrix(destination: Path) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    # CI's checked-in lockfiles are the supported test environments.
    for lock in sorted((ROOT / "requirements").glob("ci-py3*.txt")):
        tag = lock.stem.removeprefix("ci-")
        minor = int(tag.removeprefix("py3"))
        case_dir = destination / tag
        interpreter = shutil.which(f"python3.{minor}")
        if interpreter is None:
            results.append({"python": tag, "status": "blocked", "reason": "interpreter not installed"})
            continue
        venv = case_dir / "venv"
        commands = [
            [interpreter, "-m", "venv", str(venv)],
            [
                str(venv / "bin/python"),
                "-m",
                "pip",
                "install",
                "--requirement",
                str(ROOT / f"requirements/ci-{tag}.txt"),
            ],
            [str(venv / "bin/python"), "-m", "pip", "install", "--no-deps", "--no-build-isolation", "-e", str(ROOT)],
            ["bash", str(ROOT / "scripts/run_ci_job.sh"), "test"],
        ]
        steps = []
        try:
            for index, command in enumerate(commands):
                env = {
                    **os.environ,
                    "PATH": str(venv / "bin") + os.pathsep + os.environ.get("PATH", ""),
                    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
                    "REDPOSTURE_COVERAGE_DIR": str(case_dir / "coverage"),
                }
                code, duration = _run_logged(command, case_dir / f"step-{index}.log", timeout=3600, env=env)
                steps.append(
                    {
                        "command": _safe_command(command),
                        "exit_code": code,
                        "duration_seconds": duration,
                        "log": f"step-{index}.log",
                    }
                )
                if code:
                    break
        finally:
            shutil.rmtree(venv, ignore_errors=True)
        results.append(
            {
                "python": tag,
                "status": "passed" if len(steps) == 4 and not steps[-1]["exit_code"] else "failed",
                "steps": steps,
            }
        )
    if not results:
        return {"status": "failed", "reason": "no supported Python CI lockfiles were found", "results": []}
    return {"status": "passed" if all(row["status"] == "passed" for row in results) else "failed", "results": results}


@contextmanager
def _exclusive_destination_lock(destination: Path) -> Iterator[None]:
    """Serialize handoff ownership by locking the destination directory fd."""
    destination.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    directory_fd = os.open(destination, flags)
    try:
        fcntl.flock(directory_fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(directory_fd)


def _write_report(destination: Path, report: dict[str, Any]) -> None:
    json_text, markdown_text = _render_report(report)
    with _exclusive_destination_lock(destination):
        _publish_report_locked(destination, json_text, markdown_text)


def _render_report(report: dict[str, Any]) -> tuple[str, str]:
    lines = [
        "# QA handoff",
        "",
        f"Revision: `{report['revision']}`",
        f"Started: `{report['started_utc']}`",
        f"Overall: **{report['status']}**",
        "",
        "| Stage | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for name, row in report["stages"].items():
        detail = str(row.get("reason") or (f"exit {row['exit_code']}" if "exit_code" in row else ""))
        lines.append(f"| {name} | {row['status']} | {detail.replace('|', '/')} |")
    lines += [
        "",
        "Send `report.md` and `report.json` first. If a stage failed, also send its log and nested report from that stage's directory.",
        "The full logs and GitLab download artifacts stay in this local, gitignored directory.",
        "",
    ]
    return json.dumps(report, ensure_ascii=False, indent=2) + "\n", "\n".join(lines)


def _publish_report_locked(destination: Path, json_text: str, markdown_text: str) -> None:
    generation = Path(tempfile.mkdtemp(prefix=".report-generation-", dir=destination))
    pointer = destination / ".report-current"
    pointer_tmp = destination / f".report-current-{generation.name}"
    missing_links: list[Path] = []
    attempted_links: list[Path] = []
    try:
        (generation / ".redposture-handoff-generation").write_text("v1\n", encoding="ascii")
        (generation / "report.json").write_text(json_text, encoding="utf-8")
        (generation / "report.md").write_text(markdown_text, encoding="utf-8")

        # Stable root paths point through one generation symlink. Existing files
        # and unrelated links are left untouched rather than silently replaced.
        # Validate both stable paths before creating either. A writer can then
        # roll back only paths that were absent under this process-safe lock.
        for name in ("report.json", "report.md"):
            public = destination / name
            expected = f".report-current/{name}"
            if public.is_symlink():
                if os.readlink(public) != expected:
                    raise FileExistsError(f"refusing to replace unrelated report link: {public}")
            elif public.exists():
                raise FileExistsError(f"refusing to replace existing report file: {public}")
            else:
                missing_links.append(public)

        for public in missing_links:
            expected = f".report-current/{public.name}"
            # Record the attempt before the syscall to handle an interrupt
            # after link creation but before the call returns to Python.
            attempted_links.append(public)
            try:
                os.symlink(expected, public)
            except FileExistsError:
                # Do not adopt or roll back a link installed by an actor that
                # does not participate in the destination lock.
                attempted_links.pop()
                raise

        if pointer.is_symlink():
            old_target = os.readlink(pointer)
            old_generation = destination / old_target
            if (
                Path(old_target).name != old_target
                or not old_target.startswith(".report-generation-")
                or old_generation.is_symlink()
                or not old_generation.is_dir()
                or (old_generation / ".redposture-handoff-generation").is_symlink()
                or not (old_generation / ".redposture-handoff-generation").is_file()
                or (old_generation / ".redposture-handoff-generation").read_text(encoding="ascii") != "v1\n"
            ):
                raise FileExistsError(f"refusing to replace unrelated report pointer: {pointer}")
        elif pointer.exists():
            raise FileExistsError(f"refusing to replace existing report pointer: {pointer}")
        os.symlink(generation.name, pointer_tmp)
        os.replace(pointer_tmp, pointer)
    except BaseException as error:
        try:
            if pointer_tmp.is_symlink() and os.readlink(pointer_tmp) == generation.name:
                pointer_tmp.unlink()
            # A signal can arrive after the kernel has published the pointer.
            if not (pointer.is_symlink() and os.readlink(pointer) == generation.name):
                for link in attempted_links:
                    if link.is_symlink() and os.readlink(link) == f".report-current/{link.name}":
                        link.unlink()
                shutil.rmtree(generation)
        except OSError as cleanup_error:
            error.add_note(f"failed to remove the unfinished QA report generation: {cleanup_error}")
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_dir", nargs="?", type=Path)
    parser.add_argument("--only", action="append", choices=STAGE_NAMES)
    parser.add_argument("--plan", action="store_true", help="Print stages without starting QA or creating files")
    args = parser.parse_args()
    names = tuple(dict.fromkeys(args.only or STAGE_NAMES))
    destination = args.artifact_dir or ROOT / ".redposture/qa" / f"handoff-{datetime.now():%Y%m%d-%H%M%S}"
    destination = destination.resolve()
    if args.plan:
        print("Artifact directory:", destination)
        for name in names:
            print("-", name)
        return 0
    with _exclusive_destination_lock(destination):
        if any(destination.iterdir()):
            parser.error(f"artifact directory is not empty: {destination}")
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        report: dict[str, Any] = {
            "revision": revision,
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "status": "running",
            "stages": {},
        }
        _publish_report_locked(destination, *_render_report(report))
    prefix = f"redposturehandoff{int(time.time())}{os.getpid()}"
    python = str(ROOT / ".venv/bin/python") if (ROOT / ".venv/bin/python").exists() else sys.executable
    return _run_handoff(names, destination, report, prefix, python)


def _run_handoff(names: tuple[str, ...], destination: Path, report: dict[str, Any], prefix: str, python: str) -> int:
    try:
        for name in names:
            stage_dir = destination / name
            stage_dir.mkdir()
            try:
                result = (
                    _python_matrix(stage_dir)
                    if name == "python-matrix"
                    else _run_stage(name, stage_dir, prefix, python)
                )
            except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError) as exc:
                result = {"status": "failed", "reason": f"runner error: {exc}"}
            report["stages"][name] = result
            _write_report(destination, report)
    except QAInterrupted as exc:
        report["status"] = "interrupted"
        report["reason"] = str(exc)
        _write_report(destination, report)
        return 128 + exc.signum
    except KeyboardInterrupt:
        report["status"] = "interrupted"
        _write_report(destination, report)
        return 130
    report["status"] = "passed" if all(row["status"] == "passed" for row in report["stages"].values()) else "failed"
    _write_report(destination, report)
    print(f"[report] {destination / 'report.md'}", flush=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
