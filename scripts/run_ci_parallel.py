#!/usr/bin/env python3
"""Run the existing per-version CI test job concurrently with resource telemetry."""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.qa_process_group import child_exited_unreaped, stop_process_groups  # noqa: E402


@dataclass(frozen=True)
class Job:
    tag: str
    argv: tuple[str, ...]
    env: dict[str, str] | None = None
    cwd: Path | None = None


@dataclass
class JobResult:
    exit_code: int
    wall_seconds: float
    sampled_peak_rss_mib: float | None
    sampled_peak_cpu_percent: float | None
    sampled_peak_fd: int | None
    pytest_summary: str | None = None
    coverage_percent: float | None = None
    rss_telemetry_available: bool = True
    rss_telemetry_error: str | None = None
    run_status: str = "passed"


def _process_stats(root_pids: set[int]) -> tuple[dict[int, tuple[int, float]], dict[int, set[int]]]:
    """Return RSS KiB/CPU percent and process trees for the three CI jobs."""
    try:
        output = subprocess.check_output(
            ["ps", "-axo", "pid=,ppid=,rss=,%cpu="], text=True, stderr=subprocess.DEVNULL, timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return {}, {pid: {pid} for pid in root_pids}
    rows: dict[int, tuple[int, int, float]] = {}
    children: dict[int, list[int]] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) != 4:
            continue
        try:
            pid, parent, rss, cpu = int(fields[0]), int(fields[1]), int(fields[2]), float(fields[3])
        except ValueError:
            continue
        rows[pid] = (parent, rss, cpu)
        children.setdefault(parent, []).append(pid)
    trees: dict[int, set[int]] = {}
    stats: dict[int, tuple[int, float]] = {}
    for root in root_pids:
        if root not in rows:
            continue
        pending = [root]
        tree: set[int] = set()
        while pending:
            pid = pending.pop()
            if pid in tree:
                continue
            tree.add(pid)
            pending.extend(children.get(pid, []))
        trees[root] = tree
        stats[root] = (
            sum(rows[pid][1] for pid in tree if pid in rows),
            sum(rows[pid][2] for pid in tree if pid in rows),
        )
    return stats, trees


def _fd_counts(trees: dict[int, set[int]]) -> dict[int, int | None]:
    all_pids = set().union(*trees.values()) if trees else set()
    if not all_pids:
        return {pid: 0 for pid in trees}
    try:
        output = subprocess.check_output(
            ["lsof", "-nP", "-p", ",".join(map(str, sorted(all_pids))), "-F", "pf"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return {pid: None for pid in trees}
    pid_fields = {f"p{pid}": pid for pid in all_pids}
    per_pid: dict[int, int] = {}
    seen_pids: set[int] = set()
    current: int | None = None
    for line in output.splitlines():
        if line.startswith("p"):
            current = pid_fields.get(line)
            if current is not None:
                seen_pids.add(current)
        elif line.startswith("f") and current is not None:
            descriptor = line[1:]
            if descriptor.isascii() and descriptor.isdecimal():
                per_pid[current] = per_pid.get(current, 0) + 1
    return {
        root: sum(per_pid.get(pid, 0) for pid in tree) if tree <= seen_pids else None for root, tree in trees.items()
    }


def _stop_processes(processes: dict[str, subprocess.Popen[bytes]]) -> None:
    stop_process_groups(processes.values(), signal.SIGTERM, grace=5)


def run_jobs(
    jobs: list[Job],
    out_dir: Path,
    *,
    sample_interval: float = 5.0,
    max_rss_bytes: int = 10 * 1024**3,
) -> dict[str, JobResult]:
    if not jobs or len({job.tag for job in jobs}) != len(jobs):
        raise ValueError("jobs must be nonempty with unique tags")
    if out_dir.exists() and (
        (out_dir / "results.json").exists() or any((out_dir / f"{job.tag}.log").exists() for job in jobs)
    ):
        raise FileExistsError(f"parallel CI artifacts already exist: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    processes: dict[str, subprocess.Popen[bytes]] = {}
    streams = []
    started: dict[str, float] = {}
    finished: dict[str, float] = {}
    peak_rss: dict[str, int] = {job.tag: 0 for job in jobs}
    peak_cpu: dict[str, float] = {job.tag: 0 for job in jobs}
    peak_fd: dict[str, int | None] = {job.tag: None for job in jobs}
    rss_sampled: set[str] = set()
    resource_exceeded = False
    telemetry_error: str | None = None
    pending_signal: int | None = None
    samples_over_limit = 0
    last_progress = time.monotonic()
    groups_stopped = False
    completed: set[str] = set()

    def finish_exited_leaders() -> None:
        newly_exited = {
            tag: process
            for tag, process in processes.items()
            if tag not in completed and child_exited_unreaped(process)
        }
        if newly_exited:
            # Stop each owned group while its unreaped leader still pins PGID.
            stop_process_groups(newly_exited.values(), signal.SIGTERM, grace=0.25)
            for tag in newly_exited:
                completed.add(tag)
                finished.setdefault(tag, time.monotonic())

    def remember_signal(signum: int, _frame: object) -> None:
        nonlocal pending_signal
        if pending_signal is None:
            pending_signal = signum

    previous_signals = {sig: signal.signal(sig, remember_signal) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        for job in jobs:
            if pending_signal is not None:
                break
            stream = (out_dir / f"{job.tag}.log").open("wb")
            streams.append(stream)
            started[job.tag] = time.monotonic()
            processes[job.tag] = subprocess.Popen(
                job.argv,
                cwd=job.cwd,
                env=job.env,
                stdout=stream,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            print(f"== parallel start {job.tag}: log={out_dir / (job.tag + '.log')} ==", flush=True)
        sample_number = 0
        while pending_signal is None and len(completed) < len(processes):
            finish_exited_leaders()
            if len(completed) == len(processes) or pending_signal is not None:
                break
            sample_deadline = time.monotonic() + sample_interval
            while pending_signal is None and time.monotonic() < sample_deadline:
                time.sleep(min(0.1, max(0.0, sample_deadline - time.monotonic())))
            if pending_signal is not None:
                break
            finish_exited_leaders()
            if len(completed) == len(processes):
                break
            sample_number += 1
            active_pids = {process.pid for tag, process in processes.items() if tag not in completed}
            stats, trees = _process_stats(active_pids)
            if pending_signal is not None:
                break
            if active_pids - stats.keys():
                # The process can finish during the telemetry subprocess call.
                finish_exited_leaders()
                still_active = {process.pid for tag, process in processes.items() if tag not in completed}
                missing_stats = sorted(still_active - stats.keys())
                if missing_stats:
                    telemetry_error = f"RSS telemetry unavailable for active process IDs: {missing_stats}"
                    print(f"== parallel telemetry unavailable: {telemetry_error} ==", flush=True)
                    break
            fds = _fd_counts(trees) if sample_number % max(1, round(10 / sample_interval)) == 0 else {}
            combined_rss = 0
            for tag, process in processes.items():
                if tag in completed:
                    continue
                rss_sampled.add(tag)
                rss_kib, cpu = stats[process.pid]
                combined_rss += rss_kib * 1024
                peak_rss[tag] = max(peak_rss[tag], rss_kib)
                peak_cpu[tag] = max(peak_cpu[tag], cpu)
                fd = fds.get(process.pid)
                if fd is not None:
                    peak_fd[tag] = max(peak_fd[tag] or 0, fd)
            if pending_signal is not None:
                break
            samples_over_limit = samples_over_limit + 1 if combined_rss > max_rss_bytes else 0
            if samples_over_limit >= 2:
                resource_exceeded = True
                print(f"== parallel resource limit exceeded: RSS > {max_rss_bytes // 1024**2} MiB ==", flush=True)
                break
            if time.monotonic() - last_progress >= 30:
                active = ", ".join(tag for tag in processes if tag not in completed)
                print(f"== parallel running: {active}; sampled RSS={combined_rss // 1024**2} MiB ==", flush=True)
                last_progress = time.monotonic()
        interrupted_signal = pending_signal if not resource_exceeded and telemetry_error is None else None
        if interrupted_signal is not None:
            print(f"== parallel interrupted by signal {interrupted_signal} ==", flush=True)
        must_stop_groups = interrupted_signal is not None or resource_exceeded or telemetry_error is not None
        if must_stop_groups:
            groups_stopped = True
            _stop_processes({tag: process for tag, process in processes.items() if tag not in completed})
        for tag in processes:
            finished.setdefault(tag, time.monotonic())
    except BaseException:
        if not groups_stopped:
            groups_stopped = True
            _stop_processes({tag: process for tag, process in processes.items() if tag not in completed})
        raise
    finally:
        for sig, handler in previous_signals.items():
            signal.signal(sig, handler)
        for stream in streams:
            stream.close()

    status = (
        "resource_limit"
        if resource_exceeded
        else "interrupted"
        if interrupted_signal is not None
        else "telemetry_unavailable"
        if telemetry_error is not None
        else "passed"
        if all(process.returncode == 0 for process in processes.values())
        else "failed"
    )
    results: dict[str, JobResult] = {}
    for tag, process in processes.items():
        exit_code = process.returncode
        if exit_code is None:
            raise RuntimeError(f"QA process {tag!r} was not reaped")
        log = (out_dir / f"{tag}.log").read_text(errors="replace")
        summary_matches = re.findall(r"^=+ .* (?:passed|failed|error|skipped).* in [\d.]+s .* =+$", log, re.MULTILINE)
        coverage_matches = re.findall(r"Total coverage:\s*([\d.]+)%", log)
        results[tag] = JobResult(
            exit_code=exit_code,
            wall_seconds=round(finished[tag] - started[tag], 2),
            sampled_peak_rss_mib=round(peak_rss[tag] / 1024, 1) if tag in rss_sampled else None,
            sampled_peak_cpu_percent=round(peak_cpu[tag], 1) if tag in rss_sampled else None,
            sampled_peak_fd=peak_fd[tag],
            pytest_summary=summary_matches[-1] if summary_matches else None,
            coverage_percent=float(coverage_matches[-1]) if coverage_matches else None,
            rss_telemetry_available=telemetry_error is None,
            rss_telemetry_error=telemetry_error,
            run_status=status,
        )
        print(f"== parallel result {tag}: exit={process.returncode} wall={results[tag].wall_seconds}s ==", flush=True)
    (out_dir / "results.json").write_text(
        json.dumps(
            {
                "overall_status": status,
                "termination_signal": interrupted_signal,
                "jobs": {tag: asdict(result) for tag, result in results.items()},
            },
            indent=2,
        )
        + "\n"
    )
    print(f"== parallel CI {status}: {out_dir / 'results.json'} ==", flush=True)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--venv-root", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--versions", nargs="+", required=True)
    parser.add_argument("--probe", nargs="*", metavar="TEST_PATH")
    parser.add_argument("--max-rss-mib", type=int, default=10240)
    args = parser.parse_args()
    jobs = []
    for version in args.versions:
        tag = "py" + version.removeprefix("python")
        venv = args.venv_root.resolve() / tag
        env = os.environ.copy()
        env["PATH"] = f"{venv / 'bin'}{os.pathsep}{env.get('PATH', '')}"
        env["REDPOSTURE_COVERAGE_DIR"] = str(args.out.resolve() / tag / "coverage")
        env["PYTEST_ADDOPTS"] = (
            f"{env.get('PYTEST_ADDOPTS', '')} -o cache_dir={args.out.resolve() / tag / '.pytest_cache'}"
        )
        if args.probe is None:
            argv = ("bash", "scripts/run_ci_job.sh", "test")
        else:
            argv = (
                str(venv / "bin" / "python"),
                "-u",
                "-m",
                "pytest",
                "-vv",
                "-o",
                "faulthandler_timeout=180",
                "-o",
                "faulthandler_exit_on_timeout=true",
                "--cov=redposture_core",
                "--cov-report=term-missing",
                f"--cov-report=json:{args.out.resolve() / tag / 'coverage' / 'coverage.json'}",
                "--cov-fail-under=0",
                *args.probe,
            )
            (args.out / tag / "coverage").mkdir(parents=True, exist_ok=True)
        jobs.append(Job(tag, argv, env, args.source_root.resolve()))
    results = run_jobs(jobs, args.out, max_rss_bytes=args.max_rss_mib * 1024**2)
    return (
        0
        if results
        and all(
            result.exit_code == 0 and result.rss_telemetry_available and result.run_status == "passed"
            for result in results.values()
        )
        else 1
    )


if __name__ == "__main__":
    sys.exit(main())
