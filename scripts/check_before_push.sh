#!/usr/bin/env bash
set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR" || exit 2

OUT_DIR=""
REUSE_VENVS=0
ALLOW_MISSING=0
PARALLEL_TESTS=1

usage() {
  cat <<'EOF'
Usage: bash scripts/check_before_push.sh [--reuse-venvs] [--allow-missing] [--parallel-tests|--sequential-tests] [--out DIR]

Check the current uncommitted tree before your own commit/push. Runs
git diff --check and the same lint/test jobs as GitHub CI on Python 3.12–3.14.
Logs and a short report are saved under .redposture/qa/ by default.

  --reuse-venvs   Reuse installed .ci-venvs (faster; dependencies are not refreshed).
  --allow-missing Report a partial check if a Python version is unavailable.
  --parallel-tests Run the per-version CI tests concurrently with separate logs and a RAM guard (default).
  --sequential-tests Run the per-version CI tests sequentially if machine resources are constrained.
  --out DIR       Choose the report directory.

Does not commit, tag, push, or start Docker QA.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --reuse-venvs) REUSE_VENVS=1; shift ;;
    --allow-missing) ALLOW_MISSING=1; shift ;;
    --parallel-tests) PARALLEL_TESTS=1; shift ;;
    --sequential-tests) PARALLEL_TESTS=0; shift ;;
    --out)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "--out requires a directory" >&2
        exit 2
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$ROOT_DIR/.redposture/qa/prepush-$(date +%Y%m%d-%H%M%S)"
fi
mkdir -p "$OUT_DIR" || exit 2
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
REPORT="$OUT_DIR/report.md"
echo "Pre-push report: $REPORT"
if [[ "$REUSE_VENVS" -eq 1 ]]; then
  echo "Python environments: reuse installed .ci-venvs"
else
  echo "Python environments: install locked dependencies"
fi

{
  echo "# Local pre-push check"
  echo
  echo "- Source: current working tree (including staged and unstaged changes)"
  echo "- Git HEAD: $(git rev-parse --short HEAD)"
  echo "- Started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  echo "| Check | Exit | Seconds | Log |"
  echo "| --- | ---: | ---: | --- |"
} > "$REPORT"
report_rc=$?
if [[ "$report_rc" -ne 0 ]]; then
  printf '[error] could not write pre-push report header: %s\n' "$REPORT" >&2
  exit 2
fi
git status --short > "$OUT_DIR/git-status.txt"

show_progress() {
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      "== "*|"All checks passed!"|"Required test coverage"*|"per-file coverage"*|"focused coverage"*|"Success: no issues"*|"Found "*" error"*|"redposture "*)
        printf '[%s] %s\n' "$(date +%H:%M:%S)" "$line"
        ;;
      *)
        if [[ "$line" =~ \[[[:space:]]*[0-9]+%\] ]]; then
          printf '[%s] %s\n' "$(date +%H:%M:%S)" "$line"
        fi
        ;;
    esac
  done
}

step_index=0
run_step() {
  local name="$1"
  shift
  local started result elapsed command_text
  local -a pipeline_status
  step_index=$((step_index + 1))
  started="$(date +%s)"
  printf -v command_text '%q ' "$@"
  printf '\n== [%d/2] %s ==\nCommand: %s\nLog: %s/%s.log\n' \
    "$step_index" "$name" "$command_text" "$OUT_DIR" "$name"
  "$@" 2>&1 | tee "$OUT_DIR/$name.log" | show_progress
  pipeline_status=("${PIPESTATUS[@]}")
  result="${pipeline_status[0]}"
  if [[ "${pipeline_status[1]}" -ne 0 || "${pipeline_status[2]}" -ne 0 ]]; then
    result=2
  fi
  elapsed=$(( $(date +%s) - started ))
  if ! printf '| %s | %s | %s | [%s.log](%s.log) |\n' "$name" "$result" "$elapsed" "$name" "$name" >> "$REPORT"; then
    printf '[error] could not append %s result to report: %s\n' "$name" "$REPORT" >&2
    if [[ "$result" -ne 0 ]]; then
      printf '[failed] %s (exit %s, %ss). Report append also failed.\n' "$name" "$result" "$elapsed" >&2
      return "$result"
    fi
    return 2
  fi
  if [[ "$result" -ne 0 ]]; then
    printf '[failed] %s (exit %s, %ss). Last 20 log lines:\n' "$name" "$result" "$elapsed" >&2
    tail -n 20 "$OUT_DIR/$name.log" >&2
    printf 'Stopped at %s. Report: %s\n' "$name" "$REPORT" >&2
    return "$result"
  fi
  printf '[passed] %s (%ss)\n' "$name" "$elapsed"
}

run_step diff-check git diff --check HEAD -- || exit $?
matrix=(bash scripts/check_ci_matrix.sh --worktree)
if [[ "$REUSE_VENVS" -eq 1 ]]; then
  matrix+=(--skip-install)
fi
if [[ "$ALLOW_MISSING" -eq 1 ]]; then
  matrix+=(--allow-missing)
fi
if [[ "$PARALLEL_TESTS" -eq 1 ]]; then
  matrix+=(--parallel-tests)
  export REDPOSTURE_CI_PARALLEL_LOG_DIR="$OUT_DIR/parallel-tests"
fi
run_step ci-matrix "${matrix[@]}" || exit $?
if grep -Fq '[!] skipped missing Python interpreters:' "$OUT_DIR/ci-matrix.log"; then
  if ! printf '\n- CI matrix completeness: partial; missing Python interpreters were skipped by --allow-missing.\n' >> "$REPORT" ||
     ! printf '\nAll available checks passed; the CI matrix was partial because Python interpreters were skipped. No commit, tag, or push was created.\n' >> "$REPORT"; then
    printf '[error] could not write final pre-push report: %s\n' "$REPORT" >&2
    exit 2
  fi
else
  if ! printf '\nAll requested checks passed. No commit, tag, or push was created.\n' >> "$REPORT"; then
    printf '[error] could not write final pre-push report: %s\n' "$REPORT" >&2
    exit 2
  fi
fi
printf 'Report: %s\n' "$REPORT"
