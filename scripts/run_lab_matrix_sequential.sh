#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}" || exit 1
# Use engine socket context by default for local/CI consistency.
export DOCKER_CONTEXT="${DOCKER_CONTEXT:-default}"
# Never inherit Compose's directory-derived project name: a direct QA run
# must not stop somebody else's lab stack during preflight/cleanup.
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-redpostureqa$$}"

OUT_DIR="${1:-/tmp/redposture_lab_matrix_seq_$(date +%Y%m%d_%H%M%S)}"
case "${OUT_DIR}" in
  /*) ;;
  *) OUT_DIR="${ROOT_DIR}/${OUT_DIR}" ;;
esac
STATUS_FILE="${OUT_DIR}/matrix-status.tsv"
VERIFY_SCRIPT="${ROOT_DIR}/scripts/verify_postrun.py"
MATRIX_PROFILE="${REDPOSTURE_MATRIX_PROFILE:-balanced}"
LAB_DIR="${REDPOSTURE_LAB_DIR:-${ROOT_DIR}/lab}"
LAB_DOCKER_DIR="${REDPOSTURE_LAB_DOCKER_DIR:-${LAB_DIR}/full/docker}"
if [ ! -d "${LAB_DOCKER_DIR}" ] && [ -d "${LAB_DIR}/docker" ]; then
  LAB_DOCKER_DIR="${LAB_DIR}/docker"
fi
case "${MATRIX_PROFILE}" in
  balanced|extended)
    ;;
  *)
    echo "[error] unsupported REDPOSTURE_MATRIX_PROFILE=${MATRIX_PROFILE}; expected balanced or extended" >&2
    exit 2
    ;;
esac
if [ -n "${PYTHON_BIN:-}" ]; then
  PYTHON_BIN="${PYTHON_BIN}"
elif [ -x "${ROOT_DIR}/.venv/bin/python" ]; then
  PYTHON_BIN="${ROOT_DIR}/.venv/bin/python"
else
  PYTHON_BIN="python3"
fi
case "${PYTHON_BIN}" in
  /*) ;;
  */*) PYTHON_BIN="${ROOT_DIR}/${PYTHON_BIN}" ;;
esac

EXPORTER_PORTS="7777,9100,9102,9104,9113,9114,9116,9117,9119,9121,9127,9128,9131,9150,9182,9187,9216,9221,9256,9290,9308,9342,9349,9399,9419,9427,9854,19101,19119,19854,29854,17777,19100,19102,19104,19113,19114,19115,19117,19121,19128,19131,19150,19182,19187,19219,19221,19290,19308,19399,19419"

if [ -d "${OUT_DIR}" ] && [ -n "$(ls -A "${OUT_DIR}")" ]; then
  echo "[error] matrix output directory is not empty: ${OUT_DIR}" >&2
  echo "[error] use a fresh directory so checkpoints and JSON cannot mix across runs" >&2
  exit 2
fi
mkdir -p "${OUT_DIR}/logs" "${OUT_DIR}/json"
source "${ROOT_DIR}/scripts/qa_volume_guard.sh"
if [ "${MATRIX_PROFILE}" = "extended" ]; then
  # Fail static parser/mapping drift before snapshots, preparation or Docker.
  "${PYTHON_BIN}" "${ROOT_DIR}/scripts/matrix_flag_coverage.py" \
    --matrix-script "${ROOT_DIR}/scripts/run_lab_matrix_sequential.sh" \
    --out "${OUT_DIR}/flag-coverage-plan.json"
  # Focused contract + real HTTP loopback emulator coverage, not vendor stands.
  "${PYTHON_BIN}" -m pytest -q \
    tests/test_token_audit_modules.py tests/test_token_api_http_integration.py \
    tests/test_nomad_jupyter_execute.py tests/test_execution_websocket.py tests/test_nomad_jupyter_execute_http.py \
    tests/test_spark.py tests/test_spark_render_stage.py tests/test_spark_http_integration.py \
    tests/test_yarn_module.py tests/test_yarn_http_integration.py tests/test_portainer.py tests/test_portainer_http.py \
    tests/test_cluster_panel_integration.py tests/test_cluster_panel_fuzz.py tests/test_portainer_budget_regressions.py \
    tests/test_portainer_render_contract.py tests/test_portainer_live_output.py \
    tests/test_elastic_manual_endpoint_cli_runtime.py \
    --junitxml="${OUT_DIR}/focused-token-apis.xml"
fi
if [ "${REDPOSTURE_QA_CLEAN_IMAGES:-0}" = "1" ]; then
  "${PYTHON_BIN}" "${ROOT_DIR}/scripts/qa_owned_images.py" snapshot-refs \
    "${OUT_DIR}/images/harbor-prepare.json" goharbor/prepare:v2.11.1
fi

if [ ! -d "${LAB_DIR}/services" ]; then
  echo "[error] local lab services directory not found: ${LAB_DIR}/services" >&2
  echo "[error] set REDPOSTURE_LAB_DIR to your local lab directory" >&2
  exit 2
fi

MATRIX_SERVICES=(
  exporters registry registry-harbor grafana minio rabbitmq airflow gitlab consul kubeapi postgres mongodb oracle docker
  clickhouse redis valkey etcd qdrant elastic opensearch grpc kafka zookeeper zookeeper-auth keeper proxmox proxy-isolated
)
READINESS_ALLOWED_COMPLETED_SERVICES=(
  nexus-seed registry-seed minio-seed rabbitmq-certs rabbitmq-seed
  consul-acl-seed consul-seed kubeapi-open-seed kubeapi-seed docker-open-seed
  clickhouse-auth-seed clickhouse-open-seed redis-seed etcd-auth-seed etcd-seed
  qdrant-seed elastic-auth-seed elastic-open-seed opensearch-auth-seed opensearch-open-seed
  kafka-auth-seed kafka-open-seed kafka-tls-seed zookeeper-seed zookeeper-auth-seed
  keeper-seed keeper-tls-certs
)

collect_lab_ports() {
  local service
  for service in "${MATRIX_SERVICES[@]}"; do
    local compose_json
    if ! compose_json="$(compose_service "${service}" config --format json)"; then
      echo "[error] failed to resolve published ports for lab service ${service}" >&2
      return 2
    fi
    printf "%s" "${compose_json}" | "${PYTHON_BIN}" "${ROOT_DIR}/scripts/compose_published_ports.py" || return 2
  done | sort -un
}

preflight_lab_environment() {
  local existing_containers existing_networks service
  if ! existing_containers="$(docker ps -aq --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}")" ||
     ! existing_networks="$(docker network ls -q --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}")"; then
    echo "[error] cannot inspect isolated QA project: ${COMPOSE_PROJECT_NAME}" >&2
    return 2
  fi
  if [ -n "${existing_containers}${existing_networks}" ]; then
    echo "== pre-run: stopping isolated redposture lab stacks (preserving volumes) =="
    for service in "${MATRIX_SERVICES[@]}"; do
      if ! compose_service "${service}" down >/dev/null 2>&1; then
        echo "[error] cannot clean isolated QA service: ${service}" >&2
        return 2
      fi
    done
  else
    echo "== pre-run: isolated QA project is empty; no stacks to stop =="
  fi

  echo "== pre-run: verifying lab ports are free =="
  local ports_file="${OUT_DIR}/logs/lab-ports.txt"
  if ! collect_lab_ports >"${ports_file}"; then
    return 2
  fi
  if [ ! -s "${ports_file}" ]; then
    echo "[error] resolved lab port set is empty" >&2
    return 2
  fi
  "${PYTHON_BIN}" "${ROOT_DIR}/scripts/qa_port_conflicts.py" --ports-file "${ports_file}" \
    --snapshot "${OUT_DIR}/logs/preflight-containers.json"
}

is_extended_matrix() {
  [ "${MATRIX_PROFILE}" = "extended" ]
}

CURRENT_SERVICE=""
compose_service() {
  local service="$1"
  shift
  local compose_file="${LAB_DIR}/services/${service}/docker-compose.yml"
  if [ "${service}" = "registry-harbor" ]; then
    compose_file="${OUT_DIR}/stands/harbor/docker-compose.yml"
    if [ ! -f "${compose_file}" ]; then
      mkdir -p "${OUT_DIR}/stands"
      "${PYTHON_BIN}" "${LAB_DIR}/services/registry-harbor-real/prepare_version.py" \
        v2.11.1 "${OUT_DIR}/stands/harbor" >>"${OUT_DIR}/logs/harbor-prepare.log" 2>&1 || return 1
    fi
    "${PYTHON_BIN}" "${ROOT_DIR}/scripts/prepare_harbor_qa_compose.py" "${compose_file}" \
      >>"${OUT_DIR}/logs/harbor-prepare.log" 2>&1 || return 1
    local override
    override="$(qa_compose_override "${service}" "${compose_file}")" || return 1
    if [ "$#" -eq 3 ] && [ "$1" = config ] && [ "$2" = --format ] && [ "$3" = json ]; then
      cat "${OUT_DIR}/logs/${service}-compose.json"
      return
    fi
    docker compose -p "${COMPOSE_PROJECT_NAME:-redposture-matrix-harbor}" -f "${compose_file}" -f "${override}" "$@"
    return
  fi
  if [ ! -f "${compose_file}" ]; then
    echo "[error] local lab service compose not found: ${compose_file}" >&2
    return 2
  fi
  local override
  override="$(qa_compose_override "${service}" "${compose_file}")" || return 1
  if [ "$#" -eq 3 ] && [ "$1" = config ] && [ "$2" = --format ] && [ "$3" = json ]; then
    cat "${OUT_DIR}/logs/${service}-compose.json"
    return
  fi
  docker compose -f "${compose_file}" -f "${override}" "$@"
}

qa_compose_override() {
  local service="$1"
  local compose_file="$2"
  local override="${OUT_DIR}/logs/${service}-container-names.json"
  local config="${OUT_DIR}/logs/${service}-compose.json"
  if [ ! -f "${override}" ] || [ ! -f "${config}" ]; then
    docker compose -f "${compose_file}" config --format json \
      | "${PYTHON_BIN}" "${ROOT_DIR}/scripts/qa_compose_override.py" \
          --project "${COMPOSE_PROJECT_NAME}" --config-output "${config}" >"${override}.tmp" || return 1
    mv "${override}.tmp" "${override}" || return 1
  fi
  printf '%s\n' "${override}"
}

cleanup_current_service() {
  local cleanup_rc=0
  if [ -n "${CURRENT_SERVICE}" ]; then
    if [ "${REDPOSTURE_QA_CLEAN_IMAGES:-0}" = "1" ]; then
      compose_service "${CURRENT_SERVICE}" down --volumes || cleanup_rc=1
      cleanup_service_images "${CURRENT_SERVICE}" || true
    else
      compose_service "${CURRENT_SERVICE}" down || cleanup_rc=1
    fi
    CURRENT_SERVICE=""
  fi
  if [ "${REDPOSTURE_QA_CLEAN_IMAGES:-0}" = "1" ] &&
     [ -f "${OUT_DIR}/images/harbor-prepare.json" ]; then
    "${PYTHON_BIN}" "${ROOT_DIR}/scripts/qa_owned_images.py" cleanup \
      "${OUT_DIR}/images/harbor-prepare.json" || true
  fi
  return "$cleanup_rc"
}

trap 'rc=$?; cleanup_current_service || rc=1; exit "$rc"' EXIT

snapshot_service_images() {
  local service="$1"
  [ "${REDPOSTURE_QA_CLEAN_IMAGES:-0}" = "1" ] || return 0
  local compose_file="${LAB_DIR}/services/${service}/docker-compose.yml"
  local snapshot="${OUT_DIR}/images/${service}.json"
  if [ "${service}" = "registry-harbor" ]; then
    compose_file="${OUT_DIR}/stands/harbor/docker-compose.yml"
  fi
  "${PYTHON_BIN}" "${ROOT_DIR}/scripts/qa_owned_images.py" snapshot "${snapshot}" -- \
    docker compose -f "${compose_file}"
}

cleanup_service_images() {
  local snapshot="${OUT_DIR}/images/${1}.json"
  if [ "${REDPOSTURE_QA_CLEAN_IMAGES:-0}" = "1" ] && [ -f "${snapshot}" ]; then
    "${PYTHON_BIN}" "${ROOT_DIR}/scripts/qa_owned_images.py" cleanup "${snapshot}"
  fi
  if [ "${1}" = "registry-harbor" ] &&
     [ "${REDPOSTURE_QA_CLEAN_IMAGES:-0}" = "1" ] &&
     [ -f "${OUT_DIR}/images/harbor-prepare.json" ]; then
    "${PYTHON_BIN}" "${ROOT_DIR}/scripts/qa_owned_images.py" cleanup \
      "${OUT_DIR}/images/harbor-prepare.json"
  fi
}

cleanup_harbor_prepare_image() {
  if [ "${REDPOSTURE_QA_CLEAN_IMAGES:-0}" = "1" ] &&
     [ -f "${OUT_DIR}/images/harbor-prepare.json" ]; then
    "${PYTHON_BIN}" "${ROOT_DIR}/scripts/qa_owned_images.py" cleanup \
      "${OUT_DIR}/images/harbor-prepare.json"
  fi
}

wait_nonempty_file() {
  local path="$1"
  local timeout="${2:-120}"
  local elapsed=0
  while [ "${elapsed}" -lt "${timeout}" ]; do
    if [ -s "${path}" ]; then
      return 0
    fi
    sleep 1
    elapsed=$((elapsed + 1))
  done
  echo "[error] timed out waiting for file: ${path}" >&2
  return 1
}

wait_healthy_service() {
  local service="$1"
  local timeout="${2:-180}"
  local elapsed=0
  local ps_error_file="${OUT_DIR}/logs/${service}-readiness.stderr"
  while [ "${elapsed}" -lt "${timeout}" ]; do
    local container_ids
    set +e
    container_ids="$(compose_service "${service}" ps --all -q 2>"${ps_error_file}")"
    local ps_rc=$?
    set -e
    if [ "${ps_rc}" -ne 0 ]; then
      if grep -qi "failed to connect to the docker API" "${ps_error_file}"; then
        echo "[error] docker daemon is unavailable while checking service ${service}" >&2
        cat "${ps_error_file}" >&2
        return 1
      fi
      sleep 2
      elapsed=$((elapsed + 2))
      continue
    fi
    if [ -z "${container_ids}" ]; then
      sleep 2
      elapsed=$((elapsed + 2))
      continue
    fi
    local inspect_json
    set +e
    inspect_json="$(docker inspect ${container_ids} 2>&1)"
    local inspect_rc=$?
    set -e
    if [ "${inspect_rc}" -ne 0 ]; then
      sleep 2
      elapsed=$((elapsed + 2))
      continue
    fi
    local readiness_output
    local readiness_args=()
    local completed_service
    for completed_service in "${READINESS_ALLOWED_COMPLETED_SERVICES[@]}"; do
      readiness_args+=(--allow-completed-service "${completed_service}")
    done
    set +e
    readiness_output="$(
      printf "%s" "${inspect_json}" \
        | "${PYTHON_BIN}" "${ROOT_DIR}/scripts/check_compose_readiness.py" "${readiness_args[@]}"
    )"
    local readiness_rc=$?
    set -e
    if [ "${readiness_rc}" -eq 0 ]; then
      return 0
    fi
    if [ "${readiness_rc}" -eq 2 ]; then
      printf "%s\n" "${readiness_output}" >&2
      return 1
    fi
    # A transiently unhealthy dependency can make the first ``compose up
    # --wait`` return before Compose ever starts a dependent container. Once
    # the dependency recovers, re-issuing detached up starts only that deferred
    # work; the positive inspect gate below still decides readiness.
    if printf "%s\n" "${readiness_output}" | grep -q "status=created"; then
      compose_service "${service}" up -d --no-build >/dev/null 2>&1 || true
    fi
    printf "%s\n" "${readiness_output}" >&2
    sleep 2
    elapsed=$((elapsed + 2))
  done
  echo "[error] compose health gate failed for ${service}" >&2
  compose_service "${service}" ps >&2 || true
  return 1
}

wait_minio_seed() {
  local seed_id
  seed_id="$(compose_service minio ps --all -q minio-seed)"
  if [ -z "${seed_id}" ]; then
    echo "[error] MinIO seed container was not created" >&2
    return 1
  fi
  local elapsed=0
  local state
  while [ "${elapsed}" -lt 180 ]; do
    state="$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "${seed_id}")" || return 1
    case "${state}" in
      "exited 0") return 0 ;;
      "exited "*|"dead "*)
        echo "[error] MinIO seed failed: ${state}" >&2
        docker logs --tail 80 "${seed_id}" >&2 || true
        return 1
        ;;
    esac
    sleep 2
    elapsed=$((elapsed + 2))
  done
  echo "[error] MinIO seed did not finish within 180 seconds" >&2
  docker logs --tail 80 "${seed_id}" >&2 || true
  return 1
}

wait_completed_seed() {
  local service="$1"
  local seed_service="$2"
  local timeout="$3"
  local seed_id
  seed_id="$(compose_service "${service}" ps --all -q "${seed_service}")"
  if [ -z "${seed_id}" ]; then
    echo "[error] ${service} seed ${seed_service} was not created" >&2
    return 1
  fi
  local elapsed=0
  local state
  while [ "${elapsed}" -lt "${timeout}" ]; do
    state="$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "${seed_id}")" || return 1
    case "${state}" in
      "exited 0") return 0 ;;
      "exited "*|"dead "*)
        echo "[error] ${service} seed ${seed_service} failed: ${state}" >&2
        docker logs --tail 80 "${seed_id}" >&2 || true
        return 1
        ;;
    esac
    sleep 2
    elapsed=$((elapsed + 2))
  done
  echo "[error] ${service} seed ${seed_service} did not finish within ${timeout} seconds" >&2
  docker logs --tail 80 "${seed_id}" >&2 || true
  return 1
}

start_service() {
  local service="$1"
  local timeout
  timeout="$("${PYTHON_BIN}" "${ROOT_DIR}/scripts/qa_service_policy.py" "${service}")" || return 1
  CURRENT_SERVICE="${service}"
  snapshot_service_images "${service}" || return 1
  if [ "${service}" = "valkey" ]; then
    "${PYTHON_BIN}" "${LAB_DIR}/services/valkey/prepare.py" || return 1
  fi
  if [ "${service}" = "minio" ]; then
    "${PYTHON_BIN}" "${ROOT_DIR}/scripts/prepare_minio_qa_image.py" || return 1
  fi
  echo
  echo "== service:${service} up =="
  local started_at="${SECONDS}"
  set +e
  if [ "${service}" = "registry" ]; then
    # Nexus can take most of the wait budget to become healthy before Compose
    # starts nexus-seed. Let the positive health gate own the remaining budget.
    compose_service "${service}" up -d --build
  else
    compose_service "${service}" up -d --build --wait --wait-timeout "${timeout}"
  fi
  local compose_rc=$?
  set -e
  if [ "${compose_rc}" -ne 0 ]; then
    echo "[warn] compose up for ${service} returned ${compose_rc}; continuing with health gate" >&2
  fi
  local remaining=$((timeout - (SECONDS - started_at)))
  if [ "${service}" = "registry" ] && [ "${remaining}" -lt 120 ]; then
    # Compose starts the seed only after Nexus becomes healthy. It needs its
    # own short completion window even when Nexus used the startup budget.
    remaining=120
  elif [ "${remaining}" -lt 1 ]; then
    remaining=1
  fi
  if ! wait_healthy_service "${service}" "${remaining}"; then
    compose_service "${service}" logs --tail 80 >&2 || true
    return 1
  fi
  if [ "${service}" = "minio" ]; then
    wait_minio_seed || return 1
  fi
  if [ "${service}" = "clickhouse" ]; then
    wait_completed_seed clickhouse clickhouse-open-seed 180 || return 1
    wait_completed_seed clickhouse clickhouse-auth-seed 180 || return 1
  fi
  if [ "${service}" = "gitlab" ]; then
    "${PYTHON_BIN}" scripts/bootstrap_gitlab_lab.py "${OUT_DIR}/gitlab-seed" \
      --compose "${LAB_DIR}/services/gitlab/docker-compose.yml" || return 1
  elif [ "${service}" = "registry-harbor" ]; then
    "${PYTHON_BIN}" scripts/seed_real_vendors.py harbor http://127.0.0.1:18280 "${OUT_DIR}/harbor-seed" || return 1
  fi
}

stop_service() {
  local service="$1"
  local rc=0
  echo "== service:${service} down =="
  if [ "${REDPOSTURE_QA_CLEAN_IMAGES:-0}" = "1" ]; then
    compose_service "${service}" down --volumes || rc=$?
    cleanup_service_images "${service}" || rc=$?
  else
    compose_service "${service}" down || rc=$?
  fi
  if [ "${CURRENT_SERVICE}" = "${service}" ] && [ "$rc" -eq 0 ]; then
    CURRENT_SERVICE=""
  fi
  return "$rc"
}

run_case() {
  local module="$1"
  local label="$2"
  local expected_exit="$3"
  shift 3
  if [ "${module}" = "gitlab" ]; then
    # Rails on a cold emulated image can need longer than lightweight APIs.
    set -- "$@" --timeout 15
  fi

  local json_path="${OUT_DIR}/json/${label}.json"
  local log_path="${OUT_DIR}/logs/${label}.log"
  local output_args=(--format json --output "${json_path}")
  if [ "${REDPOSTURE_REVIEW_CAPTURE_TXT:-0}" = "1" ]; then
    json_path="${OUT_DIR}/logs/${label}.txt"
    output_args=(--no-color --output "${json_path}")
  fi
  echo "== ${label} =="
  printf '%q ' "${PYTHON_BIN}" "${ROOT_DIR}/redposture.py" "$@" "${output_args[@]}" > "${OUT_DIR}/logs/${label}.command.txt"
  set +e
  "${PYTHON_BIN}" "${ROOT_DIR}/redposture.py" "$@" "${output_args[@]}" >"${log_path}" 2>&1
  local rc=$?
  set -e

  printf "%s\t%s\t%s\t%s\t%s\t%s\n" \
    "${module}" "${label}" "${expected_exit}" "${rc}" "${json_path}" "${log_path}" >> "${STATUS_FILE}"
  if [ "${rc}" -ne "${expected_exit}" ]; then
    echo "[error] ${label} exit mismatch: expected=${expected_exit} actual=${rc}" >&2
    echo "[error] log: ${log_path}" >&2
    # Finish the matrix so one run exposes every mismatch; postrun validates
    # the complete status file after all services have been stopped.
    return 0
  fi
  if [ "${rc}" -ne 0 ]; then
    echo "[warn] ${label} expected failure matched (rc=${rc})" >&2
  fi
}

run_text_case() {
  local module="$1"
  local label="$2"
  local expected_exit="$3"
  shift 3

  local text_path="${OUT_DIR}/logs/${label}.txt"
  local log_path="${OUT_DIR}/logs/${label}.log"
  echo "== ${label} =="
  printf '%q ' "${PYTHON_BIN}" "${ROOT_DIR}/redposture.py" "$@" --output "${text_path}" > "${OUT_DIR}/logs/${label}.command.txt"
  set +e
  "${PYTHON_BIN}" "${ROOT_DIR}/redposture.py" "$@" --output "${text_path}" >"${log_path}" 2>&1
  local rc=$?
  set -e

  printf "%s\t%s\t%s\t%s\t%s\t%s\n" \
    "${module}" "${label}" "${expected_exit}" "${rc}" "-" "${log_path}" >> "${STATUS_FILE}"
  if [ "${rc}" -ne "${expected_exit}" ]; then
    echo "[error] ${label} exit mismatch: expected=${expected_exit} actual=${rc}" >&2
    echo "[error] log: ${log_path}" >&2
    return 0
  fi
}

run_raw_case() {
  local module="$1"
  local label="$2"
  local expected_exit="$3"
  shift 3

  local log_path="${OUT_DIR}/logs/${label}.log"
  echo "== ${label} =="
  printf '%q ' "${PYTHON_BIN}" "${ROOT_DIR}/redposture.py" "$@" > "${OUT_DIR}/logs/${label}.command.txt"
  set +e
  "${PYTHON_BIN}" "${ROOT_DIR}/redposture.py" "$@" >"${log_path}" 2>&1
  local rc=$?
  set -e

  printf "%s\t%s\t%s\t%s\t%s\t%s\n" \
    "${module}" "${label}" "${expected_exit}" "${rc}" "-" "${log_path}" >> "${STATUS_FILE}"
  if [ "${rc}" -ne "${expected_exit}" ]; then
    echo "[error] ${label} exit mismatch: expected=${expected_exit} actual=${rc}" >&2
    echo "[error] log: ${log_path}" >&2
    return 0
  fi
  if [ "${rc}" -ne 0 ]; then
    echo "[warn] ${label} expected failure matched (rc=${rc})" >&2
  fi
}

run_negative_cli_cases() {
  run_raw_case jenkins fuzz_jenkins_missing_targets 2 jenkins -ot excluded.invalid --discover --discover-time 10
  run_raw_case exporters fuzz_exporters_collect_missing_targets 2 exporters collect -p 9100 -ot excluded.invalid
  run_raw_case exporters fuzz_exporters_collect_invalid_ports 2 exporters collect -t 127.0.0.1 -p bad
  run_raw_case exporters fuzz_exporters_collect_zero_timeout 2 exporters collect -t 127.0.0.1 --timeout 0
  run_raw_case exporters fuzz_exporters_collect_zero_max_inflight 2 exporters collect -t 127.0.0.1 -ot excluded.invalid --max-inflight 0 --tls-ca /tmp/redposture-missing-ca.pem --tls-cert /tmp/redposture-missing-cert.pem --tls-key /tmp/redposture-missing-key.pem
  run_raw_case exporters fuzz_exporters_trigger_missing_callback 2 exporters trigger -t 127.0.0.1 -ot excluded.invalid --no-with-listen
  run_raw_case exporters fuzz_exporters_trigger_bad_callback_ip 2 exporters trigger -t 127.0.0.1 --callback-ip 999.999.999.999 --no-with-listen
  run_raw_case exporters fuzz_exporters_trigger_check_without_listen 2 exporters trigger -t 127.0.0.1 --callback-ip 127.0.0.1 --no-with-listen -check
  run_raw_case exporters fuzz_exporters_trigger_json_listen_without_output 2 exporters trigger -t 127.0.0.1 --callback-ip 127.0.0.1 --format json
  run_raw_case exporters fuzz_exporters_trigger_negative_listen_seconds 2 exporters trigger -t 127.0.0.1 --callback-ip 127.0.0.1 --listen-seconds -1

  run_raw_case docker-registry fuzz_registry_missing_targets 2 docker-registry -ot excluded.invalid --images
  run_raw_case harbor fuzz_harbor_missing_targets 2 harbor -ot excluded.invalid --images
  run_raw_case nexus fuzz_nexus_missing_targets 2 nexus -ot excluded.invalid --assets
  run_raw_case grafana fuzz_grafana_missing_targets 2 grafana -ot excluded.invalid --defcreds
  run_raw_case gitlab fuzz_gitlab_missing_targets 2 gitlab -ot excluded.invalid
  run_raw_case consul fuzz_consul_missing_targets 2 consul -ot excluded.invalid --keys --tls --tls-cert /nonexistent/consul-client.crt --tls-key /nonexistent/consul-client.key
  run_raw_case kubeapi fuzz_kubeapi_missing_targets 2 kubeapi -ot excluded.invalid --namespaces
  run_raw_case postgres fuzz_postgres_missing_targets 2 postgres -ot excluded.invalid --show-databases --pgadmin-server-password qa-only --sslmode verify-full --ssl-ca /nonexistent/postgres-ca.crt --ssl-cert /nonexistent/postgres-client.crt --ssl-key /nonexistent/postgres-client.key --ssl-server-name postgres.internal
  run_raw_case mongodb fuzz_mongodb_missing_targets 2 mongodb -ot excluded.invalid --show-databases --tls --tls-ca /nonexistent/mongodb-ca.crt --tls-cert-key /nonexistent/mongodb-client.pem
  run_raw_case oracle fuzz_oracle_missing_targets 2 oracle -ot excluded.invalid --service FREEPDB1
  run_raw_case docker fuzz_docker_missing_targets 2 docker -ot excluded.invalid --containers
  run_raw_case portainer fuzz_portainer_defcreds_missing_targets 2 portainer -ot excluded.invalid --defcreds --show-containers
  run_raw_case airflow fuzz_airflow_missing_targets 2 airflow -ot excluded.invalid --show-dags --dump --dag qa --key qa --connection qa
  run_raw_case clickhouse fuzz_clickhouse_missing_targets 2 clickhouse -ot excluded.invalid --show-databases --tls --tls-ca /nonexistent/clickhouse-ca.crt --tls-cert /nonexistent/clickhouse-client.crt --tls-key /nonexistent/clickhouse-client.key --tls-server-name clickhouse.internal
  run_raw_case redis fuzz_redis_missing_targets 2 redis -ot excluded.invalid --show-keys --tls --tls-ca /nonexistent/redis-ca.crt --tls-cert /nonexistent/redis-client.crt --tls-key /nonexistent/redis-client.key
  run_raw_case etcd fuzz_etcd_missing_targets 2 etcd -ot excluded.invalid --show-keys
  run_raw_case qdrant fuzz_qdrant_missing_targets 2 qdrant -ot excluded.invalid --collections
  run_raw_case elastic fuzz_elastic_missing_targets 2 elastic -ot excluded.invalid --endpoints
  run_raw_case grpc fuzz_grpc_missing_targets 2 grpc -ot excluded.invalid --tls --tls-server-name grpc.internal --tls-ca /nonexistent/grpc-ca.crt --tls-cert /nonexistent/grpc-client.crt --tls-key /nonexistent/grpc-client.key
  run_raw_case kafka fuzz_kafka_missing_targets 2 kafka -ot excluded.invalid --show-topics --tls --tls-ca /nonexistent/kafka-ca.crt --tls-cert /nonexistent/kafka-client.crt --tls-key /nonexistent/kafka-client.key
  run_raw_case zookeeper fuzz_zookeeper_missing_targets 2 zookeeper -ot excluded.invalid --show-znodes
  run_raw_case proxmox fuzz_proxmox_missing_targets 2 proxmox -ot excluded.invalid --pveapitoken "monitor@pve!audit=token" --grant-role Auditor --grant-path / --no-grant-propagate

  run_raw_case docker-registry fuzz_registry_username_without_password 2 docker-registry -t 127.0.0.1 -u admin --images
  run_raw_case docker-registry fuzz_registry_token_basic_conflict 2 docker-registry -t 127.0.0.1 --token token -u admin -p admin --images
  run_raw_case docker-registry fuzz_registry_tag_without_repository 2 docker-registry -t 127.0.0.1 --show-tags --tag latest
  run_raw_case docker-registry fuzz_registry_metadata_without_tag 2 docker-registry -t 127.0.0.1 --repository redposture/demo-api --metadata
  run_raw_case docker-registry fuzz_registry_download_without_image 2 docker-registry -t 127.0.0.1 --download
  run_raw_case harbor fuzz_harbor_option_surface 2 harbor -t "http://[invalid:url" --debug --port 80 --ports 80 --token invalid --repository sample/app --show-tags --tag latest --metadata --inspect --image sample/app:latest --download --download-dir "${OUT_DIR}/harbor_downloads"
  run_raw_case nexus fuzz_nexus_option_surface 2 nexus -t "http://[invalid:url" --debug --ports 8081 -u admin -p invalid --token invalid --images --repository sample/app --show-tags --tag latest --metadata --inspect --image sample/app:latest --download --download-dir "${OUT_DIR}/nexus_downloads"
  run_raw_case gitlab fuzz_gitlab_oci_option_surface 2 gitlab -t "http://[invalid:url" --defcreds --repository sample/app --show-tags --tag latest --metadata --inspect --image sample/app:latest --download --download-dir "${OUT_DIR}/gitlab_downloads"

  run_raw_case grafana fuzz_grafana_username_without_password 2 grafana -t 127.0.0.1 -u admin --show-datasource
  run_raw_case kubeapi fuzz_kubeapi_username_without_password 2 kubeapi -t 127.0.0.1 -u audit --namespaces
  run_raw_case elastic fuzz_elastic_username_without_password 2 elastic -t 127.0.0.1 -u elastic --endpoints
  run_raw_case grpc fuzz_grpc_username_without_password 2 grpc -t 127.0.0.1 -u grpcuser
  run_raw_case kafka fuzz_kafka_username_without_password 2 kafka -t 127.0.0.1 -u metrics --show-topics --plaintext
  run_raw_case zookeeper fuzz_zookeeper_username_without_password 2 zookeeper -t 127.0.0.1 -u zkuser --show-znodes
  run_raw_case proxmox fuzz_proxmox_username_without_password 2 proxmox -t 127.0.0.1 -u root@pam --nodes
  run_raw_case redis fuzz_redis_username_without_password 2 redis -t 127.0.0.1 -u redis --show-keys

  run_raw_case consul fuzz_consul_username_without_password 2 consul -t 127.0.0.1 -u matrix --keys --plaintext --tls-ca /nonexistent/consul-ca.crt
  run_raw_case consul fuzz_consul_key_without_dump 2 consul -t 127.0.0.1 --key redposture/kafka/sasl_password
  run_raw_case consul fuzz_consul_service_without_dump 2 consul -t 127.0.0.1 --service svc-redposture-api
  run_raw_case consul fuzz_consul_agent_without_dump 2 consul -t 127.0.0.1 --agent redposture-lab-consul
  run_raw_case consul fuzz_consul_node_without_dump 2 consul -t 127.0.0.1 --node redposture-lab-consul
  run_raw_case consul fuzz_consul_ssrf_port_without_target 2 consul -t 127.0.0.1 --ssrf-port 19100
  run_raw_case consul fuzz_consul_delete_without_revshell 2 consul -t 127.0.0.1 --delete
  run_raw_case consul fuzz_consul_listen_without_revshell 2 consul -t 127.0.0.1 --listen
  run_raw_case consul fuzz_consul_revshell_missing_lhost 2 consul -t 127.0.0.1 --revshell
  run_raw_case consul fuzz_consul_revshell_bad_lhost 2 consul -t 127.0.0.1 --revshell --lhost "http://bad" --lport 4444
  run_raw_case consul fuzz_consul_revshell_listen_missing_lport 2 consul -t 127.0.0.1 --revshell --listen --lhost 127.0.0.1

  run_raw_case qdrant fuzz_qdrant_listen_without_ssrf_target 2 qdrant -t 127.0.0.1 --collection demo_vectors --listen
  run_raw_case qdrant fuzz_qdrant_ssrf_without_collection 2 qdrant -t 127.0.0.1 --ssrf-target http://127.0.0.1:19115/probe
  run_raw_case qdrant fuzz_qdrant_bad_ssrf_port 2 qdrant -t 127.0.0.1 --collection demo_vectors --ssrf-target 127.0.0.1 --ssrf-port bad

  run_raw_case postgres fuzz_postgres_username_without_password 2 postgres -t 127.0.0.1 -u postgres --show-databases
  run_raw_case postgres fuzz_postgres_show_columns_without_table 2 postgres -t 127.0.0.1 --show-columns
  run_raw_case postgres fuzz_postgres_column_without_table 2 postgres -t 127.0.0.1 --column username
  run_raw_case postgres fuzz_postgres_execute_sql_conflict 2 postgres -t 127.0.0.1 --execute id --sql-cmd "select 1"
  run_raw_case postgres fuzz_postgres_execute_os_read_conflict 2 postgres -t 127.0.0.1 --execute id --os-read /etc/hostname
  run_raw_case postgres fuzz_postgres_os_shell_sql_shell_conflict 2 postgres -t 127.0.0.1 --os-shell --sql-shell

  run_raw_case mongodb fuzz_mongodb_username_without_password 2 mongodb -t 127.0.0.1 -u root --show-databases
  run_raw_case mongodb fuzz_mongodb_invalid_query_json 2 mongodb -t 127.0.0.1 --collection demo_accounts --query "{bad"
  run_raw_case mongodb fuzz_mongodb_query_without_collection 2 mongodb -t 127.0.0.1 --query '{"role":"admin"}'
  run_raw_case mongodb fuzz_mongodb_document_without_collection 2 mongodb -t 127.0.0.1 --document 1
  run_raw_case mongodb fuzz_mongodb_document_query_conflict 2 mongodb -t 127.0.0.1 --collection demo_accounts --document 1 --query '{"role":"admin"}'
  run_raw_case mongodb fuzz_mongodb_invalid_projection_json 2 mongodb -t 127.0.0.1 --collection demo_accounts --projection "{bad"
  run_raw_case mongodb fuzz_mongodb_invalid_nosql_cmd_json 2 mongodb -t 127.0.0.1 --nosql-cmd "{bad"
  run_raw_case mongodb fuzz_mongodb_nosql_cmd_shell_conflict 2 mongodb -t 127.0.0.1 --nosql-cmd '{"dbStats":1}' --nosql-shell

  run_raw_case oracle fuzz_oracle_username_without_password 2 oracle -t 127.0.0.1 --service FREEPDB1 -u redposture
  run_raw_case oracle fuzz_oracle_service_sid_conflict 2 oracle -t 127.0.0.1 --service FREEPDB1 --sid FREE
  run_raw_case oracle fuzz_oracle_non_select_query 2 oracle -t 127.0.0.1 --service FREEPDB1 --query "delete from accounts"
  run_raw_case oracle fuzz_oracle_os_write_bad_syntax 2 oracle -t 127.0.0.1 --service FREEPDB1 --os-write /tmp/file
  run_raw_case oracle fuzz_oracle_download_bad_syntax 2 oracle -t 127.0.0.1 --service FREEPDB1 --download redposture_wallet_hint.txt

  run_raw_case docker fuzz_docker_container_without_exec 2 docker -t 127.0.0.1 --container redposture-web
  run_raw_case docker fuzz_docker_exec_without_container 2 docker -t 127.0.0.1 --exec-cmd id
  run_raw_case docker fuzz_docker_tls_cert_without_key 2 docker -t 127.0.0.1 --tls-cert cert.pem
  run_raw_case docker fuzz_docker_tls_key_without_cert 2 docker -t 127.0.0.1 --tls-key key.pem

  run_raw_case clickhouse fuzz_clickhouse_username_without_password 2 clickhouse -t 127.0.0.1 -u default --show-databases
  run_raw_case clickhouse fuzz_clickhouse_show_columns_without_table 2 clickhouse -t 127.0.0.1 --show-columns
  run_raw_case clickhouse fuzz_clickhouse_column_without_table 2 clickhouse -t 127.0.0.1 --column owner
  run_raw_case clickhouse fuzz_clickhouse_execute_sql_conflict 2 clickhouse -t 127.0.0.1 --execute id --sql-cmd "select 1"
  run_raw_case clickhouse fuzz_clickhouse_os_shell_sql_shell_conflict 2 clickhouse -t 127.0.0.1 --os-shell --sql-shell
  run_raw_case clickhouse fuzz_clickhouse_os_shell_execute_conflict 2 clickhouse -t 127.0.0.1 --os-shell --execute id

  run_raw_case zookeeper fuzz_zookeeper_zero_max_znodes 2 zookeeper -t 127.0.0.1 --max-znodes 0
  run_raw_case zookeeper fuzz_zookeeper_zero_enum_workers 2 zookeeper -t 127.0.0.1 --enum-workers 0
  run_raw_case zookeeper fuzz_zookeeper_incomplete_mtls 2 zookeeper -t 127.0.0.1 --tls-cert client.pem
  run_raw_case zookeeper fuzz_zookeeper_incomplete_mtls_key 2 zookeeper -t 127.0.0.1 --tls-key client.key
}

run_exporters_cases() {
  run_case exporters exporters_collect 0 exporters collect -t 127.0.0.1 -p "${EXPORTER_PORTS}" --deep --save-responses-dir "${OUT_DIR}/collect_raw"
  run_case exporters exporters_trigger 0 exporters trigger -t 127.0.0.1 --callback-dns host.docker.internal -p "19121,19308" --listen-seconds 8 \
    --postgres-port 15432 --redis-port 16379 --proxmox-port 28006 --blackbox-port 29115 \
    --mysql-port 13306 --json-port 17979 --elastic-port 19200 --snmp-port 1161 --ipmi-port 16230
  run_case exporters exporters_collect_url_http 0 exporters collect -t "http://127.0.0.1:19100/debug/vars" --exporters node --save-responses-dir "${OUT_DIR}/collect_raw_url"
  run_case exporters exporters_collect_url_https_transport_fail 1 exporters collect -t "https://127.0.0.1:19100/debug/vars"
  run_case exporters exporters_trigger_url_http 0 exporters trigger -t "http://127.0.0.1:19121/scrape?target=redis://127.0.0.1:6379" --callback-dns host.docker.internal --no-with-listen
  run_case exporters exporters_trigger_url_https_transport_mismatch 0 exporters trigger -t "https://127.0.0.1:19121/scrape" --callback-dns host.docker.internal --no-with-listen
  run_text_case exporters exporters_debug_smoke 0 exporters collect -t 127.0.0.1 -p "19100,19121" --debug
  if is_extended_matrix; then
    local collect_checkpoint="${OUT_DIR}/exporters_collect_extended.checkpoint"
    run_case exporters exporters_collect_extended_controls 0 exporters collect -t 127.0.0.1 -p "19100,19121" --exporters node,blackbox --timeout 2 -w 4 -r 1 --deep --no-adaptive-collect --max-inflight 4 --pprof-seconds 1 --trace-seconds 1 --checkpoint-file "${collect_checkpoint}" --save-responses-dir "${OUT_DIR}/collect_extended"
    run_case exporters exporters_collect_resume_checkpoint 0 exporters collect -t 127.0.0.1 -p "19100,19121" --exporters node --resume --checkpoint-file "${collect_checkpoint}" --save-responses-dir "${OUT_DIR}/collect_extended_resume"
    run_text_case exporters exporters_collect_debug_smoke 0 exporters collect -t 127.0.0.1 -p "19100" --exporters node --debug
    run_case exporters exporters_trigger_extended_controls 0 exporters trigger -t 127.0.0.1 --callback-dns host.docker.internal -p "19187" --exporters postgres --services postgres --postgres-port 15432 --postgres-auth-module userpass --no-postgres-tls --listen-seconds 2
    run_text_case exporters exporters_trigger_mysql_hashcat 0 exporters trigger -t http://127.0.0.1:19104 -e mysql --callback-dns host.docker.internal --mysql-auth-module client --mysql-port 13306 --listen-seconds 1 --export-hashcat "${OUT_DIR}/mysql.hashes"
    "${PYTHON_BIN}" - "${OUT_DIR}/mysql.hashes" <<'PY_MYSQL_HASHCAT'
import pathlib
import re
import sys

from redposture_core.mysql_native_hash import mysql_native_scramble

path = pathlib.Path(sys.argv[1])
lines = path.read_text(encoding="ascii").splitlines()
assert lines and len(lines) == len(set(lines)), "missing or duplicate MySQL hashes"
assert path.stat().st_mode & 0o777 == 0o600
for line in lines:
    assert re.fullmatch(r"\$mysqlna\$[0-9a-f]{40}\*[0-9a-f]{40}", line), line
    salt, response = line.removeprefix("$mysqlna$").split("*")
    assert mysql_native_scramble("MysqlExporter2026!", bytes.fromhex(salt)).hex() == response
print(f"MySQL hashcat export verified: {len(lines)} hash(es)")
PY_MYSQL_HASHCAT
    run_case exporters exporters_trigger_without_listener 1 exporters trigger -t 127.0.0.1 --callback-ip 192.0.2.1 -p "19187" --no-with-listen --exporters postgres --services postgres --postgres-auth-module userpass --no-postgres-tls
    run_text_case exporters exporters_trigger_debug_smoke 0 exporters trigger -t 127.0.0.1 --callback-dns host.docker.internal -p "19121" --no-with-listen --exporters blackbox --debug
  fi
}

run_registry_cases() {
  run_case docker-registry registry_open 0 docker-registry -t 127.0.0.1 --port 15000 --images
  run_case docker-registry registry_auth 0 docker-registry -t 127.0.0.1 --port 15001 -u admin -p admin --images
  run_case docker-registry registry_weak_pairs 0 docker-registry -t 127.0.0.1 --port 15001 --defcreds
  run_case nexus registry_nexus 0 nexus -t 127.0.0.1 --port 15004 --show-repositories --assets --asset /artifacts/sbom/redposture-api-2.6.0.spdx.json
  run_case nexus registry_nexus_weak_pairs 0 nexus -t 127.0.0.1 --port 15004 --defcreds
  run_case docker-registry registry_url_http 0 docker-registry -t "http://127.0.0.1:15000/v2/_catalog?n=1000" --images
  run_case docker-registry registry_url_https_transport_fallback 0 docker-registry -t "https://127.0.0.1:15000/v2/_catalog" --images
  run_case docker-registry registry_multi_instance_urls 0 docker-registry -t "http://127.0.0.1:15000/v2/_catalog,http://127.0.0.1:15010/v2/_catalog,http://127.0.0.1:15011/v2/_catalog,http://127.0.0.1:15012/v2/_catalog,http://127.0.0.1:15013/v2/_catalog" --images
  run_text_case docker-registry registry_debug_smoke 0 docker-registry -t 127.0.0.1 --port 15000 --images --debug
  if is_extended_matrix; then
    run_case docker-registry registry_extended_discover_budget 0 docker-registry -t 127.0.0.1 --port 15000 --image redposture/demo-api:latest --discover --discover-time 10
    run_case nexus nexus_extended_discover_budget 0 nexus -t 127.0.0.1 --port 15004 -u admin -p 'NexusAdmin!2026' --repository raw-security --asset artifacts/sbom/redposture-api-2.6.0.spdx.json --discover --discover-time 10
    run_case docker-registry registry_extended_tags_metadata 0 docker-registry -t 127.0.0.1 --port 15000 --repository redposture/demo-api --show-tags --tag latest --metadata --inspect --image redposture/demo-api:latest --download --download-dir "${OUT_DIR}/registry_downloads"
    run_case docker-registry registry_extended_ports_flag 0 docker-registry -t 127.0.0.1 --ports 15000 --images
    run_case docker-registry fuzz_registry_malformed_target 2 docker-registry -t "http://[invalid:url" --images
    run_case docker-registry fuzz_registry_invalid_port 2 docker-registry -t 127.0.0.1 --port -1 --images
  fi
}

run_registry_harbor_cases() {
  run_case harbor registry_harbor 0 harbor -t http://127.0.0.1:18280 --timeout 15 --images -u admin -p Harbor12345
  run_case harbor registry_harbor_weak_pairs 0 harbor -t http://127.0.0.1:18280 --timeout 15 --defcreds
  if is_extended_matrix; then
    run_case harbor harbor_extended_discover_budget 0 harbor -t http://127.0.0.1:18280 --timeout 15 -u admin -p Harbor12345 --image core/control-plane:latest --discover --discover-time 10
  fi
}

run_valkey_cases() {
  "${PYTHON_BIN}" scripts/verify_valkey_lab.py "${OUT_DIR}" --project "${COMPOSE_PROJECT_NAME}"
}

run_grafana_cases() {
  run_case grafana grafana_default 0 grafana -t 127.0.0.1 --port 3000 -u admin -p admin --show-datasources
  run_case grafana grafana_discover 0 grafana -t 127.0.0.1:3000 -u admin -p admin --discover --discover-time 30 -f json -o "${OUT_DIR}/json/grafana-discover.json"
  run_case grafana grafana_apitoken 0 grafana -t 127.0.0.1 --port 3000 --apitoken glsa-fake-token-2026 --show-datasources
  run_case grafana grafana_url_http 0 grafana -t "http://127.0.0.1:3000/login?next=%2F" -u admin -p admin --show-datasources
  run_case grafana grafana_url_https_transport_fallback 0 grafana -t "https://127.0.0.1:3000/login"
  run_case grafana grafana_ssrf_edge 0 grafana -t 127.0.0.1 --port 3000 -u admin -p admin --ssrf-target "http://grafana-2:3000/api/health" --show-datasources
  run_text_case grafana grafana_debug_smoke 0 grafana -t 127.0.0.1 --port 3000 -u admin -p admin --debug
  if is_extended_matrix; then
    run_case grafana grafana_extended_auth_ssrf_controls 0 grafana -t 127.0.0.1 --port 3000 -u admin -p admin --show-datasource --ssrf-target grafana-2 --ssrf-port 3000 --ssrf-path /api/health
    run_case grafana grafana_extended_ports_flag 0 grafana -t 127.0.0.1 --ports 3000 -u admin -p admin
    run_case grafana fuzz_grafana_invalid_target 2 grafana -t "not://valid" --show-datasource
    run_case grafana fuzz_grafana_huge_port 2 grafana -t 127.0.0.1 --port 99999 --defcreds
  fi
  # Exhaustive --defcreds intentionally continues after a success and may
  # trigger Grafana's brute-force lockout, so keep it last in this service lab.
  run_case grafana grafana_multi_instance_urls 0 grafana -t "http://127.0.0.1:3000/login,http://127.0.0.1:13001/login,http://127.0.0.1:13002/login,http://127.0.0.1:13003/login,http://127.0.0.1:13004/login" --defcreds
}

run_rabbitmq_cases() {
  run_case rabbitmq rabbitmq_default 0 rabbitmq -t localhost --port 15672 --debug --defcreds
  run_case rabbitmq rabbitmq_enum 0 rabbitmq --targets 127.0.0.1 --port 15672 --ports 15672 -u guest -p guest --enum --vhost / --limit 5 --page-size 2 -f json -o "${OUT_DIR}/json/rabbitmq-enum.json" -ot excluded.invalid
  run_case rabbitmq rabbitmq_discover 0 rabbitmq -t 127.0.0.1:15672 -u guest -p guest --vhost / --discover --discover-time 30 -f json -o "${OUT_DIR}/json/rabbitmq-discover.json"
  run_case rabbitmq rabbitmq_rejected 0 rabbitmq -t 127.0.0.1:15672 -u guest -p wrong
  run_case rabbitmq rabbitmq_cluster_tls 0 rabbitmq -t https://localhost:15671 -u ops_admin -p 'Ops-Lab-2026!' --enum --vhost prod/orders
  run_case rabbitmq rabbitmq_observer 0 rabbitmq -t localhost:15672 -u observer -p 'Observe-Lab-2026!' --enum
  run_case rabbitmq rabbitmq_scoped_management 0 rabbitmq -t localhost:15672 -u admin -p admin --enum --vhost staging
  run_case rabbitmq rabbitmq_amqp_only 0 rabbitmq -t localhost:15672 -u orders_api -p 'Publish-Lab-2026!'
  run_case rabbitmq rabbitmq_selected_sections 0 rabbitmq -t localhost:15672 -u guest -p guest --show-vhosts --show-queues --show-exchanges --show-bindings --show-permissions --vhost prod/orders
  run_case rabbitmq rabbitmq_nodes 0 rabbitmq -t localhost:15672 -u guest -p guest --show-nodes
}

run_minio_cases() {
  # Local lab/ is ignored and may still contain an older /dev/urandom seed.
  # Normalize only this known QA negative control before collecting snapshots.
  compose_service minio exec -T minio sh -s < "${ROOT_DIR}/scripts/seed_minio_binary_control.sh" || return 1
  run_case minio minio_default 1 minio -t 127.0.0.1 --debug --defcreds
  run_case minio minio_creds 0 minio --targets 127.0.0.1 --port 19000 --ports 19000,19001 -u minioadmin -p minioadmin --session-token fake-token --probe-write
  run_case minio minio_tls 1 minio -t 127.0.0.1 --port 443 -ot excluded.invalid
  run_case minio minio_enum 0 minio -t 127.0.0.1 --port 19000 -u minioadmin -p minioadmin --show-buckets --show-objects --bucket secrets-corpus --probe-write --discover --discover-time 10
  run_case minio minio_object_dump 0 minio -t 127.0.0.1 --port 19000 -u minioadmin -p minioadmin --object secrets-corpus/app/.env --dump
  mkdir -p "${OUT_DIR}/minio_download"
  (
    cd "${OUT_DIR}/minio_download"
    run_case minio minio_object_download 0 minio -t 127.0.0.1 --port 19000 -u minioadmin -p minioadmin --object secrets-corpus/app/.env --download
  )
}

run_gitlab_cases() {
  run_case gitlab registry_gitlab 0 gitlab -t http://127.0.0.1:15003 --timeout 15 --images -u root -p glpat-redposture-lab-root-2026
  run_case gitlab gitlab_registry_token_rejected 0 gitlab -t http://127.0.0.1:15003 --timeout 15 --registry-token invalid-qa-token
  run_case gitlab gitlab_weak_pairs 0 gitlab -t http://127.0.0.1:18080 --timeout 15 --defcreds
  run_case gitlab gitlab_public 0 gitlab -t 127.0.0.1 --port 18080
  run_case gitlab gitlab_analyst 0 gitlab -t 127.0.0.1 --port 18080 --token glpat-redposture-lab-analyst-2026
  run_case gitlab gitlab_url_override_http 0 gitlab -t "http://127.0.0.1:18080/users/sign_in?ref=matrix" --https
  run_case gitlab gitlab_multi_instance_urls 0 gitlab -t "http://127.0.0.1:18080/users/sign_in,http://127.0.0.1:18081/users/sign_in,http://127.0.0.1:18082/users/sign_in,http://127.0.0.1:18083/users/sign_in,http://127.0.0.1:18084/users/sign_in"
  run_text_case gitlab gitlab_debug_smoke 0 gitlab -t 127.0.0.1 --port 18080 --debug
  if is_extended_matrix; then
    run_case gitlab gitlab_extended_discover_budget 0 gitlab -t http://127.0.0.1:18080 --token glpat-redposture-lab-analyst-2026 --project redposture-lab/public-api --discover --discover-time 10
    run_case gitlab gitlab_extended_token_project_clone 0 gitlab -t 127.0.0.1 --port 18080 --token glpat-redposture-lab-analyst-2026 --project redposture-lab/public-api --clone --clone-dir "${OUT_DIR}/gitlab_clones"
    run_case gitlab gitlab_extended_ports_flag 0 gitlab -t 127.0.0.1 --ports 18080
    run_case gitlab fuzz_gitlab_invalid_port 2 gitlab -t 127.0.0.1 --port 99999
    run_case gitlab fuzz_gitlab_zero_timeout 2 gitlab -t 127.0.0.1 --timeout 0
  fi
  "${PYTHON_BIN}" scripts/verify_gitlab_lab.py "${OUT_DIR}"
}

run_consul_cases() {
  wait_nonempty_file "${LAB_DOCKER_DIR}/consul/output/consul_acl_tokens.env"
  local consul_read_token
  local consul_mgmt_token
  consul_read_token="$(grep '^CONSUL_ACL_READ_TOKEN=' "${LAB_DOCKER_DIR}/consul/output/consul_acl_tokens.env" | cut -d= -f2-)"
  consul_mgmt_token="$(grep '^CONSUL_ACL_MANAGEMENT_TOKEN=' "${LAB_DOCKER_DIR}/consul/output/consul_acl_tokens.env" | cut -d= -f2-)"
  if [ -z "${consul_read_token}" ] || [ -z "${consul_mgmt_token}" ]; then
    echo "[error] consul tokens are empty" >&2
    return 1
  fi
  run_case consul consul_open 0 consul -t 127.0.0.1 --port 8500 --dump --discover
  run_case consul consul_acl_read 0 consul -t 127.0.0.1 --port 18500 --token "${consul_read_token}" --dump
  run_case consul consul_acl_mgmt 0 consul -t 127.0.0.1 --port 18500 --token "${consul_mgmt_token}" --dump
  run_case consul consul_url_hint_http 0 consul -t "http://127.0.0.1:8500/v1/status/leader" --dump
  run_case consul consul_multi_instance_urls 0 consul -t "http://127.0.0.1:8500/v1/status/leader,http://127.0.0.1:8501/v1/status/leader,http://127.0.0.1:8502/v1/status/leader,http://127.0.0.1:8503/v1/status/leader,http://127.0.0.1:8504/v1/status/leader" --dump
  run_text_case consul consul_debug_smoke 0 consul -t 127.0.0.1 --port 8500 --debug
  if is_extended_matrix; then
    run_case consul consul_extended_discover_budget 0 consul -t 127.0.0.1 --port 8500 --dump --discover --discover-time 10
    run_case consul consul_extended_ports_basic_auth 0 consul -t 127.0.0.1 --ports 8500 -u matrix -p "" --keys
    run_case consul consul_extended_inventory_filters 0 consul -t 127.0.0.1 --port 8500 --keys --services --agents --checks --nodes --key redposture/kafka/sasl_password --service redposture-api --agent redposture-lab-consul --node redposture-lab-consul --dump 3
    run_case consul consul_extended_ssrf_probe 0 consul -t 127.0.0.1 --port 8500 --ssrf-target consul --ssrf-port 8500 --ssrf-path /v1/status/leader --checks
    run_case consul fuzz_consul_zero_workers 2 consul -t 127.0.0.1 --workers 0 --keys
    run_case consul fuzz_consul_negative_dump 2 consul -t 127.0.0.1 --port 8500 --keys --dump -1
  fi
}

run_kubeapi_cases() {
  wait_nonempty_file "${LAB_DOCKER_DIR}/kubeapi/output/kubeapi_tokens.env"
  local kube_auditor_token
  local kube_admin_token
  kube_auditor_token="$(grep '^KUBEAPI_AUDITOR_TOKEN=' "${LAB_DOCKER_DIR}/kubeapi/output/kubeapi_tokens.env" | cut -d= -f2-)"
  kube_admin_token="$(grep '^KUBEAPI_ADMIN_TOKEN=' "${LAB_DOCKER_DIR}/kubeapi/output/kubeapi_tokens.env" | cut -d= -f2-)"
  if [ -z "${kube_auditor_token}" ] || [ -z "${kube_admin_token}" ]; then
    echo "[error] kubeapi tokens are empty" >&2
    return 1
  fi
  run_case kubeapi kubeapi_open 0 kubeapi -t 127.0.0.1 --port 26443 --namespaces --pods --discover
  run_case kubeapi kubeapi_default_pairs_without_basic 0 kubeapi -t 127.0.0.1 --port 26443 --defcreds
  run_case kubeapi kubeapi_auditor 0 kubeapi -t 127.0.0.1 --port 16443 --token "${kube_auditor_token}" --namespaces --pods
  run_case kubeapi kubeapi_admin 0 kubeapi -t 127.0.0.1 --port 16443 --token "${kube_admin_token}" --secrets
  run_case kubeapi kubeapi_url_override_https 0 kubeapi -t "https://127.0.0.1:26443/api?from=matrix" --no-https --namespaces
  run_case kubeapi kubeapi_multi_instance_urls 0 kubeapi -t "https://127.0.0.1:26443/version,https://127.0.0.1:26444/version,https://127.0.0.1:26445/version,https://127.0.0.1:26446/version,https://127.0.0.1:26447/version" --namespaces
  run_text_case kubeapi kubeapi_debug_smoke 0 kubeapi -t 127.0.0.1 --port 26443 --debug
  if is_extended_matrix; then
    run_case kubeapi kubeapi_extended_discover_budget 0 kubeapi -t 127.0.0.1 --port 16443 --token "${kube_admin_token}" --namespace redposture-lab --secrets --discover --discover-time 10
    run_case kubeapi kubeapi_extended_ports_flag 0 kubeapi -t 127.0.0.1 --ports 26443 --namespaces
    run_case kubeapi kubeapi_extended_selectors_basic_auth 0 kubeapi -t 127.0.0.1 --port 26443 --namespace default --namespaces --pods --username audit --password ""
    run_case kubeapi fuzz_kubeapi_zero_timeout 2 kubeapi -t 127.0.0.1 --timeout 0
    run_case kubeapi fuzz_kubeapi_huge_port 2 kubeapi -t 127.0.0.1 --port 99999 --namespaces
  fi
}

run_postgres_cases() {
  run_case postgres postgres_default 0 postgres -t 127.0.0.1 --port 5432 -u postgres -p postgres --show-databases --show-tables --dump 20 --discover
  if is_extended_matrix; then
    run_case postgres postgres_extended_discover_budget 0 postgres -t 127.0.0.1 --port 5432 -u postgres -p postgres --database postgres --table redposture.demo_accounts --dump 5 --discover --discover-time 10
    run_case postgres postgres_idempotency 0 postgres -t 127.0.0.1 --port 5432 -u postgres -p postgres --show-databases --show-tables --dump 20 --discover
  fi
  run_case postgres postgres_multi_ports 0 postgres -t 127.0.0.1 -u postgres -p postgres --ports "5432,25432,25433,25434,25435" --show-databases
  run_text_case postgres postgres_debug_smoke 0 postgres -t 127.0.0.1 --port 5432 -u postgres -p postgres --debug
  if is_extended_matrix; then
    run_case postgres postgres_extended_defcreds 0 postgres -t 127.0.0.1 --port 5432 --defcreds --show-databases
    run_case postgres postgres_extended_stop_on_success 0 postgres -t 127.0.0.1 --port 5432 --defcreds --stop-on-success
    run_case postgres postgres_extended_query_privs 0 postgres -t 127.0.0.1 --port 5432 -u postgres -p postgres --database postgres --table redposture.demo_accounts --show-columns 5 --column username,password --rows --dump 5 --sql-cmd "select username, role from redposture.demo_accounts order by id limit 2" --privesc-check
    run_case postgres postgres_extended_execute 0 postgres -t 127.0.0.1 --port 5432 -u postgres -p postgres --execute "id"
    run_case postgres postgres_extended_os_read 0 postgres -t 127.0.0.1 --port 5432 -u postgres -p postgres --os-read /etc/hostname
    # postgres-alt accepts none of the built-in pairs -- exercises the path that
    # surfaces all 9 attempted defaults in the output. Runtime attaches
    # `attempted_credentials`; postgres render produces one `[-] user:pass`
    # line per attempt.
    run_case postgres postgres_extended_defcreds_both_fail 0 postgres -t 127.0.0.1 --port 25439 --defcreds
    # P4-E fuzz: empty credentials must be rejected at parse time.
    run_case postgres fuzz_postgres_empty_credentials 2 postgres -t 127.0.0.1 -u "" -p "" --show-databases
  fi
}

run_mongodb_cases() {
  run_case mongodb mongodb_open 0 mongodb -t 127.0.0.1 --port 27017 --show-databases --show-collections --show-indexes --dump 20 --discover
  run_case mongodb mongodb_auth 0 mongodb -t 127.0.0.1 --port 27018 -u root -p root --show-databases --show-collections --dump 20
  if is_extended_matrix; then
    run_case mongodb mongodb_extended_discover_budget 0 mongodb -t 127.0.0.1 --port 27017 --database redposture --collection demo_accounts --dump 5 --discover --discover-time 10
    run_case mongodb mongodb_idempotency 0 mongodb -t 127.0.0.1 --port 27018 -u root -p root --show-databases --show-collections --dump 20
  fi
  run_case mongodb mongodb_defcreds 0 mongodb -t 127.0.0.1 --port 27018 --defcreds --show-databases --show-collections
  run_case mongodb mongodb_multi_ports 0 mongodb -t 127.0.0.1 --ports "27017,37017,37018,37019,37020" --show-databases
  run_case mongodb mongodb_query_dump 0 mongodb -t 127.0.0.1 --port 27017 --database redposture --collection demo_accounts --query '{"role":"admin"}' --dump 10
  run_text_case mongodb mongodb_debug_smoke 0 mongodb -t 127.0.0.1 --port 27017 --debug
  if is_extended_matrix; then
    run_case mongodb mongodb_extended_document_index_cmd 0 mongodb -t 127.0.0.1 --port 27017 --auth-db admin --database redposture --collection demo_accounts --document 1 --projection '{"username":1,"role":1}' --show-indexes 5 --index username_1 --nosql-cmd '{"dbStats":1}'
    run_case mongodb mongodb_extended_invalid_document_query 2 mongodb -t 127.0.0.1 --port 27017 --database redposture --collection demo_accounts --document 1 --query '{"role":"admin"}'
    # P4-E fuzz: zero timeout must be rejected at parse.
    run_case mongodb fuzz_mongodb_zero_timeout 2 mongodb -t 127.0.0.1 --timeout 0 --show-databases
    run_case mongodb fuzz_mongodb_invalid_workers 2 mongodb -t 127.0.0.1 --workers abc --show-databases
    run_case mongodb fuzz_mongodb_negative_retries 2 mongodb -t 127.0.0.1 --retries -2 --show-databases
  fi
}

run_oracle_cases() {
  run_case oracle oracle_listener 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1
  run_case oracle oracle_sid_service_enum 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service-list FREEPDB1,FREE --sid-list FREE,ORCLCDB
  run_case oracle oracle_auth 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --show-pdbs --show-users --discover
  run_case oracle oracle_defcreds 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 --defcreds --show-users
  local oracle_combo="${OUT_DIR}/oracle_combo.txt"
  printf "bad:bad\nredposture:OracleLab!2026\n" > "${oracle_combo}"
  run_case oracle oracle_combo_file 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 --combo-list "${oracle_combo}" --show-users
  local oracle_users="${OUT_DIR}/oracle_users.txt"
  local oracle_passwords="${OUT_DIR}/oracle_passwords.txt"
  printf "redposture\nlimited\n" > "${oracle_users}"
  printf "wrong\nOracleLab!2026\n" > "${oracle_passwords}"
  run_case oracle oracle_spray 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 --user-list "${oracle_users}" --pass-list "${oracle_passwords}" --spray-passwords
  run_case oracle oracle_multi_ports 0 oracle --timeout 5 -t 127.0.0.1 --ports "1521,31521,31522,31523,31524" --service FREEPDB1 -u redposture -p "OracleLab!2026" --show-pdbs
  run_case oracle oracle_pdb_cdb 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --show-pdbs
  run_case oracle oracle_privesc_check 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --privesc-check
  run_case oracle oracle_privesc_chain 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --privesc-chain
  run_case oracle oracle_nne_check 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --nne-check
  run_case oracle oracle_listener_dump 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 --listener-dump
  run_text_case oracle oracle_listener_protected 0 oracle --timeout 5 -t 127.0.0.1 --port 31525 --listener-dump
  run_case oracle oracle_query_dump 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --schema REDPOSTURE --table ACCOUNTS --show-tables --dump 10 --query "select username, role from accounts fetch first 2 rows only"
  run_case oracle oracle_rce_scheduler 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --exec-cmd "id"
  run_case oracle oracle_external_table_rce 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --exec-cmd "echo ext-rce-ok" --exec-method external-table
  run_case oracle oracle_dbms_cloud_capability 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --exec-cmd "id" --exec-method dbms-cloud
  run_case oracle oracle_privesc_chain_execute 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --privesc-check --privesc-chain
  run_case oracle oracle_file_read 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --os-read redposture_wallet_hint.txt
  run_case oracle oracle_wallet_search 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --wallet-search
  run_case oracle oracle_wallet_extract 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --wallet-search -o "${OUT_DIR}/oracle_wallet_extract.txt"
  run_case oracle oracle_large_file_resume 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --download "redposture_large_file.txt:${OUT_DIR}/oracle_large_file_download.txt"
  run_case oracle oracle_arbitrary_fs 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --os-read /etc/hostname --fs-mode scheduler
  run_case oracle oracle_hashes 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --hashes
  run_case oracle oracle_dblink 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --dblink-check
  run_text_case oracle oracle_debug_smoke 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --debug
  run_case oracle oracle_json_smoke 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --show-pdbs
  if is_extended_matrix; then
    run_case oracle oracle_extended_discover_budget 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --service FREEPDB1 -u redposture -p "OracleLab!2026" --schema REDPOSTURE --table ACCOUNTS --dump 5 --discover --discover-time 10
    run_case oracle oracle_extended_schema_sensitive_protocol 0 oracle --timeout 5 -t 127.0.0.1 --port 1521 --protocol tcp --service FREEPDB1 -u redposture -p "OracleLab!2026" --schema REDPOSTURE --table ACCOUNTS --show-roles --show-privs --show-schemas --show-tables --dump 2 --sensitive-scan
    run_case oracle fuzz_oracle_invalid_port 2 oracle -t 127.0.0.1 --port -1 --service FREEPDB1
    run_case oracle fuzz_oracle_zero_timeout 2 oracle -t 127.0.0.1 --timeout 0 --service FREEPDB1
  fi
}

run_docker_cases() {
  local docker_client_cert="${OUT_DIR}/docker-client-cert.pem"
  local docker_client_key="${OUT_DIR}/docker-client-key.pem"
  local docker_tls_id
  docker_tls_id="$(compose_service docker ps -q docker-tls)"
  docker cp "${docker_tls_id}:/certs/client/cert.pem" "${docker_client_cert}" >/dev/null
  docker cp "${docker_tls_id}:/certs/client/key.pem" "${docker_client_key}" >/dev/null
  run_case docker docker_open 0 docker -t 127.0.0.1 --port 2375 --containers --images --networks --volumes --system
  run_case docker docker_tls_requires_client_certificate 1 docker -t 127.0.0.1 --port 2376 --system
  run_case docker docker_tls 0 docker -t 127.0.0.1 --port 2376 --tls-cert "${docker_client_cert}" --tls-key "${docker_client_key}" --system
  run_case docker docker_multi_ports 0 docker -t 127.0.0.1 --ports "2375,2376,24243,24244,24245" --tls-cert "${docker_client_cert}" --tls-key "${docker_client_key}" --containers
  run_case docker docker_inventory 0 docker -t 127.0.0.1 --port 2375 --containers --images --networks --volumes --system
  run_case docker docker_discover 0 docker -t 127.0.0.1:2375 --discover --discover-time 30 -f json -o "${OUT_DIR}/json/docker-discover.json"
  run_case docker docker_exec 0 docker -t 127.0.0.1 --port 2375 --container redposture-web --exec-cmd "id"
  run_text_case docker docker_debug_smoke 0 docker -t 127.0.0.1 --port 2375 --debug
  if is_extended_matrix; then
    run_case docker docker_extended_tls_files_pairing_error 2 docker -t 127.0.0.1 --port 2376 --tls-cert "${LAB_DIR}/services/proxy-isolated/certs/proxy-cert.pem"
    run_case docker docker_extended_exec_worker 0 docker -t 127.0.0.1 --port 2375 --container redposture-worker --exec-cmd "hostname && whoami"
    run_case docker fuzz_docker_invalid_port 2 docker -t 127.0.0.1 --port abc --containers
    run_case docker fuzz_docker_zero_timeout 2 docker -t 127.0.0.1 --timeout 0 --containers
  fi
}

run_clickhouse_cases() {
  run_case clickhouse clickhouse_native_open 0 clickhouse -t 127.0.0.1 --port 9000 --show-databases --show-tables --dump
  run_case clickhouse clickhouse_http_open 0 clickhouse -t 127.0.0.1 --http --port 8123 --show-databases --show-tables --dump
  run_case clickhouse clickhouse_protocol_auto 0 clickhouse -t 127.0.0.1 --port 9000 --protocol auto --show-databases
  run_case clickhouse clickhouse_native_auth 0 clickhouse -t 127.0.0.1 --port 19000 -u default -p default --show-databases --show-tables --dump
  run_case clickhouse clickhouse_http_auth 0 clickhouse -t 127.0.0.1 --http --port 18123 -u default -p default --show-databases --show-tables --dump
  run_case clickhouse clickhouse_multi_ports 0 clickhouse -t 127.0.0.1 --ports "9000,29001,29002,29003,29004" --show-databases
  run_text_case clickhouse clickhouse_debug_smoke 0 clickhouse -t 127.0.0.1 --port 9000 --debug
  if is_extended_matrix; then
    run_case clickhouse clickhouse_extended_defcreds 0 clickhouse -t 127.0.0.1 --port 9000 --defcreds --show-databases --discover --resume --checkpoint "${OUT_DIR}/clickhouse-discover.checkpoint.json" --discover-time 15 --discover-exclude no_such_database --detectors jwt,private_key,client_secret,stripe_key
    run_case clickhouse clickhouse_extended_query_columns 1 clickhouse -t 127.0.0.1 --port 19000 -u default -p default --database secure --show-databases 5 --show-tables 5 --table secure.secrets_inventory --show-columns 5 --column owner,value_hint --dump 5 --sql-cmd "select secret_name, owner from secure.secrets_inventory limit 2"
    run_case clickhouse clickhouse_extended_execute 0 clickhouse -t 127.0.0.1 --port 19000 -u default -p default --execute "id"
    run_case clickhouse fuzz_clickhouse_negative_timeout 2 clickhouse -t 127.0.0.1 --timeout -1 --show-databases
    run_case clickhouse fuzz_clickhouse_invalid_port 2 clickhouse -t 127.0.0.1 --port -1 --show-databases
  fi
}

run_redis_cases() {
  run_case redis redis_default 0 redis -t 127.0.0.1 --port 6379 -u redis -p redis --show-keys --dump --discover
  if is_extended_matrix; then
    run_case redis redis_extended_discover_budget 0 redis -t 127.0.0.1 --port 6379 -u redis -p redis --key svc:grafana --dump 3 --discover --discover-time 10
    run_case redis redis_idempotency 0 redis -t 127.0.0.1 --port 6379 -u redis -p redis --show-keys --dump --discover
  fi
  run_case redis redis_multi_ports 0 redis -t 127.0.0.1 -u redis -p redis --ports "6379,26380,26381,26382,26383" --show-keys
  run_text_case redis redis_debug_smoke 0 redis -t 127.0.0.1 --port 6379 -u redis -p redis --debug
  if is_extended_matrix; then
    run_case redis redis_extended_key_dump_count 0 redis -t 127.0.0.1 --port 6379 -u redis -p redis --key offlineStocks:city_4949:552400 --show-keys 5 --dump 3 --dump-batch 2 --dump-delay 0
    run_case redis redis_extended_defcreds 0 redis -t 127.0.0.1 --port 6379 --defcreds --show-keys 3
    # Force-paged dump (batch=1 -> one page per key). Exercises the SCAN-cursor streaming
    # loop end-to-end on a seeded keyspace and verifies that all keys still surface.
    run_case redis redis_extended_paged_dump 0 redis -t 127.0.0.1 --port 6379 -u redis -p redis --dump --dump-batch 1 --dump-delay 0
    # P4-C mutate-config: same case with different --show-keys values. Each must produce
    # exactly its N entries (or fewer when keyspace is smaller).
    run_case redis redis_mutate_show_keys_3 0 redis -t 127.0.0.1 --port 6379 -u redis -p redis --show-keys 3
    run_case redis redis_mutate_show_keys_100 0 redis -t 127.0.0.1 --port 6379 -u redis -p redis --show-keys 100
    # P4-E fuzz cases. CLI must reject these with exit=2 without crashing.
    run_case redis fuzz_redis_invalid_port_negative 2 redis -t 127.0.0.1 --port -1 --show-keys
    run_case redis fuzz_redis_invalid_port_huge 2 redis -t 127.0.0.1 --port 99999 --show-keys
    run_case redis fuzz_redis_zero_dump 2 redis -t 127.0.0.1 --dump 0
    run_case redis fuzz_redis_negative_show_keys 2 redis -t 127.0.0.1 --show-keys -1
    run_case redis fuzz_redis_invalid_dump_batch 2 redis -t 127.0.0.1 -u redis -p redis --dump --dump-batch -3
    run_case redis fuzz_redis_negative_dump_delay 2 redis -t 127.0.0.1 -u redis -p redis --dump --dump-delay -1
  fi
}

run_etcd_cases() {
  run_case etcd etcd_open 0 etcd -t 127.0.0.1 --port 2379 --show-keys --dump --discover
  if is_extended_matrix; then
    run_case etcd etcd_extended_discover_budget 0 etcd -t 127.0.0.1 --port 2379 --key /offlineStocks:city_4949:552400 --dump 3 --discover --discover-time 10
    run_case etcd etcd_idempotency 0 etcd -t 127.0.0.1 --port 2379 --show-keys --dump --discover
  fi
  run_case etcd etcd_auth 0 etcd -t 127.0.0.1 --port 22379 --show-keys --dump
  run_case etcd etcd_auth_defcreds 0 etcd -t 127.0.0.1 --port 22379 --defcreds --show-keys
  run_case etcd etcd_auth_user_pass 0 etcd -t 127.0.0.1 --port 22379 -u root -p root --show-keys
  run_case etcd etcd_url_http 0 etcd -t "http://127.0.0.1:2379/v2/keys?recursive=true" --show-keys --dump
  run_case etcd etcd_url_https_transport_fallback 0 etcd -t "https://127.0.0.1:2379/v2/keys?recursive=true" --show-keys
  run_case etcd etcd_multi_instance_urls 0 etcd -t "http://127.0.0.1:2379/v2/keys,http://127.0.0.1:23790/v2/keys,http://127.0.0.1:23791/v2/keys,http://127.0.0.1:23792/v2/keys,http://127.0.0.1:23793/v2/keys" --show-keys
  run_text_case etcd etcd_debug_smoke 0 etcd -t 127.0.0.1 --port 2379 --debug
  if is_extended_matrix; then
    run_case etcd etcd_extended_key_dump_count 0 etcd -t 127.0.0.1 --port 2379 --key /offlineStocks:city_4949:552400 --show-keys 5 --dump 3 --dump-batch 2 --dump-delay 0
    run_case etcd etcd_extended_ports_flag 0 etcd -t 127.0.0.1 --ports 2379 --show-keys 3
    # Force multi-page continuation (batch=2 -> ~6 pages for 11 seeded keys). Exercises
    # the `last_key + \0` continuation cursor and guarantees the full keyspace is dumped.
    run_case etcd etcd_extended_paged_dump 0 etcd -t 127.0.0.1 --port 2379 --dump --dump-batch 2 --dump-delay 0
    # P4-E fuzz: garbage target URL must be rejected at parse.
    run_case etcd fuzz_etcd_garbage_target 2 etcd -t "not_a_real_url://[invalid]"
    run_case etcd fuzz_etcd_invalid_dump_batch 2 etcd -t 127.0.0.1 --port 2379 --dump --dump-batch -2
    run_case etcd fuzz_etcd_negative_show_keys 2 etcd -t 127.0.0.1 --port 2379 --show-keys -1
  fi
}

run_qdrant_cases() {
  run_case qdrant qdrant_default 0 qdrant -t 127.0.0.1 --port 6333 --collections --dump --discover
  run_case qdrant qdrant_url_http 0 qdrant -t "http://127.0.0.1:6333/collections?from=matrix" --collections --dump
  run_case qdrant qdrant_url_https_transport_fallback 0 qdrant -t "https://127.0.0.1:6333/collections" --collections
  run_case qdrant qdrant_multi_instance_urls 0 qdrant -t "http://127.0.0.1:6333/collections,http://127.0.0.1:26333/collections,http://127.0.0.1:26334/collections,http://127.0.0.1:26335/collections,http://127.0.0.1:26336/collections" --collections --dump
  run_text_case qdrant qdrant_debug_smoke 0 qdrant -t 127.0.0.1 --port 6333 --collections --debug
  if is_extended_matrix; then
    run_case qdrant qdrant_extended_discover_budget 0 qdrant -t 127.0.0.1 --port 6333 --collection demo_vectors --dump 3 --discover --discover-time 10
    local snapshot_json
    local snapshot_name
    local snapshot_path
    snapshot_json="$(
      curl -fsS -X POST "http://127.0.0.1:6333/collections/demo_vectors/snapshots?wait=true"
    )" || {
      echo "[error] failed to create Qdrant snapshot for SSRF callback case" >&2
      return 1
    }
    snapshot_name="$(
      printf "%s" "${snapshot_json}" \
        | "${PYTHON_BIN}" -c 'import json,sys; print(str(json.load(sys.stdin).get("result", {}).get("name", "")))'
    )"
    if [ -z "${snapshot_name}" ] || [[ "${snapshot_name}" != *.snapshot ]]; then
      echo "[error] Qdrant snapshot response did not contain a valid snapshot name" >&2
      return 1
    fi
    mkdir -p "${OUT_DIR}/qdrant_ssrf"
    snapshot_path="${OUT_DIR}/qdrant_ssrf/${snapshot_name}"
    if ! curl -fsS \
      "http://127.0.0.1:6333/collections/demo_vectors/snapshots/${snapshot_name}" \
      -o "${snapshot_path}"; then
      echo "[error] failed to download Qdrant snapshot for SSRF callback case" >&2
      return 1
    fi
    run_case qdrant qdrant_extended_collection_dump_count 0 qdrant -t 127.0.0.1 --port 6333 --api-key matrix-key --collection demo_vectors --collections --dump 3
    run_case qdrant qdrant_extended_ports_flag 0 qdrant -t 127.0.0.1 --ports 6333 --collections
    REDPOSTURE_QDRANT_SSRF_RESPONSE_FILE="${snapshot_path}" \
      run_case qdrant qdrant_extended_ssrf_probe 0 qdrant -t 127.0.0.1 --port 6333 --collection demo_vectors --listen --ssrf-target host.docker.internal --ssrf-port 19115 --ssrf-path "/${snapshot_name}"
    run_case qdrant fuzz_qdrant_zero_timeout 2 qdrant -t 127.0.0.1 --timeout 0 --collections
    run_case qdrant fuzz_qdrant_invalid_port 2 qdrant -t 127.0.0.1 --port -1 --collections
  fi
}

run_elastic_cases() {
  run_case elastic elastic_open 0 elastic -t 127.0.0.1 --port 19200 --endpoints --cluster --discover
  run_case elastic elastic_auth 0 elastic -t 127.0.0.1 --port 19201 -u elastic -p changeme --endpoints --cluster --user --discover
  run_case elastic elastic_url_hint_https 0 elastic -t "http://127.0.0.1:19201/" -u elastic -p changeme --endpoints
  run_case elastic elastic_plugins_edge 0 elastic -t 127.0.0.1 --port 19201 -u elastic -p changeme --plugins
  run_case elastic elastic_multi_instance_urls 0 elastic -t "http://127.0.0.1:19200/,http://127.0.0.1:19202/,http://127.0.0.1:19203/,http://127.0.0.1:19204/,http://127.0.0.1:19205/" --endpoints
  run_text_case elastic elastic_debug_smoke 0 elastic -t 127.0.0.1 --port 19200 --debug
  if is_extended_matrix; then
    run_case elastic elastic_discover_budget 0 elastic -t 127.0.0.1 --port 19201 -u elastic -p changeme --discover --discover-time 10
    run_case elastic elastic_extended_ports_defcreds 0 elastic -t 127.0.0.1 --ports 19201 --defcreds --endpoints
    run_case elastic elastic_extended_all_actions 0 elastic -t 127.0.0.1 --port 19201 -u elastic -p changeme --endpoints --cluster --user --plugins --discover
    run_case elastic elastic_extended_apitoken_invalid 0 elastic -t 127.0.0.1 --port 19201 --apitoken invalid-token --endpoints
    run_case elastic fuzz_elastic_negative_retries 2 elastic -t 127.0.0.1 --retries -3 --endpoints
    run_case elastic fuzz_elastic_invalid_port 2 elastic -t 127.0.0.1 --port abc --endpoints
  fi
}

run_opensearch_cases() {
  # Keep detection, anonymous discovery, authenticated actions and least-privilege
  # discovery as separate contracts.  This catches vendor-specific regressions (PIT,
  # security endpoints and HTTPS) that a single all-in-one happy path can hide.
  run_case elastic opensearch_detect 0 elastic -t 127.0.0.1 --port 29200
  run_case elastic opensearch_open 0 elastic -t 127.0.0.1 --port 29200 --endpoints --plugins --cluster --discover
  run_case elastic opensearch_auth 0 elastic -t "https://127.0.0.1:29201/" -u admin -p "R3dPosture-Lab!2026" --endpoints --plugins --cluster --user --discover
  run_case elastic opensearch_observer 0 elastic -t "https://127.0.0.1:29201/" -u observer -p "V13w-Only!2026" --endpoints --cluster --discover
  run_case elastic opensearch_defcreds 0 elastic -t "https://127.0.0.1:29201/" --defcreds
  run_text_case elastic opensearch_debug_smoke 0 elastic -t 127.0.0.1 --port 29200 --discover --debug
}

run_grpc_cases() {
  run_case grpc grpc_open 0 grpc -t 127.0.0.1 --port 50051 --plaintext --analyze
  run_case grpc grpc_auth_token 0 grpc -t 127.0.0.1 --port 50061 --tls --token "grpc-lab-token-2026" --analyze
  run_case grpc grpc_auth_defcreds 0 grpc -t 127.0.0.1 --port 50061 --tls --defcreds --analyze
  run_case grpc grpc_multi_ports 0 grpc -t 127.0.0.1 --ports "50051,25052,25053,25054,25055" --analyze
  run_text_case grpc grpc_debug_smoke 0 grpc -t 127.0.0.1 --port 50051 --debug
  local grpc_protoset="${OUT_DIR}/grpc_health.protoset"
  "${PYTHON_BIN}" -c 'import sys; from google.protobuf import descriptor_pb2; from redposture_core.proto import grpc_health_pb2; ds=descriptor_pb2.FileDescriptorSet(); fd=ds.file.add(); fd.ParseFromString(grpc_health_pb2.DESCRIPTOR.serialized_pb); open(sys.argv[1], "wb").write(ds.SerializeToString())' "${grpc_protoset}"
  run_case grpc grpc_invoke_health 0 grpc -t 127.0.0.1 --port 50051 --invoke /grpc.health.v1.Health/Check --data '{"service":""}'
  run_case grpc grpc_proto_invoke 0 grpc -t 127.0.0.1 --port 50051 --proto redposture_core/proto/grpc_health.proto --proto-path redposture_core/proto --invoke /grpc.health.v1.Health/Check --data '{"service":""}'
  run_case grpc grpc_protoset_invoke 0 grpc -t 127.0.0.1 --port 50051 --protoset "${grpc_protoset}" --invoke /grpc.health.v1.Health/Check --data '{"service":""}'
  run_case grpc grpc_openapi_export 0 grpc -t 127.0.0.1 --port 50051 --openapi "${OUT_DIR}/json/grpc_openapi.json"
  run_case grpc grpc_web_detect 0 grpc -t 127.0.0.1 --port 50071 --plaintext
  if is_extended_matrix; then
    run_case grpc grpc_extended_metadata_invoke 0 grpc -t 127.0.0.1 --port 50051 --meta "x-redposture-matrix=extended" --invoke /grpc.health.v1.Health/Check --data '{"service":""}'
    run_case grpc grpc_extended_basic_empty_password 0 grpc -t 127.0.0.1 --port 50061 --tls -u grpcuser -p "" --invoke /grpc.health.v1.Health/Check --data '{"service":""}'
    run_case grpc fuzz_grpc_invalid_port 2 grpc -t 127.0.0.1 --port -1 --invoke /grpc.health.v1.Health/Check
    run_case grpc fuzz_grpc_zero_workers 2 grpc -t 127.0.0.1 --workers 0
  fi
}

run_kafka_cases() {
  run_case kafka kafka_open 0 kafka -t 127.0.0.1 --port 9092 --show-topics --dump --max-messages 50 --discover
  if is_extended_matrix; then
    run_case kafka kafka_extended_discover_budget 0 kafka -t 127.0.0.1 --port 9092 --topic orders --dump 3 --discover --discover-time 10
    run_case kafka kafka_idempotency 0 kafka -t 127.0.0.1 --port 9092 --show-topics --dump --max-messages 50 --discover
  fi
  run_case kafka kafka_auth 0 kafka -t 127.0.0.1 --port 29092 -u metrics -p metricspass --show-topics --dump --max-messages 50
  run_case kafka kafka_multi_ports 0 kafka -t 127.0.0.1 --ports "9092,39092,39093,39094,39095" --show-topics --dump --max-messages 10
  run_text_case kafka kafka_debug_smoke 0 kafka -t 127.0.0.1 --port 9092 --debug
  # Kafka SASL_SSL / TLS: broker `kafka-tls` binds SASL_SSL on 29093 with
  # self-signed cert. `admin:admin` is a `_KAFKA_DEFAULT_CREDENTIALS` entry
  # so `--defcreds` must land the `weak_default_creds` status; text output
  # must carry the `(transport:tls)` marker. Regression against the
  # pre-fix crash `invalid Kafka frame size 352518912`.
  run_case kafka kafka_tls_defcreds 0 kafka -t 127.0.0.1 --port 29093 --tls --tls-server-name kafka-tls --defcreds --show-topics --dump --max-messages 5
  run_case kafka kafka_tls_explicit_user 0 kafka -t 127.0.0.1 --port 29093 --tls -u admin -p admin --show-topics --dump --max-messages 5
  run_text_case kafka kafka_tls_debug_smoke 0 kafka -t 127.0.0.1 --port 29093 --debug
  if is_extended_matrix; then
    run_case kafka kafka_extended_topic_dump_count 0 kafka -t 127.0.0.1 --port 9092 --topic orders --show-topics --dump 3
    run_case kafka kafka_extended_dump_max_conflict 2 kafka -t 127.0.0.1 --port 9092 --dump 3 --max-messages 4
    run_case kafka kafka_extended_defcreds 0 kafka -t 127.0.0.1 --port 9092 --defcreds --show-topics
    run_case kafka kafka_extended_empty_password 0 kafka -t 127.0.0.1 --port 29092 -u metrics -p "" --show-topics
    # Extended TLS: named topic dump + wrong password + P4-D idempotency.
    run_case kafka kafka_tls_extended_topic 0 kafka -t 127.0.0.1 --port 29093 -u admin -p admin --topic tls.orders --show-topics --dump 3
    run_case kafka kafka_tls_extended_bad_password 0 kafka -t 127.0.0.1 --port 29093 -u admin -p wrong --show-topics
    run_case kafka kafka_tls_idempotency 0 kafka -t 127.0.0.1 --port 29093 --defcreds --show-topics --dump --max-messages 5
    # ACL probing (--probe-write is destructive: writes a marker record).
    run_case kafka kafka_extended_probe_write 0 kafka -t 127.0.0.1 --port 29092 -u admin -p admin --show-topics --probe-write --probe-topic
    # Explicit producer actions use a dedicated topic and never depend on inventory flags.
    run_case kafka kafka_extended_write_message 0 kafka -t 127.0.0.1 --port 29092 -u metrics -p metricspass --topic redposture-write --write-message 'matrix text' --write-key matrix-key
    local kafka_binary_file="${OUT_DIR}/kafka-binary-message.bin"
    printf '\000\001matrix\377' >"${kafka_binary_file}"
    run_case kafka kafka_extended_write_file 0 kafka -t 127.0.0.1 --port 29092 -u metrics -p metricspass --topic redposture-write --write-file "${kafka_binary_file}"
    # P4-E fuzz: negative workers must be rejected at parse.
    run_case kafka fuzz_kafka_negative_workers 2 kafka -t 127.0.0.1 --workers -5 --show-topics
    run_case kafka fuzz_kafka_zero_max_messages 2 kafka -t 127.0.0.1 --max-messages 0 --show-topics
    run_case kafka fuzz_kafka_invalid_port 2 kafka -t 127.0.0.1 --port abc --show-topics
  fi
}

run_zookeeper_cases() {
  run_case zookeeper zookeeper_default 0 zookeeper -t 127.0.0.1 --port 2181 --show-znodes --dump --discover
  run_case zookeeper zookeeper_multi_ports 0 zookeeper -t 127.0.0.1 --ports "2181,22181,22182,22183,22184" --show-znodes --dump
  run_text_case zookeeper zookeeper_debug_smoke 0 zookeeper -t 127.0.0.1 --port 2181 --debug
  if is_extended_matrix; then
    run_case zookeeper zookeeper_extended_discover_budget 0 zookeeper -t 127.0.0.1 --port 2181 --znode /redposture/app/api_key --dump 1 --max-znodes 10 --enum-workers 2 --discover --discover-time 10
    run_case zookeeper zookeeper_extended_znode_limits 0 zookeeper -t 127.0.0.1 --port 2181 --znode /redposture/app/api_key --show-znodes 5 --dump 3 --max-znodes 10 --enum-workers 2
    run_case zookeeper zookeeper_extended_empty_password 0 zookeeper -t 127.0.0.1 --port 2181 -u zkuser -p "" --show-znodes 1
    run_case zookeeper fuzz_zookeeper_invalid_port 2 zookeeper -t 127.0.0.1 --port abc --show-znodes
    run_case zookeeper fuzz_zookeeper_zero_workers 2 zookeeper -t 127.0.0.1 --workers 0 --show-znodes
  fi
}

run_zookeeper_auth_cases() {
  run_case zookeeper zookeeper_auth_defcreds 0 zookeeper -t 127.0.0.1 --port 22185 --defcreds --znode /redposture-auth --dump --probe-write
}

run_keeper_cases() {
  run_case keeper keeper_cluster 0 keeper -t 127.0.0.1 --port "19181,29181" --show-znodes 20 --dump 20 --max-znodes 50 --enum-workers 3 --discover
  if is_extended_matrix; then
    run_case keeper keeper_extended_discover_budget 0 keeper -t 127.0.0.1 --port 19181 --znode /redposture/app/api_key --dump 1 --max-znodes 10 --enum-workers 2 --discover --discover-time 10
    run_case keeper keeper_ddl_topology 0 keeper -t 127.0.0.1 --port 19181 --show-cluster --show-hosts
  fi
  run_case keeper keeper_tls 0 keeper -t 127.0.0.1 --port 19281 --show-znodes 10 --dump 10
  run_case keeper keeper_no4lw 0 keeper -t 127.0.0.1 --port 39181 -u lab -p lab --znode /keeper/api_version --dump
  run_case zookeeper keeper_apache_control 0 zookeeper -t 127.0.0.1 --port 12181 --show-znodes 5
}

run_proxmox_cases() {
  run_case proxmox proxmox_audit 0 proxmox -t 127.0.0.1 --port 18006 --pveapitoken "audit@pve!redposture=pve-redposture-token-2026" --nodes --users
  run_case proxmox proxmox_admin 0 proxmox -t 127.0.0.1 --port 18006 --pveapitoken "admin@pve!root=pve-redposture-admin-2026" --discover --nodes --users --show-vms
  run_case proxmox proxmox_url_override_https 0 proxmox -t "https://127.0.0.1:18006/api2/json/access/ticket" --no-https --pveapitoken "audit@pve!redposture=pve-redposture-token-2026" --nodes
  run_case proxmox proxmox_multi_instance_urls 0 proxmox -t "https://127.0.0.1:18006/api2/json/access/ticket,https://127.0.0.1:18061/api2/json/access/ticket,https://127.0.0.1:18062/api2/json/access/ticket,https://127.0.0.1:18063/api2/json/access/ticket,https://127.0.0.1:18064/api2/json/access/ticket" --pveapitoken "audit@pve!redposture=pve-redposture-token-2026" --nodes
  run_text_case proxmox proxmox_debug_smoke 0 proxmox -t 127.0.0.1 --port 18006 --pveapitoken "audit@pve!redposture=pve-redposture-token-2026" --debug
  if is_extended_matrix; then
    run_case proxmox proxmox_discover_budget 0 proxmox -t 127.0.0.1 --port 18006 --pveapitoken "admin@pve!root=pve-redposture-admin-2026" --discover --discover-time 10
    run_case proxmox proxmox_extended_ports_flag 0 proxmox -t 127.0.0.1 --ports 18006 --pveapitoken "audit@pve!redposture=pve-redposture-token-2026" --nodes
    run_case proxmox proxmox_extended_defcreds 0 proxmox -t 127.0.0.1 --port 18006 --defcreds --nodes
    run_case proxmox proxmox_extended_defcreds_empty_password 0 proxmox -t 127.0.0.1 --port 18006 -u root@pam -p "" --nodes --users
    run_case proxmox proxmox_extended_add_user_mock 0 proxmox -t 127.0.0.1 --port 18006 --pveapitoken "admin@pve!root=pve-redposture-admin-2026" --add-user rp-matrix@pve --users
    run_case proxmox fuzz_proxmox_negative_workers 2 proxmox -t 127.0.0.1 --workers -1 --pveapitoken "audit@pve!redposture=pve-redposture-token-2026" --nodes
    run_case proxmox fuzz_proxmox_invalid_port 2 proxmox -t 127.0.0.1 --port -1 --pveapitoken "audit@pve!redposture=pve-redposture-token-2026" --nodes
  fi
}

run_proxy_isolated_cases() {
  run_case exporters proxy_exporters_socks4a 0 exporters collect -t proxy-node-exporter -p 9100 --proxy socks4a://127.0.0.1:11080
  run_case exporters proxy_exporters_socks5h 0 exporters collect -t proxy-node-exporter -p 9100 --proxy socks5h://127.0.0.1:11081
  run_case exporters proxy_exporters_http 0 exporters collect -t proxy-node-exporter -p 9100 --proxy http://127.0.0.1:18080
  SSL_CERT_FILE="${LAB_DIR}/services/proxy-isolated/certs/proxy-ca.pem" \
    run_case exporters proxy_exporters_https 0 exporters collect -t proxy-node-exporter -p 9100 --proxy https://127.0.0.1:18443
  run_case redis proxy_redis_socks4a 0 redis -t proxy-redis --port 6379 --proxy socks4a://127.0.0.1:11080 --show-keys 3
  run_case redis proxy_redis_socks5h 0 redis -t proxy-redis --port 6379 --proxy socks5h://127.0.0.1:11081 --show-keys 3
  run_case redis proxy_redis_http 0 redis -t proxy-redis --port 6379 --proxy http://127.0.0.1:18080 --show-keys 3
  SSL_CERT_FILE="${LAB_DIR}/services/proxy-isolated/certs/proxy-ca.pem" \
    run_case redis proxy_redis_https 0 redis -t proxy-redis --port 6379 --proxy https://127.0.0.1:18443 --show-keys 3
}

run_airflow_cases() {
  run_case airflow airflow_default 0 airflow -t http://127.0.0.1:18080 --debug --defcreds
  run_case airflow airflow_creds 0 airflow -t http://127.0.0.1:18080 -u airflow -p airflow --show-keys --discover --enum-cve --discover-time 10 -ot excluded.invalid
  run_case airflow airflow_anonymous 0 airflow -t http://127.0.0.1:18081 --show-keys --discover --enum-cve --discover-time 10 -ot excluded.invalid
  if is_extended_matrix; then
    run_case airflow airflow_connections 0 airflow -t 127.0.0.1 --port 18080 -u airflow -p airflow --show-connections
    run_case airflow airflow_multi_ports 0 airflow -t 127.0.0.1 --ports 18080,18081 --show-keys
    run_case airflow airflow_dagsources 0 airflow -t http://127.0.0.1:18080 -u airflow -p airflow --show-dagsources --dump
    local airflow_source_token
    if [ "${REDPOSTURE_REVIEW_CAPTURE_TXT:-0}" = "1" ]; then
      "${PYTHON_BIN}" "${ROOT_DIR}/redposture.py" airflow -t http://127.0.0.1:18080 -u airflow -p airflow --show-dagsources --dump --format json --output "${OUT_DIR}/json/airflow_dagsources.json" >/dev/null
    fi
    airflow_source_token="$("${PYTHON_BIN}" -c 'import json,sys; rows=json.load(open(sys.argv[1])); row=rows[0] if isinstance(rows,list) else rows; assert row["dag_sources"] and row["dump_report"]["status"] == "complete"; records=row["dump_report"]["records"]; assert records and all(r["kind"] == "dag_source" and isinstance(r["source"],str) for r in records); assert any("sourceSecret123" in r["source"] for r in records); print(row["dag_sources"][0]["source_id"])' "${OUT_DIR}/json/airflow_dagsources.json")"
    run_case airflow airflow_dagsource_selected 0 airflow -t http://127.0.0.1:18080 -u airflow -p airflow --dagsource "${airflow_source_token}" --dump
  fi
}

run_service_block() (
  set -e
  local service="$1"
  local fn="$2"
  CURRENT_SERVICE=""
  trap 'rc=$?; cleanup_current_service || rc=1; exit "$rc"' EXIT
  start_service "${service}"
  "${fn}"
  stop_service "${service}"
)

SERVICE_SUMMARY="${OUT_DIR}/service-summary.tsv"
MATRIX_FAILURES=()
run_matrix_service() {
  local service="$1" fn="$2" rc status started_at first_row mismatch_count
  started_at="${SECONDS}"
  first_row="$(( $(wc -l < "$STATUS_FILE") + 1 ))"
  set +e
  run_service_block "$service" "$fn"
  rc=$?
  set -e
  mismatch_count="$(awk -F '\t' -v first="$first_row" 'NR >= first && $3 != $4 { count++ } END { print count+0 }' "$STATUS_FILE")"
  if [ "$mismatch_count" -gt 0 ]; then
    echo "[error] service:${service} has ${mismatch_count} case exit-code mismatch(es)" >&2
    if [ "$rc" -eq 0 ]; then rc=1; fi
  fi
  status=passed
  if [ "$rc" -ne 0 ]; then
    status=failed
    MATRIX_FAILURES+=("$service")
    echo "[error] service:${service} failed (rc=${rc}); continuing with the next service" >&2
  fi
  printf '%s\t%s\t%d\t%d\n' "$service" "$status" "$rc" "$((SECONDS - started_at))" >> "$SERVICE_SUMMARY"
}

# The local QA runner owns startup/readiness and preserves existing containers.
# Execute just the requested case function, without global preflight or teardown.
if [ -n "${REDPOSTURE_LOCAL_QA_SERVICE:-}" ]; then
  qa_service="${REDPOSTURE_LOCAL_QA_SERVICE}"
  case "${qa_service}" in
    exporters|registry|registry-harbor|grafana|minio|rabbitmq|airflow|gitlab|consul|kubeapi|postgres|mongodb|oracle|docker|clickhouse|redis|valkey|etcd|qdrant|elastic|opensearch|grpc|kafka|zookeeper|zookeeper-auth|keeper|proxmox|proxy-isolated)
      qa_function="run_${qa_service//-/_}_cases"
      ;;
    *) echo "[error] unsupported local QA service: ${qa_service}" >&2; exit 2 ;;
  esac
  CURRENT_SERVICE=""
  trap - EXIT
  printf "module\tlabel\texpected_exit\texit_code\tjson_path\tlog_path\n" > "${STATUS_FILE}"
  "${qa_function}"
  if ! awk -F '\t' 'NR > 1 && $3 != $4 { failed = 1 } END { exit failed }' "${STATUS_FILE}"; then
    echo "[error] local QA service ${qa_service} has exit-code mismatches" >&2
    exit 1
  fi
  exit 0
fi

set -e
preflight_lab_environment
cleanup_harbor_prepare_image
printf "module\tlabel\texpected_exit\texit_code\tjson_path\tlog_path\n" > "${STATUS_FILE}"
printf 'service\tstatus\texit_code\tduration_seconds\n' > "$SERVICE_SUMMARY"

if is_extended_matrix; then
  run_negative_cli_cases
fi

run_matrix_service exporters run_exporters_cases
run_matrix_service registry run_registry_cases
run_matrix_service registry-harbor run_registry_harbor_cases
run_matrix_service grafana run_grafana_cases
run_matrix_service minio run_minio_cases
run_matrix_service rabbitmq run_rabbitmq_cases
run_matrix_service airflow run_airflow_cases
run_matrix_service gitlab run_gitlab_cases
run_matrix_service consul run_consul_cases
run_matrix_service kubeapi run_kubeapi_cases
run_matrix_service postgres run_postgres_cases
run_matrix_service mongodb run_mongodb_cases
run_matrix_service oracle run_oracle_cases
run_matrix_service docker run_docker_cases
run_matrix_service clickhouse run_clickhouse_cases
run_matrix_service redis run_redis_cases
run_matrix_service valkey run_valkey_cases
run_matrix_service etcd run_etcd_cases
run_matrix_service qdrant run_qdrant_cases
run_matrix_service elastic run_elastic_cases
run_matrix_service opensearch run_opensearch_cases
run_matrix_service grpc run_grpc_cases
run_matrix_service kafka run_kafka_cases
run_matrix_service zookeeper run_zookeeper_cases
run_matrix_service zookeeper-auth run_zookeeper_auth_cases
run_matrix_service keeper run_keeper_cases
run_matrix_service proxmox run_proxmox_cases
if is_extended_matrix; then
  run_matrix_service proxy-isolated run_proxy_isolated_cases
fi

if [ "${REDPOSTURE_REVIEW_CAPTURE_TXT:-0}" = "1" ]; then
  echo "review TXT capture passed: ${STATUS_FILE}"
  if [ "${#MATRIX_FAILURES[@]}" -gt 0 ]; then
    echo "[error] failed services: ${MATRIX_FAILURES[*]}" >&2
    exit 1
  fi
  exit 0
fi

if ! "${PYTHON_BIN}" "${VERIFY_SCRIPT}" --status-file "${STATUS_FILE}" --out-dir "${OUT_DIR}" --profile "${MATRIX_PROFILE}"; then
  MATRIX_FAILURES+=("postrun")
fi
if is_extended_matrix; then
  if ! "${PYTHON_BIN}" "${ROOT_DIR}/scripts/matrix_flag_coverage.py" \
    --matrix-script "${ROOT_DIR}/scripts/run_lab_matrix_sequential.sh" \
    --status-file "${STATUS_FILE}" \
    --out "${OUT_DIR}/postrun_checks/flag-coverage.json"; then
    MATRIX_FAILURES+=("flag-coverage")
  fi
fi

if [ "${#MATRIX_FAILURES[@]}" -gt 0 ]; then
  echo "[error] failed matrix stages: ${MATRIX_FAILURES[*]}" >&2
  echo "Service summary: ${SERVICE_SUMMARY}" >&2
  exit 1
fi
echo
echo "Sequential matrix complete (${MATRIX_PROFILE})."
echo "OUT_DIR=${OUT_DIR}"
