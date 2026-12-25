#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_DIR="${ROOT_DIR}/.redposture/qa/exporter-auth-profile-lab"
CONFIG_FILE="${LAB_DIR}/elasticsearch-exporter.yml"
CONTAINER_NAME="redposture-elastic-auth-profile-lab"
IMAGE="quay.io/prometheuscommunity/elasticsearch-exporter:latest"
OWNER_LABEL="io.redposture.qa.root"
OWNER_VALUE="${ROOT_DIR}"
CONFIG_MARKER="# redposture-exporter-auth-profile-lab-root=${ROOT_DIR}"

remove_owned_config() {
  if [[ ( -e "${CONFIG_FILE}" || -L "${CONFIG_FILE}" ) ]] && grep -Fqx "${CONFIG_MARKER}" "${CONFIG_FILE}"; then
    rm -f "${CONFIG_FILE}"
  fi
}

stop_owned_container() {
  if ! docker stop "${container_id}" >/dev/null 2>&1; then
    printf 'Failed to stop owned exporter container %s; retaining config at %s\n' "${container_id}" "${CONFIG_FILE}" >&2
    return 1
  fi
  remove_owned_config
}

cleanup_interrupted_start() {
  signal="$1"
  trap - INT TERM
  stop_owned_container || true
  if [[ "${signal}" == "INT" ]]; then
    exit 130
  fi
  exit 143
}

case "${1:-}" in
  up)
    if [[ -e "${CONFIG_FILE}" || -L "${CONFIG_FILE}" ]]; then
      printf 'Refusing to overwrite existing exporter config: %s\n' "${CONFIG_FILE}" >&2
      exit 2
    fi
    existing="$(docker ps -aq --filter "name=^/${CONTAINER_NAME}$")"
    if [[ -n "${existing}" ]]; then
      printf 'Refusing to use existing container name: %s\n' "${CONTAINER_NAME}" >&2
      exit 2
    fi
    mkdir -p "${LAB_DIR}"
    {
      printf '%s\n' "${CONFIG_MARKER}"
      cat <<'YAML'
auth_modules:
  basic:
    type: userpass
    userpass:
      username: lab_reader
      password: LabPass-2026!
  apikey:
    type: apikey
    apikey: bGFiLWlkOkxhYktleS0yMDI2IQ==
YAML
    } > "${CONFIG_FILE}"
    if container_id="$(docker run --rm -d --name "${CONTAINER_NAME}" \
      --label "${OWNER_LABEL}=${OWNER_VALUE}" \
      --cpus 1 --memory 512m \
      -p 127.0.0.1:19114:9114 \
      --mount "type=bind,source=${CONFIG_FILE},target=/auth.yml,readonly" \
      "${IMAGE}" --config.file=/auth.yml)"; then
      :
    else
      start_rc=$?
      remove_owned_config
      exit "${start_rc}"
    fi
    trap 'cleanup_interrupted_start INT' INT
    trap 'cleanup_interrupted_start TERM' TERM
    for _ in $(seq 1 60); do
      if curl -fsS --max-time 2 http://127.0.0.1:19114/metrics >/dev/null 2>&1; then
        trap - INT TERM
        printf 'Elasticsearch exporter is ready at http://127.0.0.1:19114\n'
        exit 0
      fi
      sleep 1
    done
    docker logs "${container_id}" >&2 || true
    stop_owned_container || true
    exit 1
    ;;
  down)
    inspected="$(docker inspect --format='{{.Id}}|{{index .Config.Labels "io.redposture.qa.root"}}' "${CONTAINER_NAME}")"
    container_id="${inspected%%|*}"
    owner="${inspected#*|}"
    if [[ "${owner}" != "${OWNER_VALUE}" ]]; then
      printf 'Refusing to stop exporter container not owned by this project root\n' >&2
      exit 2
    fi
    if [[ ( -e "${CONFIG_FILE}" || -L "${CONFIG_FILE}" ) ]] && ! grep -Fqx "${CONFIG_MARKER}" "${CONFIG_FILE}"; then
      printf 'Refusing to remove exporter config not owned by this project root\n' >&2
      exit 2
    fi
    docker stop "${container_id}" >/dev/null
    remove_owned_config
    printf 'Elasticsearch exporter stopped\n'
    ;;
  *)
    printf 'Usage: %s up|down\n' "$0" >&2
    exit 2
    ;;
esac
