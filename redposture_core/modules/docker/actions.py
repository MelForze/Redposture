"""Docker Engine API audit stage."""

from __future__ import annotations

import base64
import json
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from ...clients.docker_engine import (
    DockerEngineClient,
    DockerEngineConnectionError,
    DockerEngineError,
    DockerEngineHTTPError,
    find_container_id,
    normalize_docker_error,
)
from ...clients.http_api import http_response_requires_https, infer_http_base_path
from ...clients.http_session import HttpSessionPool
from ...console import Console
from ...detection_io import DetectCall, DetectDelay, run_sync
from ...discovery_rendering import discovery_color_spans
from ...rendering import CountColorRule, render_colored_marker_line, render_tagged_detail_line
from ...shell_capture import hex_preview
from ...stage_runtime import (
    StageTelemetryBuilder,
)
from ...utils import as_dict, utc_now_iso

_DOCKER_TAG = "DOCKER"
_DOCKER_DEFAULT_PORTS = [2375, 2376, 4243]
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_DOCKER_DEEP_STATUSES = {"open_no_auth", "valid_credentials"}


def _clip(text: str, width: int = 120) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


def _transport_order(port: int) -> list[str]:
    if int(port) == 2376:
        return ["tls", "plaintext"]
    return ["plaintext", "tls"]


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{_DOCKER_TAG:<8}\t{host}\t{port}\t"


def _base_record(host: str, port: int) -> dict[str, Any]:
    return {
        "timestamp": utc_now_iso(),
        "service": "docker",
        "host": host,
        "port": int(port),
        "is_docker": False,
        "status": "fail",
        "auth_required": None,
        "transport_mode": None,
        "tls_required": None,
        "tls_client_cert_used": False,
        "api_version": None,
        "server_version": None,
        "ostype": None,
        "containers": [],
        "images": [],
        "networks": [],
        "volumes": [],
        "system": {},
        "exec_result": None,
        "capabilities": {},
        "partial": False,
        "partial_errors": {},
        "data_complete": None,
    }


_DOCKER_HTTP_LOCAL = threading.local()


class _DockerHttpLifecycle:
    def __init__(self) -> None:
        self.pools: dict[tuple[Any, ...], HttpSessionPool] = {}
        self._lock = threading.Lock()
        self._closed = False

    def policy(self, client: DockerEngineClient) -> HttpSessionPool:
        key = (
            client.host,
            client.port,
            client.transport,
            client.timeout,
            client.insecure,
            client.ca_file,
            client.cert_file,
            client.key_file,
        )
        with self._lock:
            if key not in self.pools:
                pool = HttpSessionPool(
                    timeout=client.timeout,
                    insecure=client.insecure,
                    ca_file=client.ca_file,
                    cert_file=client.cert_file,
                    key_file=client.key_file,
                )
                if self._closed:
                    pool.close()
                self.pools[key] = pool
            return self.pools[key]

    def close(self) -> None:
        with self._lock:
            self._closed = True
            for pool in self.pools.values():
                pool.close()


@contextmanager
def _docker_http_scope(state: Any) -> Iterator[None]:
    previous = getattr(_DOCKER_HTTP_LOCAL, "state", None)
    _DOCKER_HTTP_LOCAL.state = state
    try:
        yield
    finally:
        _DOCKER_HTTP_LOCAL.state = previous


def _docker_client(
    host: str,
    port: int,
    transport: str,
    timeout: float,
    *,
    insecure: bool,
    tls_ca: str | None,
    tls_cert: str | None,
    tls_key: str | None,
    base_path: str = "",
) -> DockerEngineClient:
    client = DockerEngineClient(
        host,
        port,
        transport=transport,
        timeout=timeout,
        insecure=insecure,
        ca_file=tls_ca,
        cert_file=tls_cert,
        key_file=tls_key,
        base_path=base_path,
    )
    state = getattr(_DOCKER_HTTP_LOCAL, "state", None)
    if isinstance(state, _DockerHttpLifecycle):
        client._detect_pool = state.policy(client)
    return client


def _close_docker_client(client: Any) -> None:
    close = getattr(client, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            # Cleanup must not replace the audit result or the original probe error.
            pass


def _probe_docker(
    host: str,
    port: int,
    timeout: float,
    *,
    insecure: bool,
    tls_ca: str | None,
    tls_cert: str | None,
    tls_key: str | None,
    base_path: str = "",
) -> tuple[DockerEngineClient | None, dict[str, Any] | None, str | None, str | None, bool | None]:
    return run_sync(
        _detect_probe_docker_steps(
            host,
            port,
            timeout,
            insecure=insecure,
            tls_ca=tls_ca,
            tls_cert=tls_cert,
            tls_key=tls_key,
            base_path=base_path,
        )
    )


def _detect_probe_docker_steps(
    host: str,
    port: int,
    timeout: float,
    *,
    insecure: bool,
    tls_ca: str | None,
    tls_cert: str | None,
    tls_key: str | None,
    base_path: str = "",
) -> Any:
    last_error: str | None = None
    tls_error: str | None = None
    https_required = False
    auth_required = False
    for transport in _transport_order(port):
        client = _docker_client(
            host,
            port,
            transport,
            timeout,
            insecure=insecure,
            tls_ca=tls_ca,
            tls_cert=tls_cert,
            tls_key=tls_key,
            **({"base_path": base_path} if base_path else {}),
        )
        try:
            (yield DetectCall(client.ping, (), {}))
            try:
                version = yield DetectCall(client.version, (), {})
            except DockerEngineHTTPError as exc:
                if exc.status not in {404, 405}:
                    raise
                info = yield DetectCall(client.info, (), {})
                version = {
                    "Version": info.get("ServerVersion"),
                    "ApiVersion": info.get("ApiVersion"),
                    "Os": info.get("OSType"),
                }
            if _looks_like_docker_version(version):
                # /version is commonly exposed by authorization plugins and
                # reverse proxies.  It fingerprints Docker, but it does not
                # prove that useful daemon operations are anonymous.  /info is
                # read-only and authorization-sensitive, so use it for the
                # exposure verdict.
                try:
                    info = yield DetectCall(client.info, (), {})
                except DockerEngineHTTPError as exc:
                    if exc.status in {401, 403}:
                        return client, version, transport, normalize_docker_error(exc), True
                    return client, version, transport, normalize_docker_error(exc), None
                except DockerEngineError as exc:
                    return client, version, transport, normalize_docker_error(exc), None
                if _looks_like_docker_info_access(info):
                    return client, version, transport, None, False
                return client, version, transport, "Docker /info response fingerprint mismatch", None
            info = yield DetectCall(client.info, (), {})
            if _looks_like_docker_info_access(info):
                version = {
                    "Version": info.get("ServerVersion"),
                    "ApiVersion": info.get("ApiVersion"),
                    "Os": info.get("OSType"),
                }
                return client, version, transport, None, auth_required
            last_error = "not Docker Engine API endpoint (fingerprint mismatch)"
        except DockerEngineHTTPError as exc:
            from ...detect_failures import note_detection_failure

            note_detection_failure(exc, operation=transport, http_response=True)
            if exc.status in {401, 403} and _docker_http_error_has_fingerprint(exc):
                auth_required = True
                return client, None, transport, normalize_docker_error(exc), auth_required
            if transport == "plaintext" and http_response_requires_https(exc.status, exc.body):
                https_required = True
                last_error = "HTTPS required by peer"
            elif exc.status in {404, 405}:
                last_error = f"not Docker Engine API endpoint (status:{exc.status})"
            else:
                last_error = normalize_docker_error(exc)
        except DockerEngineConnectionError as exc:
            from ...detect_failures import note_detection_failure

            note_detection_failure(exc, operation=transport)
            last_error = normalize_docker_error(exc)
            if transport == "tls":
                tls_error = last_error
            # A TLS client-certificate alert proves only that the peer uses
            # mTLS, not that it is Docker. Confirm auth-required Docker only
            # from a Docker-fingerprinted HTTP response above.
        except (DockerEngineError, ValueError, json.JSONDecodeError) as exc:
            from ...detect_failures import note_detection_failure

            note_detection_failure(exc, operation=transport)
            last_error = normalize_docker_error(exc)
            if transport == "tls":
                tls_error = last_error
        _close_docker_client(client)
    if https_required and tls_error:
        last_error = f"HTTPS required by peer; TLS retry failed: {tls_error}"
    return None, None, None, last_error, auth_required


def _looks_like_docker_version(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    api_version = payload.get("ApiVersion") or payload.get("APIVersion")
    if not isinstance(api_version, str) or not api_version.strip():
        return False
    markers = ("Version", "Os", "OSType", "GitCommit", "GoVersion", "Platform", "Components")
    return any(payload.get(marker) not in (None, "", [], {}) for marker in markers)


def _looks_like_docker_info(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    identity_markers = ("ID", "DockerRootDir", "Driver", "OperatingSystem", "ServerVersion", "OSType")
    inventory_markers = ("Containers", "Images", "NCPU", "MemTotal")
    return any(marker in payload for marker in identity_markers) and any(
        marker in payload for marker in inventory_markers
    )


def _looks_like_docker_info_access(payload: Any) -> bool:
    """Recognise a parsed Docker /info result used as an access proof.

    A preceding valid /version response already identifies the product.  Some
    Docker versions and compatible daemons omit inventory counters, so one
    documented /info field is enough to show that the protected operation was
    actually served.  Empty or unrelated JSON still leaves authorization
    unknown.
    """
    if not isinstance(payload, dict):
        return False
    markers = (
        "ID",
        "DockerRootDir",
        "Driver",
        "OperatingSystem",
        "ServerVersion",
        "OSType",
        "Containers",
        "Images",
        "NCPU",
        "MemTotal",
    )
    return any(marker in payload for marker in markers)


def _docker_http_error_has_fingerprint(exc: DockerEngineHTTPError) -> bool:
    headers = {str(key).lower(): str(value) for key, value in exc.headers.items()}
    server = headers.get("server", "").lower()
    if "docker" in server:
        return True
    return any(key in headers for key in ("api-version", "docker-experimental", "ostype"))


def _container_count(record: dict[str, Any]) -> int:
    containers = record.get("containers")
    return len(containers) if isinstance(containers, list) else 0


def _image_count(record: dict[str, Any]) -> int:
    images = record.get("images")
    return len(images) if isinstance(images, list) else 0


def _network_count(record: dict[str, Any]) -> int:
    networks = record.get("networks")
    return len(networks) if isinstance(networks, list) else 0


def _volume_count(record: dict[str, Any]) -> int:
    volumes = record.get("volumes")
    return len(volumes) if isinstance(volumes, list) else 0


def _caps_suffix(record: dict[str, Any]) -> str:
    capabilities = as_dict(record.get("capabilities"))
    parts: list[str] = []
    if capabilities.get("can_list_containers") is True:
        parts.append(f"(containers:{_container_count(record)})")
    if capabilities.get("can_list_images") is True:
        parts.append(f"(images:{_image_count(record)})")
    if capabilities.get("can_list_networks") is True:
        parts.append(f"(networks:{_network_count(record)})")
    if capabilities.get("can_list_volumes") is True:
        parts.append(f"(volumes:{_volume_count(record)})")
    return f" {' '.join(parts)}" if parts else ""


def _inventory_failure_access(exc: DockerEngineError) -> bool | None:
    """Only an explicit HTTP access denial proves the request was refused."""
    if isinstance(exc, DockerEngineHTTPError) and exc.status in (401, 403):
        return False
    return None


def _audit_docker_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    insecure: bool = False,
    tls_ca: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    show_containers: bool = False,
    show_images: bool = False,
    show_networks: bool = False,
    show_volumes: bool = False,
    show_system: bool = False,
    container_selector: str | None = None,
    exec_cmd: str | None = None,
    run_deep_checks: bool = True,
    target_path: str | None = None,
) -> dict[str, Any]:
    return run_sync(
        _detect_audit_docker_host_steps(
            host,
            port,
            timeout,
            retries,
            insecure=insecure,
            tls_ca=tls_ca,
            tls_cert=tls_cert,
            tls_key=tls_key,
            show_containers=show_containers,
            show_images=show_images,
            show_networks=show_networks,
            show_volumes=show_volumes,
            show_system=show_system,
            container_selector=container_selector,
            exec_cmd=exec_cmd,
            run_deep_checks=run_deep_checks,
            target_path=target_path,
        )
    )


def _detect_audit_docker_host_steps(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    insecure: bool = False,
    tls_ca: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    show_containers: bool = False,
    show_images: bool = False,
    show_networks: bool = False,
    show_volumes: bool = False,
    show_system: bool = False,
    container_selector: str | None = None,
    exec_cmd: str | None = None,
    run_deep_checks: bool = True,
    target_path: str | None = None,
) -> Any:
    record = _base_record(host, port)
    attempts = max(1, int(retries) + 1)
    client: DockerEngineClient | None = None
    version: dict[str, Any] | None = None
    transport: str | None = None
    last_error: str | None = None
    auth_required: bool | None = None

    for attempt in range(attempts):
        base_path = infer_http_base_path(str(target_path or ""), ("/_ping", "/version", "/info", "/containers"))
        client, version, transport, last_error, auth_required = yield DetectCall(
            _probe_docker,
            (host, port, timeout),
            {
                "insecure": insecure,
                "tls_ca": tls_ca,
                "tls_cert": tls_cert,
                "tls_key": tls_key,
                **({"base_path": base_path} if base_path else {}),
            },
        )
        if client is not None and (version is not None or auth_required):
            break
        if attempt + 1 < attempts:
            (yield DetectDelay(_retry_delay(attempt)))

    if auth_required is True:
        record.update(
            {
                "is_docker": True,
                "status": "auth_required",
                "auth_required": True,
                "transport_mode": transport,
                "tls_required": transport == "tls",
                "api_version": (version or {}).get("ApiVersion") or (version or {}).get("APIVersion"),
                "server_version": (version or {}).get("Version"),
                "ostype": (version or {}).get("Os") or (version or {}).get("OSType"),
                "error": last_error or "authentication required",
            }
        )
        if client is not None:
            _close_docker_client(client)
        return record

    if client is None or version is None:
        error = last_error or "connection failed"
        status = "not_docker" if "not Docker" in error or "status:404" in error else "fail"
        record.update({"status": status, "error": error, "auth_required": None})
        if error.startswith("HTTPS required by peer; TLS retry failed:"):
            record["operational_failure"] = True
        return record

    if auth_required is None:
        record.update(
            {
                "is_docker": True,
                "status": "detected",
                "auth_required": None,
                "transport_mode": transport,
                "tls_required": transport == "tls",
                "api_version": version.get("ApiVersion") or version.get("APIVersion"),
                "server_version": version.get("Version"),
                "ostype": version.get("Os") or version.get("OSType"),
                "error": last_error or "Docker authorization state could not be verified",
            }
        )
        _close_docker_client(client)
        return record

    client_certificate_used = bool(transport == "tls" and tls_cert and tls_key)
    certificate_verified = False
    anonymous_open = not client_certificate_used
    anonymous_probe_error: str | None = None
    if client_certificate_used:
        # Supplying a certificate does not mean the daemon required it. Compare
        # the same read-only Engine probe without the certificate before
        # describing it as an accepted credential.
        base_path = infer_http_base_path(str(target_path or ""), ("/_ping", "/version", "/info", "/containers"))
        anonymous_client, anonymous_version, _mode, anonymous_error, anonymous_auth_required = yield DetectCall(
            _probe_docker,
            (host, port, timeout),
            {
                "insecure": insecure,
                "tls_ca": tls_ca,
                "tls_cert": None,
                "tls_key": None,
                **({"base_path": base_path} if base_path else {}),
            },
        )
        if anonymous_client is not None:
            _close_docker_client(anonymous_client)
        anonymous_open = anonymous_version is not None and anonymous_auth_required is False
        certificate_verified = (
            anonymous_auth_required is True or "certificate required" in str(anonymous_error or "").lower()
        )
        if not anonymous_open and not certificate_verified:
            anonymous_probe_error = f"anonymous comparison inconclusive: {anonymous_error or 'unknown response'}"
    status = "open_no_auth" if anonymous_open else "valid_credentials" if certificate_verified else "detected"
    record.update(
        {
            "is_docker": True,
            "status": status,
            "auth_required": True if certificate_verified else False if anonymous_open else None,
            "transport_mode": transport,
            "tls_required": transport == "tls",
            "api_version": version.get("ApiVersion") or version.get("APIVersion"),
            "server_version": version.get("Version"),
            "ostype": version.get("Os") or version.get("OSType"),
            "tls_client_cert_used": client_certificate_used,
            "error": anonymous_probe_error,
        }
    )

    if not run_deep_checks:
        _close_docker_client(client)
        return record

    capabilities: dict[str, Any] = {}
    containers_cache: list[dict[str, Any]] | None = None

    def _load_containers() -> list[dict[str, Any]]:
        nonlocal containers_cache
        if containers_cache is None:
            containers_cache = client.containers()
        return containers_cache

    if show_containers:
        try:
            rows = _load_containers()
            record["containers"] = rows
            capabilities["can_list_containers"] = True
        except DockerEngineError as exc:
            record["containers_error"] = normalize_docker_error(exc)
            capabilities["can_list_containers"] = _inventory_failure_access(exc)

    if show_images:
        try:
            record["images"] = client.images()
            capabilities["can_list_images"] = True
        except DockerEngineError as exc:
            record["images_error"] = normalize_docker_error(exc)
            capabilities["can_list_images"] = _inventory_failure_access(exc)

    if show_networks:
        try:
            record["networks"] = client.networks()
            capabilities["can_list_networks"] = True
        except DockerEngineError as exc:
            record["networks_error"] = normalize_docker_error(exc)
            capabilities["can_list_networks"] = _inventory_failure_access(exc)

    if show_volumes:
        try:
            record["volumes"] = client.volumes()
            capabilities["can_list_volumes"] = True
        except DockerEngineError as exc:
            record["volumes_error"] = normalize_docker_error(exc)
            capabilities["can_list_volumes"] = _inventory_failure_access(exc)

    if show_system:
        system: dict[str, Any] = {}
        try:
            info = yield DetectCall(client.info, (), {})
            if not _looks_like_docker_info_access(info):
                raise DockerEngineError("invalid /info response: expected Docker system information object")
            system["info"] = info
            capabilities["can_read_system_info"] = True
        except DockerEngineError as exc:
            system["info_error"] = normalize_docker_error(exc)
            capabilities["can_read_system_info"] = _inventory_failure_access(exc)
        try:
            system["df"] = client.system_df()
            capabilities["can_read_disk_usage"] = True
        except DockerEngineError as exc:
            system["df_error"] = normalize_docker_error(exc)
            capabilities["can_read_disk_usage"] = _inventory_failure_access(exc)
        record["system"] = system

    if container_selector and exec_cmd is not None:
        exec_attempted = False
        try:
            rows = _load_containers()
            container_id = find_container_id(rows, container_selector)
            if not container_id:
                record["exec_result"] = {"ok": False, "error": f"container not found: {container_selector}"}
                capabilities["can_exec"] = None
            else:
                exec_attempted = True
                result = client.exec_command(container_id, exec_cmd)
                exit_code = result.get("exit_code")
                result.update(
                    {
                        "ok": exit_code == 0 if isinstance(exit_code, int) else None,
                        "container": container_selector,
                        "container_id": container_id,
                        "command": exec_cmd,
                    }
                )
                record["exec_result"] = result
                capabilities["can_exec"] = True
        except DockerEngineError as exc:
            # Listing failure says nothing about exec authorization. A lost
            # exec response also leaves its outcome unknown; never replay it.
            access = _inventory_failure_access(exc) if exec_attempted else None
            record["exec_result"] = {
                "ok": False if access is False else None,
                "error": normalize_docker_error(exc),
                "command": exec_cmd,
            }
            capabilities["can_exec"] = access

    record["capabilities"] = capabilities
    partial_errors: dict[str, str] = {}
    for field in ("containers_error", "images_error", "networks_error", "volumes_error"):
        value = record.get(field)
        if value:
            partial_errors[field.removesuffix("_error")] = str(value)
    system_payload = as_dict(record.get("system"))
    for field in ("info_error", "df_error"):
        value = system_payload.get(field)
        if value:
            partial_errors[f"system_{field.removesuffix('_error')}"] = str(value)
    exec_payload = as_dict(record.get("exec_result"))
    if exec_payload.get("error"):
        partial_errors["exec"] = str(exec_payload["error"])
    requested_data = any(
        (show_containers, show_images, show_networks, show_volumes, show_system, container_selector is not None)
    )
    record["partial_errors"] = partial_errors
    record["partial"] = bool(partial_errors)
    record["data_complete"] = (not partial_errors) if requested_data else None
    _close_docker_client(client)
    return record


def _audit_docker_host_stage(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    insecure: bool = False,
    tls_ca: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    show_containers: bool = False,
    show_images: bool = False,
    show_networks: bool = False,
    show_volumes: bool = False,
    show_system: bool = False,
    container_selector: str | None = None,
    exec_cmd: str | None = None,
    run_deep_checks: bool = True,
    debug: bool = False,
    debug_emit: Callable[[str], None] | None = None,
    target_path: str | None = None,
    lifecycle_state: Any | None = None,
) -> dict[str, Any]:
    with _docker_http_scope(lifecycle_state):
        return run_sync(
            _detect_audit_docker_host_stage_steps(
                host,
                port,
                timeout,
                retries,
                insecure=insecure,
                tls_ca=tls_ca,
                tls_cert=tls_cert,
                tls_key=tls_key,
                show_containers=show_containers,
                show_images=show_images,
                show_networks=show_networks,
                show_volumes=show_volumes,
                show_system=show_system,
                container_selector=container_selector,
                exec_cmd=exec_cmd,
                run_deep_checks=run_deep_checks,
                debug=debug,
                debug_emit=debug_emit,
                target_path=target_path,
            )
        )


def _detect_audit_docker_host_stage_steps(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    insecure: bool = False,
    tls_ca: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    show_containers: bool = False,
    show_images: bool = False,
    show_networks: bool = False,
    show_volumes: bool = False,
    show_system: bool = False,
    container_selector: str | None = None,
    exec_cmd: str | None = None,
    run_deep_checks: bool = True,
    debug: bool = False,
    debug_emit: Callable[[str], None] | None = None,
    target_path: str | None = None,
) -> Any:
    started = time.monotonic()
    attempts = max(1, int(retries) + 1)
    record = yield DetectCall(
        _audit_docker_host,
        (host, port, timeout, retries),
        {
            "insecure": insecure,
            "tls_ca": tls_ca,
            "tls_cert": tls_cert,
            "tls_key": tls_key,
            "show_containers": show_containers if run_deep_checks else False,
            "show_images": show_images if run_deep_checks else False,
            "show_networks": show_networks if run_deep_checks else False,
            "show_volumes": show_volumes if run_deep_checks else False,
            "show_system": show_system if run_deep_checks else False,
            "container_selector": container_selector if run_deep_checks else None,
            "exec_cmd": exec_cmd if run_deep_checks else None,
            "run_deep_checks": run_deep_checks,
            **({"target_path": target_path} if target_path else {}),
        },
    )
    elapsed_ms = int((time.monotonic() - started) * 1000)
    status = str(record.get("status") or "fail")
    is_docker = bool(record.get("is_docker"))
    telemetry = StageTelemetryBuilder(host=host, port=port, attempts=attempts, debug=debug, debug_emit=debug_emit)
    detect_result = "ok" if is_docker else ("skip" if status == "not_docker" else "error")
    detect_error = str(record.get("error") or "") if detect_result == "error" else None
    telemetry.stage(_STAGE_DETECT_PROTOCOL, detect_result, detect_error, 0)
    auth_result = "ok" if is_docker else detect_result
    telemetry.stage(_STAGE_AUTH_INFERENCE, auth_result, detect_error if auth_result == "error" else None, 0)
    if run_deep_checks and status in _DOCKER_DEEP_STATUSES:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "ok", None, 0)
        partial_errors = as_dict(record.get("partial_errors"))
        data_error = (
            "; ".join(f"{name}: {str(error)}" for name, error in partial_errors.items() if str(error).strip()) or None
        )
        telemetry.stage(
            _STAGE_DATA, "error" if data_error else "ok", str(data_error) if data_error else None, elapsed_ms
        )
    else:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "skip", "deep checks disabled", 0)
        telemetry.stage(_STAGE_DATA, "skip", "deep checks disabled", 0)
    durations = {str(item.get("stage_name") or ""): int(item.get("duration_ms") or 0) for item in telemetry.stages}
    telemetry.debug(
        f"stage_timing_summary status={status} attempts=1/{attempts} "
        f"detect_ms={durations.get(_STAGE_DETECT_PROTOCOL, 0)} "
        f"auth_ms={durations.get(_STAGE_AUTH_INFERENCE, 0)} "
        f"capabilities_ms={durations.get(_STAGE_ACCESS_CAPABILITIES, 0)} "
        f"data_ms={durations.get(_STAGE_DATA, 0)} total_ms={elapsed_ms}"
    )
    return telemetry.attach(record, status=status, total_ms=elapsed_ms)


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(
            {
                "timestamp": record.get("timestamp"),
                "type": "detect",
                "service": "docker",
                "host": record.get("host"),
                "port": record.get("port"),
                "detected": bool(record.get("is_docker")),
                "auth_required": record.get("auth_required"),
                "transport_mode": record.get("transport_mode"),
                "api_version": record.get("api_version"),
                "server_version": record.get("server_version"),
            },
            ensure_ascii=False,
        )
    auth = record.get("auth_required")
    auth_text = "True" if auth is True else "False" if auth is False else "unknown"
    transport = str(record.get("transport_mode") or "-")
    version = str(record.get("server_version") or "-")
    return f"{_nxc_prefix(record)} [*] Docker Engine API (auth required:{auth_text}) (transport:{transport}) (version:{version})"


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)
    prefix = _nxc_prefix(record)
    status = str(record.get("status") or "fail")
    if status == "open_no_auth":
        return ""
    if status == "valid_credentials":
        return f"{prefix} [+] TLS client certificate accepted{_caps_suffix(record)}"
    if status == "auth_required":
        return ""
    if status == "not_docker":
        return f"{prefix} [-] not Docker Engine API endpoint err={_clip(str(record.get('error') or '-'), 96)}"
    if status == "detected":
        return f"{prefix} [!] Docker authorization state unknown err={_clip(str(record.get('error') or '-'), 96)}"
    return f"{prefix} [!] connection failed err={_clip(str(record.get('error') or 'connection failed'), 96)}"


def _format_container_lines(record: dict[str, Any], output_format: str) -> list[str]:
    rows = record.get("containers")
    if not isinstance(rows, list) or not rows:
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "type": "containers",
                    "service": "docker",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "containers": rows,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Containers (count:{len(rows)})"]
    for row in rows:
        names = row.get("Names") or []
        name = str(names[0]).lstrip("/") if names else "-"
        lines.append(
            f"{prefix} id={str(row.get('Id') or '-')[:12]} name={name} image={row.get('Image') or '-'} state={row.get('State') or '-'} status={row.get('Status') or '-'}"
        )
    return lines


def _format_image_lines(record: dict[str, Any], output_format: str) -> list[str]:
    rows = record.get("images")
    if not isinstance(rows, list) or not rows:
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "type": "images",
                    "service": "docker",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "images": rows,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Images (count:{len(rows)})"]
    for row in rows:
        tags = row.get("RepoTags") or ["<none>:<none>"]
        lines.append(
            f"{prefix} id={str(row.get('Id') or '-')[:20]} tags={','.join(str(x) for x in tags)} size={row.get('Size') or 0}"
        )
    return lines


def _format_network_lines(record: dict[str, Any], output_format: str) -> list[str]:
    rows = record.get("networks")
    if not isinstance(rows, list) or not rows:
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "type": "networks",
                    "service": "docker",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "networks": rows,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Networks (count:{len(rows)})"]
    for row in rows:
        lines.append(
            f"{prefix} id={str(row.get('Id') or '-')[:12]} name={row.get('Name') or '-'} driver={row.get('Driver') or '-'} scope={row.get('Scope') or '-'}"
        )
    return lines


def _format_volume_lines(record: dict[str, Any], output_format: str) -> list[str]:
    rows = record.get("volumes")
    if not isinstance(rows, list) or not rows:
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "type": "volumes",
                    "service": "docker",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "volumes": rows,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Volumes (count:{len(rows)})"]
    for row in rows:
        lines.append(
            f"{prefix} name={row.get('Name') or '-'} driver={row.get('Driver') or '-'} mountpoint={_clip(str(row.get('Mountpoint') or '-'), 120)}"
        )
    return lines


def _format_system_lines(record: dict[str, Any], output_format: str) -> list[str]:
    system = record.get("system")
    if not isinstance(system, dict) or not system:
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "type": "system",
                    "service": "docker",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "system": system,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    info = as_dict(system.get("info"))
    df = as_dict(system.get("df"))
    lines = [f"{prefix} [*] System"]
    if info:
        lines.append(
            f"{prefix} containers={info.get('Containers', '-')} running={info.get('ContainersRunning', '-')} images={info.get('Images', '-')} os={info.get('OperatingSystem', '-')}"
        )
    if df:
        lines.append(
            f"{prefix} layers_size={df.get('LayersSize', '-')} images={len(df.get('Images') or [])} containers={len(df.get('Containers') or [])} volumes={len(df.get('Volumes') or [])}"
        )
    return lines


def _split_exec_payload(prefix: str, value: Any) -> list[str]:
    text = str(value or "").rstrip()
    if not text:
        return []
    return [f"{prefix} {_clip(line, 240)}" for line in text.splitlines() or [text]]


def _split_labeled_exec_payload(prefix: str, label: str, value: Any) -> list[str]:
    text = str(value or "").rstrip()
    if not text:
        return []
    return [f"{prefix} {label}={_clip(line, 240)}" for line in text.splitlines() or [text]]


def _format_exec_lines(record: dict[str, Any], output_format: str, *, debug: bool = False) -> list[str]:
    result = record.get("exec_result")
    if not isinstance(result, dict):
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "type": "exec_result",
                    "service": "docker",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "exec_result": result,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Exec Result"]
    exit_code = result.get("exit_code")
    if result.get("ok") is False:
        tail = f" (exit:{exit_code})" if isinstance(exit_code, int) else ""
        error = str(result.get("error") or "").strip()
        lines.append(f"{prefix} [-] exec failed{tail}" + (f" err={_clip(error, 160)}" if error else ""))
    elif result.get("ok") is None:
        lines.append(f"{prefix} [!] exec result unknown")
    elif isinstance(exit_code, int):
        lines.append(f"{prefix} [+] exec succeeded (exit:{exit_code})")
    stdout = str(result.get("stdout") or "").strip()
    stderr = str(result.get("stderr") or "").strip()
    if debug:
        lines.append(
            f"{prefix} container={result.get('container') or '-'} command={_clip(str(result.get('command') or '-'), 120)} exit_code={result.get('exit_code')}"
        )
        lines.extend(_split_labeled_exec_payload(prefix, "stdout", stdout))
        lines.extend(_split_labeled_exec_payload(prefix, "stderr", stderr))
        return lines
    lines.extend(_split_exec_payload(prefix, stdout))
    lines.extend(_split_exec_payload(prefix, stderr))
    for stream in ("stdout", "stderr"):
        encoded = result.get(f"{stream}_base64")
        if isinstance(encoded, str):
            try:
                binary = base64.b64decode(encoded, validate=True)
            except ValueError:
                continue
            lines.extend(f"{prefix} {line}" for line in hex_preview(binary, limit=32))
    if not stdout and not stderr and result.get("ok") is True:
        lines.append(f"{prefix} <no output>")
    return lines


def _format_partial_error_lines(record: dict[str, Any], output_format: str) -> list[str]:
    """Render failed requested sections without hiding successful inventory."""

    if output_format == "json":
        return []
    errors = as_dict(record.get("partial_errors"))
    if not errors:
        return []
    prefix = _nxc_prefix(record)
    return [
        f"{prefix} [!] partial {name} failed err={_clip(str(error), 160)}"
        for name, error in errors.items()
        if str(error).strip()
    ]


def _render_colored_docker_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag=_DOCKER_TAG,
        extra_spans=discovery_color_spans,
        literals=(
            ("transport:plaintext", "yellow"),
            ("transport:tls", "bright_green"),
            ("exec result unknown", "orange"),
        ),
        counts=(
            CountColorRule("containers", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("images", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("networks", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("volumes", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("count", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
    ):
        return True
    if line.startswith(_DOCKER_TAG) and "\t" in line:
        return render_tagged_detail_line(console, line, tag=_DOCKER_TAG, default_color="orange")
    return False


__all__ = [
    "_audit_docker_host",
    "_format_detect_record",
    "_format_record",
]


# Typed runner boundary -----------------------------------------------------
host_stage = _audit_docker_host_stage


_ASYNC_DETECT_STEPS: dict[Any, Any] = {
    _probe_docker: _detect_probe_docker_steps,
    _audit_docker_host: _detect_audit_docker_host_steps,
    _audit_docker_host_stage: _detect_audit_docker_host_stage_steps,
    DockerEngineClient.ping: DockerEngineClient._detect_ping_steps,
    DockerEngineClient.version: DockerEngineClient._detect_version_steps,
    DockerEngineClient.info: DockerEngineClient._detect_info_steps,
}
