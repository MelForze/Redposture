"""Public transport fields describe their producer's evidence, not stronger claims.

Controlled final producers only: no service, Docker, job or remote action runs.
The PG SSL wrapper cases test the socket-type projection, not a handshake;
existing session-handoff integration tests own real TLS/mTLS negotiation.
"""

from __future__ import annotations

import inspect
import json
import socket
import ssl
from contextlib import contextmanager
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.consul import actions as consul
from redposture_core.modules.docker import actions as docker
from redposture_core.modules.elastic import actions as elastic
from redposture_core.modules.gitlab import actions as gitlab
from redposture_core.modules.kubeapi import actions as kube
from redposture_core.modules.oracle import actions as oracle
from redposture_core.modules.postgres import actions as pg
from redposture_core.modules.postgres import session as pg_session
from redposture_core.modules.proxmox import actions as pve
from redposture_core.modules.proxmox import stage as pve_stage
from redposture_core.modules.redis import actions as redis
from redposture_core.stage_runtime import AuditCredentialRun
from tests.test_h2_http_coverage import _consul_options, _ctx, _gitlab_options, _kube_options
from tests.test_stage_docker import _FakeDockerClient
from tests.test_stage_oracle import _args as oracle_args
from tests.test_stage_oracle import _FakeOracleClient

MISSING = object()


@pytest.fixture(autouse=True)
def no_unowned_tcp_connection(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("controlled transport projections must not open TCP connections")

    monkeypatch.setattr(socket, "create_connection", forbidden)


def public(module, payload):
    model = (
        payload
        if isinstance(payload, AuditRecord)
        else AuditRecord.from_mapping(payload, module=module, service=module)
    )
    encoded = json.dumps(model.to_dict(), ensure_ascii=False)
    assert "\x1b" not in encoded and "object at" not in encoded
    return json.loads(encoded)


@pytest.mark.parametrize(
    "scheme,insecure,cert,key,local,expected_local",
    [
        ("http", False, None, None, False, False),
        ("http", True, None, None, True, True),
        ("https", False, "client.pem", "client.key", False, False),
        ("https", True, "client.pem", "client.key", True, True),
        ("https", True, "client.pem", None, "false", None),
        ("https", True, None, None, MISSING, None),
    ],
)
def test_consul_final_root_keeps_token_metadata_and_request_policy_distinct(
    monkeypatch, scheme, insecure, cert, key, local, expected_local
):
    calls = []

    def request(_host, _port, method, path, _timeout, **options):
        assert method == "GET", "no service/check registration or active command is requested"
        headers = options.get("headers") or {}
        supplied = headers.get("X-Consul-Token")
        calls.append((path, options["use_https"], options["insecure"], supplied))
        body: Any
        if path == "/v1/status/leader":
            body = "127.0.0.1:8300"
        elif path == "/v1/status/peers":
            body = ["127.0.0.1:8300"]
        elif supplied != "candidate":
            return 403, b"Permission denied", {"x-consul-index": "1"}, None
        elif path == "/v1/acl/token/self":
            body = {"AccessorID": "exact-accessor", "SecretID": "candidate", "Description": "qa"}
            if local is not MISSING:
                body["Local"] = local
        elif path == "/v1/agent/self":
            body = {
                "Config": {"Version": "1.20.0", "EnableLocalScriptChecks": False, "EnableRemoteScriptChecks": False}
            }
        elif path == "/v1/catalog/services":
            body = {}
        elif path in {"/v1/kv/?keys&recurse", "/v1/agent/members"}:
            body = []
        else:
            pytest.fail("unexpected Consul endpoint " + path)
        return 200, json.dumps(body).encode(), {"x-consul-index": "1"}, None

    monkeypatch.setattr(consul, "_http_request", request)
    state = consul.ConsulLifecycleState(preferred_scheme=scheme, insecure=insecure, client_cert=cert, client_key=key)
    ctx = _ctx(state, credential=AuditCredentialRun(token="candidate", source="provided"), target_scheme=scheme)
    try:
        detected = consul.detect_consul(ctx, _consul_options())
        root = public("consul", consul.authenticate_consul(ctx, detected, _consul_options()))
    finally:
        state.close()
    assert root["is_consul"] is True and root["auth_valid"] is True
    assert root["insecure_effective"] is insecure
    assert root["tls_auto_insecure"] is False
    assert root["tls_client_cert_used"] is bool(scheme == "https" and cert and key)
    identity = root["auth_identity"]
    assert identity["ok"] is True and identity["accessor_id"] == "exact-accessor"
    assert identity["local"] is expected_local
    assert identity["insecure_effective"] is insecure and identity["tls_auto_insecure"] is False
    assert all(https is (scheme == "https") and trust is insecure for _path, https, trust, _token in calls)
    assert [row[3] for row in calls if row[0] == "/v1/acl/token/self"] == ["candidate"]


@pytest.mark.parametrize("transport", ["plaintext", "tls"])
@pytest.mark.parametrize("cert,key", [(None, None), ("client.pem", None), ("client.pem", "client.key")])
def test_docker_final_root_transport_mode_is_not_a_tls_requirement(monkeypatch, transport, cert, key):
    calls, clients = [], []

    class Client(_FakeDockerClient):
        def __init__(self, mode):
            self.mode, self.closes = mode, 0
            clients.append(self)

        def ping(self):
            if self.mode != transport:
                raise docker.DockerEngineError("SSL wrong version number")
            return "OK"

        def close(self):
            self.closes += 1

    def factory(host, port, mode, timeout, **options):
        calls.append((host, port, mode, timeout, options))
        return Client(mode)

    monkeypatch.setattr(docker, "_docker_client", factory)
    root = public(
        "docker",
        docker._audit_docker_host(
            "qa.invalid",
            2376 if transport == "tls" else 2375,
            1,
            0,
            tls_cert=cert,
            tls_key=key,
            run_deep_checks=False,
        ),
    )
    assert root["is_docker"] is True and root["transport_mode"] == transport
    assert root["tls_required"] is (transport == "tls")
    assert root["tls_client_cert_used"] is bool(transport == "tls" and cert and key)
    # Both certificate-bearing and certless clients see the same allowed /info.
    # Merely supplying a complete pair must not make the server require auth.
    assert root["auth_required"] is False and root["status"] == "open_no_auth"
    assert all(client.closes == 1 for client in clients)
    selected = [row for row in calls if row[2] == transport]
    assert len(selected) == (2 if transport == "tls" and cert and key else 1)
    assert all(row[4]["tls_cert"] == (cert if index == 0 else None) for index, row in enumerate(selected))


def test_docker_no_selected_transport_is_unknown_not_plaintext(monkeypatch):
    class Failed:
        def ping(self):
            raise docker.DockerEngineError("connection refused")

        def close(self):
            pass

    monkeypatch.setattr(docker, "_docker_client", lambda *_a, **_k: Failed())
    root = public("docker", docker._audit_docker_host("qa.invalid", 2376, 1, 0, run_deep_checks=False))
    assert root["is_docker"] is False and root["tls_required"] is None
    assert root["tls_client_cert_used"] is False


@pytest.mark.parametrize(
    "scheme,ca,mode,expected_insecure,expected_auto",
    [
        ("https", None, "valid", True, False),
        ("https", "owned-ca.pem", "valid", False, False),
        ("http", None, "valid", False, False),
        ("https", None, "plain_fallback", False, True),
        ("https", None, "both_failed", None, None),
    ],
)
def test_elastic_final_root_policy_and_alternate_attempt_are_not_socket_proofs(
    monkeypatch, scheme, ca, mode, expected_insecure, expected_auto
):
    calls = []

    def request(_host, _port, path, _timeout, **options):
        calls.append((path, options["use_https"], options["insecure"], options["ca_file"]))
        body: dict[str, Any]
        if mode == "both_failed" or mode == "plain_fallback" and options["use_https"]:
            return 0, b"", {}, "SSL wrong version number"
        if path == "/":
            body = {
                "name": "qa",
                "cluster_name": "owned",
                "version": {"number": "8.17.3"},
                "tagline": "You Know, for Search",
            }
            return 200, json.dumps(body).encode(), {"x-elastic-product": "Elasticsearch"}, None
        body = {"error": {"type": "security_exception", "reason": "missing authentication credentials"}, "status": 401}
        return 401, json.dumps(body).encode(), {"x-elastic-product": "Elasticsearch"}, None

    monkeypatch.setattr(elastic, "_elastic_request", request)
    root = public(
        "elastic",
        elastic._audit_elastic_host(
            "qa.invalid",
            9200,
            1,
            0,
            None,
            None,
            None,
            ca,
            False,
            False,
            False,
            False,
            False,
            preferred_scheme=scheme,
            run_deep_checks=False,
        ),
    )
    assert root["insecure_effective"] is expected_insecure and root["tls_auto_plain"] is expected_auto
    assert root["is_elastic"] is (mode != "both_failed")
    assert all(trust is bool(https and not ca) for _path, https, trust, _ca in calls)
    assert all(actual_ca == (ca if https else None) for _path, https, _trust, actual_ca in calls)
    if mode in {"plain_fallback", "both_failed"}:
        assert [row[1] for row in calls[:2]] == [True, False]


class ControlledPool:
    def __init__(self, respond):
        self.respond, self.calls, self.closed = respond, [], False

    def request(self, method, url, **options):
        self.calls.append((method, url, options))
        return self.respond(method, url, options)

    def close(self):
        self.closed = True


@pytest.mark.parametrize(
    "initial,mode,expected",
    [("http", "valid", False), ("https", "valid", True), ("http", "redirect", True), ("https", "offline", True)],
)
def test_gitlab_final_https_tracks_resolved_origin_or_failed_selected_mode(monkeypatch, initial, mode, expected):
    def respond(_method, url, _options):
        if mode == "offline":
            return HttpResponse(0, b"", {}, error="connection refused", request_url=url, final_url=url)
        final = url.replace("http://qa.invalid:80/", "https://gitlab.invalid:443/") if mode == "redirect" else url
        body = (
            b'{"version":"17.2.0","revision":"qa"}'
            if urlsplit(url).path.endswith("/api/v4/version")
            else b"not a login page"
        )
        return HttpResponse(
            200, body, {}, request_url=url, final_url=final, redirect_history=(url,) if final != url else ()
        )

    pool = ControlledPool(respond)
    state = gitlab.GitLabLifecycleState(http=pool, scheme=initial, host="qa.invalid", port=80)
    monkeypatch.setattr(gitlab._THREAD_LOCAL_HTTP, "state", state, raising=False)
    try:
        root = public("gitlab", gitlab.detect_gitlab(_ctx(state, target_scheme=initial, port=80), _gitlab_options()))
    finally:
        state.close()
    assert root["https"] is expected and root["is_gitlab"] is (mode != "offline")
    assert pool.closed and all(method == "GET" for method, _url, _opts in pool.calls)
    if mode == "redirect":
        assert pool.calls[-1][1] == "https://gitlab.invalid:443/api/v4/version"


@pytest.mark.parametrize(
    "initial,ca,mode,expected_https,expected_insecure",
    [
        ("http", None, "valid", False, True),
        ("https", None, "valid", True, True),
        ("https", "owned-ca.pem", "valid", True, False),
        ("https", "owned-ca.pem", "verify_failed", True, False),
        ("http", None, "upgrade", True, True),
    ],
)
def test_kubeapi_final_origin_and_raw_policy_are_separate(
    monkeypatch, initial, ca, mode, expected_https, expected_insecure
):
    calls = []

    def request(_host, _port, method, path, _timeout, **options):
        calls.append((method, path, options["use_https"], options["insecure"], options["ca_file"]))
        if mode == "verify_failed":
            return 0, None, {}, "certificate verify failed"
        if mode == "upgrade" and not options["use_https"]:
            return 0, None, {}, "connection refused"
        if path == "/version":
            return 200, {"major": "1", "minor": "31", "gitVersion": "v1.31.0"}, {}, None
        if path == "/api":
            return 200, {"kind": "APIVersions", "apiVersion": "v1", "versions": ["v1"]}, {}, None
        return (
            401,
            {"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Unauthorized", "code": 401},
            {},
            None,
        )

    monkeypatch.setattr(kube, "_state_http_client_or_none", lambda *_a, **_k: None)
    monkeypatch.setattr(kube, "_api_request_json_with_retries", request)
    state = kube.KubeApiLifecycleState()
    ctx = _ctx(state, port=6443, target_scheme=initial, ca_file=ca, https=initial == "https")
    try:
        root = public("kubeapi", kube.detect_kubeapi(ctx, _kube_options()))
    finally:
        state.close()
    assert root["https"] is expected_https and root["insecure_effective"] is expected_insecure
    assert root["tls_auto_insecure"] is False
    assert root["is_kubeapi"] is (mode != "verify_failed")
    assert all(
        trust is (not bool(ca)) and configured_ca == ca for _method, _path, _https, trust, configured_ca in calls
    )
    if mode == "verify_failed":
        assert [row[2] for row in calls] == [True, True]
    if mode == "upgrade":
        assert [row[2] for row in calls[:2]] == [False, True]


@pytest.mark.parametrize(
    "protocol,available,expected", [("tcp", True, False), ("tcps", True, True), ("tcps", False, None)]
)
def test_oracle_final_tls_supported_is_selected_protocol_not_global_support(monkeypatch, protocol, available, expected):
    calls = []

    def open_client(_host, _port, **options):
        calls.append(options)
        if not available:
            raise ConnectionError("connection refused")
        if options["username"] != "system":
            raise oracle.OracleAuthError("invalid credentials")
        peer = _FakeOracleClient(username="system", password="oracle")

        def no_active_action(*_args, **_kwargs):
            pytest.fail("Oracle transport metadata must not invoke execution or file writes")

        for name in ("scheduler_exec", "java_exec", "external_table_exec", "dbms_cloud_exec", "os_write", "os_delete"):
            setattr(peer, name, no_active_action)
        return peer

    monkeypatch.setattr(oracle, "_open_client", open_client)
    monkeypatch.setattr(oracle, "tns_listener_command", lambda *_a, **_k: {"ok": False, "error": "status denied"})
    monkeypatch.setattr(oracle, "tns_service_fingerprint", lambda *_a, **_k: available)
    options = vars(oracle_args(protocol=protocol, service="FREEPDB1", sid=None))
    options.update(
        host="qa.invalid",
        credential_candidates=[{"username": "system", "password": "oracle", "default": False}],
        dump_rows=False,
        dump_limit=None,
    )
    parameters = inspect.signature(oracle._audit_oracle_host).parameters
    kwargs = {
        name: options[name]
        for name, item in parameters.items()
        if name in options or item.default is inspect.Parameter.empty
    }
    root = public("oracle", oracle._audit_oracle_host(**kwargs))
    assert root["tls_supported"] is expected
    assert root["is_oracle"] is available
    if available:
        assert root["transport_mode"] == protocol
        assert any(row["username"] == "system" and row["protocol"] == protocol for row in calls)


@pytest.mark.parametrize("mode", ["plain", "ssl_wrapper", "failed_before_session"])
def test_postgres_final_tls_used_projects_actual_socket_kind_only(monkeypatch, mode):
    calls, owned = [], []

    @contextmanager
    def scope(*_args, **options):
        calls.append(options)
        if mode == "failed_before_session":
            raise ConnectionError("connection refused")
        left, right = socket.socketpair()
        owned.extend([left, right])
        sock = left
        if mode == "ssl_wrapper":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(left, server_hostname="qa.invalid", do_handshake_on_connect=False)
            owned.append(sock)
        try:
            yield sock, pg._PgSession(True, "scram-sha-256", "16.4", credential_verified=True)
        finally:
            sock.close()
            right.close()

    monkeypatch.setattr(pg_session, "session_scope", scope)
    monkeypatch.setattr(pg, "_collect_postgres_privileges", lambda *_a: (False, False, False, 0, None))
    monkeypatch.setattr(pg, "_pg_query_rows", lambda *_a, **_k: ([], None))
    root = public(
        "postgres",
        pg._audit_postgres_host(
            "qa.invalid",
            5432,
            1,
            0,
            "reader",
            "qa-only",
            False,
            "postgres",
            False,
            False,
            False,
            False,
            [],
            {},
            [],
            False,
            None,
            None,
            None,
            sslmode="require" if mode == "ssl_wrapper" else "disable",
        ),
    )
    if mode == "failed_before_session":
        assert "tls_used" not in root and root["is_postgres"] is False
    else:
        assert root["tls_used"] is (mode == "ssl_wrapper") and root["is_postgres"] is True
    assert len(calls) == 1 and calls[0]["tls_config"].sslmode == ("require" if mode == "ssl_wrapper" else "disable")
    assert all(sock.fileno() == -1 for sock in owned)


@pytest.mark.parametrize(
    "initial,mode,expected",
    [("http", "valid", False), ("https", "valid", True), ("http", "redirect", True), ("https", "offline", True)],
)
def test_proxmox_final_use_https_reads_effective_origin_after_request(monkeypatch, initial, mode, expected):
    def respond(_method, url, _options):
        if mode == "offline":
            return HttpResponse(0, b"", {}, error="connection refused", request_url=url, final_url=url)
        final = url.replace("http://qa.invalid:8006/", "https://pve.invalid:8443/") if mode == "redirect" else url
        return HttpResponse(
            200,
            b'{"data":[]}',
            {"server": "pve-api-daemon/3.0"},
            request_url=url,
            final_url=final,
            redirect_history=(url,) if final != url else (),
        )

    pool = ControlledPool(respond)
    monkeypatch.setattr(pve, "HttpSessionPool", ControlledPool)
    state = pve_stage._ProxmoxLifecycleState(http=pool, scheme=initial, host="qa.invalid", port=8006)
    monkeypatch.setattr(pve._THREAD_LOCAL_HTTP, "pool", pool, raising=False)
    monkeypatch.setattr(pve._THREAD_LOCAL_HTTP, "origin_state", state, raising=False)
    args = parse_args(["proxmox", "-t", f"{initial}://qa.invalid:8006", "--retries", "0"])
    ctx = replace(_ctx(state, port=8006, target_scheme=initial), args=args, host="qa.invalid")
    try:
        root = public("proxmox", pve_stage._proxmox_detect(ctx))
    finally:
        state.close()
    assert root["use_https"] is expected and root["is_proxmox"] is (mode != "offline")
    assert pool.closed and all(method == "GET" for method, _url, _options in pool.calls)
    if mode == "redirect":
        assert state.scheme == "https" and state.host == "pve.invalid" and state.port == 8443


@pytest.mark.parametrize("case", ["plain", "tls", "pair", "partial_pair", "failed_pair"])
def test_redis_final_client_cert_flag_is_input_pair_not_handshake_proof(monkeypatch, case):
    extras = [] if case == "plain" else ["--tls"]
    if case in {"pair", "partial_pair", "failed_pair"}:
        extras += ["--tls-cert", "client.pem"]
    if case in {"pair", "failed_pair"}:
        extras += ["--tls-key", "client.key"]
    args = parse_args(["redis", "-t", "qa.invalid:6379", "--retries", "0", *extras])
    ctx = replace(_ctx(None, port=6379), args=args, host="qa.invalid")
    state = redis.redis_lifecycle_state_factory(ctx)
    ctx = replace(ctx, lifecycle_state=state)
    calls, peers = [], []

    class Peer:
        def __init__(self):
            self.closes = 0
            peers.append(self)

        def close(self):
            self.closes += 1

    def open_socket(*_args, **options):
        calls.append(("open", options))
        if case == "failed_pair":
            raise ConnectionError("connection refused")
        return Peer()

    def command(_sock, *args):
        calls.append(("command", args))
        if args == ("PING",):
            return "simple", "PONG"
        if args[:1] == ("INFO",):
            return "bulk", "redis_version:7.0.43\r\n"
        if args == ("DBSIZE",):
            return "integer", 0
        pytest.fail("unexpected Redis command " + repr(args))

    monkeypatch.setattr(redis, "_open_redis_socket", open_socket)
    monkeypatch.setattr(redis, "_send_cmd", command)
    try:
        root = public("redis", redis.redis_detect_hook(ctx))
    finally:
        redis.close_redis_lifecycle_state(state)
    assert root["tls_client_cert_used"] is (case in {"pair", "failed_pair"})
    assert root["is_redis"] is (case != "failed_pair")
    options = calls[0][1]
    assert options["use_tls"] is (case != "plain")
    assert bool(options["cert_file"]) is (case in {"pair", "partial_pair", "failed_pair"})
    assert bool(options["key_file"]) is (case in {"pair", "failed_pair"})
    assert all(peer.closes == 1 for peer in peers)
