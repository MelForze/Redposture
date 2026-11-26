"""Finite actual producer/carrier follow-up.

These controls supply supported typed responses/session outcomes at module I/O
boundaries, then call actual producer, configured ledger and JSON paths. They
verify exact aliases, identity ownership and None/absence preservation only.
They are NOT independent vendor API, authentication, grant or native-RCE proof.
No sockets, broker actions, product stands or application RPCs are performed.
"""

from __future__ import annotations

import json
from contextlib import nullcontext
from importlib import import_module
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun, AuditHookContext


def _json_record(module: str, record: Any) -> dict[str, Any]:
    typed = (
        record if isinstance(record, AuditRecord) else AuditRecord.from_mapping(record, module=module, service=module)
    )
    text = json.dumps(typed.to_dict(), ensure_ascii=False)
    return json.loads(text)


def _ledger(module: str, rows: list[tuple[AuditCredentialRun, Any]]) -> dict[str, Any]:
    args = parse_args([module, "-t", "qa.invalid:1234", "--defcreds"])
    stage = import_module(f"redposture_core.modules.{module}.stage")
    spec = getattr(stage, f"build_{module}_spec")(args)
    records = [
        (
            credential,
            value if isinstance(value, AuditRecord) else AuditRecord.from_mapping(value, module=module, service=module),
        )
        for credential, value in rows
    ]
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
    return _json_record(module, runner._with_attempted_credentials(records[0][1], records, force=True))


@pytest.mark.parametrize("capability_fault", [False, True], ids=["complete", "capability-timeout"])
def test_airflow_resource_aliases_belong_to_the_actual_pair(monkeypatch: Any, capability_fault: bool) -> None:
    from redposture_core.modules.airflow import actions
    from redposture_core.modules.airflow.types import AirflowCapabilities, CredentialResult, ResourceAccess

    def verify(_factory: Any, _generation: str, username: str, password: str) -> CredentialResult:
        state = "invalid" if password == "bad" else "verification_unavailable" if password == "unavailable" else "valid"
        return CredentialResult(state=state, username=username, proof_surface="api")

    monkeypatch.setattr(actions, "verify_credential", verify)
    monkeypatch.setattr(
        actions, "_client_for", lambda ctx, **_kwargs: (ctx.credential.username, ctx.credential.password)
    )
    seen: list[tuple[str, str]] = []
    expected = {
        "one": {"dags": ("allowed", 7), "keys": ("denied", None), "connections": ("unknown", None)},
        "two": {"dags": ("allowed", 0), "keys": ("allowed", 3), "connections": ("denied", None)},
    }

    def classify(client: tuple[str, str], _generation: str) -> AirflowCapabilities:
        seen.append(client)
        if capability_fault and client[1] == "two":
            raise TimeoutError("resource timeout for second actor")
        return AirflowCapabilities(
            **{
                resource: ResourceAccess(status=access, count=count)
                for resource, (access, count) in expected[client[1]].items()
            }
        )

    monkeypatch.setattr(actions, "classify_capabilities", classify)
    rows = []
    for password in ("one", "two", "bad", "unavailable"):
        credential = AuditCredentialRun("same", password, source="default")
        ctx = SimpleNamespace(credential=credential)
        row = actions.auth_record(
            ctx, {"host": "qa.invalid", "port": 8080, "auth_required": True, "api_generation": "v1"}
        )
        rows.append((credential, row))
    final = _ledger("airflow", rows)
    for index, password in enumerate(("one", "two")):
        root = rows[index][1]
        carried = final["attempted_credentials"][index]
        assert carried["username"] == "same" and carried["password"] == password
        if capability_fault and password == "two":
            assert root["credential_capabilities"] == {"capability_error": "resource timeout for second actor"}
            assert carried["credential_capabilities"] == root["credential_capabilities"]
            continue
        for resource, (access, count) in expected[password].items():
            for suffix, value in (("access", access), ("count", count)):
                field = f"authenticated_{resource}_{suffix}"
                assert root[field] == value
                assert root["credential_capabilities"][field] == value
                assert carried["credential_capabilities"][field] == value
    for index, state in ((2, "invalid"), (3, "verification_unavailable")):
        assert rows[index][1]["credential_state"] == state
        assert "credential_capabilities" not in rows[index][1]
        assert "credential_capabilities" not in final["attempted_credentials"][index]
    assert seen == [("same", "one"), ("same", "two")]


@pytest.mark.parametrize("selected_execute", [False, True], ids=["selected-denied", "selected-confirmed"])
def test_clickhouse_count_and_selected_action_aliases_keep_their_actor(
    monkeypatch: Any, selected_execute: bool
) -> None:
    from redposture_core.modules.clickhouse import actions, stage

    class Client:
        def close(self) -> None:
            pass

    monkeypatch.setattr(actions, "_ch_transport_from_context", lambda _ctx: (None, None))
    monkeypatch.setattr(actions, "_query_rows", lambda *_args, **_kwargs: ([], None))

    def open_session(
        _protocol: str, _host: str, _port: int, _timeout: float, user: str, password: str, database: str, **_kwargs: Any
    ):
        if password == "unavailable":
            return None, actions._ChProbeError("connection reset", kind="transport")
        return actions._ChSession("http", Client(), user, password, database), None

    def metadata(session: Any, **kwargs: Any):
        assert kwargs["probe_execute"] is False
        return True, None, False, 2 if session.password == "one" else 0, None, None

    monkeypatch.setattr(actions, "_open_operational_session", open_session)
    monkeypatch.setattr(actions, "_collect_capabilities", metadata)
    state = actions.ClickHouseLifecycleState(auth_required=True)
    args = parse_args(["clickhouse", "-t", "qa.invalid:8123", "--defcreds", "--http"])
    options = stage._build_clickhouse_host_stage_options(args)
    contexts, rows = [], []
    try:
        for password in ("one", "two", "unavailable"):
            credential = AuditCredentialRun("same", password, source="default")
            ctx = SimpleNamespace(host="qa.invalid", port=8123, args=args, credential=credential, lifecycle_state=state)
            contexts.append(ctx)
            result = actions.authenticate_clickhouse(
                ctx, {"host": ctx.host, "port": ctx.port, "status": "auth_required"}, options
            )
            rows.append((credential, result))
        carried = _ledger("clickhouse", rows)
        for index, count in ((0, 2), (1, 0)):
            root = _json_record("clickhouse", rows[index][1])
            assert root["credential_capabilities"]["database_count"] == count
            assert root["credential_capabilities"]["execute_capability"] is None
            assert carried["attempted_credentials"][index]["credential_capabilities"]["database_count"] == count
            assert carried["attempted_credentials"][index]["credential_capabilities"]["execute_capability"] is None
        assert rows[2][1]["credential_capabilities"] == {}
        assert carried["attempted_credentials"][2]["credential_capabilities"] == {}

        # Supported action-result seam, not a real command or API truth fixture.
        def selected_actions(session: Any, **_kwargs: Any) -> dict[str, Any]:
            assert session.password == "one"
            return {"execute_capability": selected_execute, "database_count": 2}

        monkeypatch.setattr(actions, "_run_clickhouse_actions_on_session", selected_actions)
        selected = actions.collect_clickhouse_data(contexts[0], carried, options)
        final = _json_record("clickhouse", selected)
        assert "auth_attempts" not in final and "attempted_credentials" not in final
        own, peer, unknown = final["credential_attempts"]
        assert (own["password"], peer["password"], unknown["password"]) == ("one", "two", "unavailable")
        assert own["credential_capabilities"]["database_count"] == 2
        assert own["credential_capabilities"]["execute_capability"] is selected_execute
        assert peer["credential_capabilities"]["database_count"] == 0
        assert peer["credential_capabilities"]["execute_capability"] is None
        assert unknown["credential_capabilities"] == {} and unknown["ok"] is None
        assert final["credential_capabilities"]["execute_capability"] is selected_execute
    finally:
        state.close()


@pytest.mark.parametrize("count", [3, 0, None], ids=["count-nonempty", "count-empty", "count-unknown"])
def test_etcd_verified_wrapper_preserves_its_exact_count_alias(monkeypatch: Any, count: int | None) -> None:
    from redposture_core.modules.etcd import actions

    def request(_host: str, _port: int, _method: str, path: str, _timeout: float, **kwargs: Any):
        if path == "/version":
            return 200, '{"etcdserver":"3.5.14","etcdcluster":"3.5.0"}'
        if path == "/v2/keys?recursive=true":
            return 404, "{}"
        if path == "/v3/auth/status":
            return 200, '{"enabled":true}'
        if path == "/v3/auth/authenticate":
            return 200, '{"token":"verified-reader"}'
        if path == "/v3/kv/range":
            assert kwargs.get("auth_token") == "verified-reader"
            if kwargs.get("payload", {}).get("count_only"):
                return (
                    (503, '{"code":14,"message":"unavailable"}')
                    if count is None
                    else (200, json.dumps({"count": str(count)}))
                )
            return 403, '{"code":7,"message":"permission denied"}'
        raise AssertionError(path)

    monkeypatch.setattr(actions, "_http_json_request", request)
    result = actions._call_audit_etcd_host_with_stage_debug(
        "qa.invalid",
        2379,
        1,
        0,
        False,
        False,
        None,
        username="reader",
        password="secret",
        run_deep_checks=True,
        debug=False,
        debug_emit=None,
    )
    final = _json_record("etcd", result)
    assert final["provided_credentials_ok"] is True
    assert final["key_count"] == count
    assert final["credential_capabilities"]["key_count"] == count
    assert final["credential_attempts"][0]["credential_capabilities"]["key_count"] == count
    assert final["credential_capabilities"]["key_count_state"] == ("unknown" if count is None else "known")


@pytest.mark.parametrize("read_mode", ["basic_history", "unverified_token_read", "unverified_token_late_failure"])
def test_grafana_raw_typed_and_common_histories_keep_scope(monkeypatch: Any, read_mode: str) -> None:
    from redposture_core.modules.grafana import actions

    monkeypatch.setattr(actions, "_activate_grafana_transport", lambda _state: None)
    monkeypatch.setattr(
        actions,
        "_verify_credentials",
        lambda _h, _p, _t, _u, password: (
            (False, "native rejection")
            if password == "bad"
            else (None, "transport unavailable")
            if password == "unavailable"
            else (True, None)
        ),
    )
    monkeypatch.setattr(actions, "_verify_apitoken", lambda *_args: (None, "secret discrimination unavailable"))
    headers = []

    def fetch(*_args: Any, auth_header: str, **_kwargs: Any):
        headers.append(auth_header)
        if auth_header == actions._auth_header("same", "one"):
            return [], None, 200
        if auth_header == actions._auth_header("same", "two") or auth_header == "Bearer first":
            return [{"name": "metrics", "type": "prometheus"}], None, 200
        return None, "reader API denied", 403

    monkeypatch.setattr(actions, "_fetch_datasources", fetch)
    state = actions.GrafanaLifecycleState(host="qa.invalid", port=3000, scheme="http")
    args = SimpleNamespace(timeout=1, retries=0, defcreds=True, enum_cve=False, discover=False)
    options = {"show_datasources": True, "check_urls": []}
    rows, contexts = [], []
    try:
        credentials = (
            [
                AuditCredentialRun("same", password, source="default")
                for password in ("one", "two", "bad", "unavailable")
            ]
            if read_mode == "basic_history"
            else [
                AuditCredentialRun(token=token, source="provided")
                for token in (("first", "second") if read_mode.endswith("late_failure") else ("first",))
            ]
        )
        for credential in credentials:
            ctx = SimpleNamespace(host="qa.invalid", port=3000, args=args, credential=credential, lifecycle_state=state)
            contexts.append(ctx)
            record = actions.authenticate_grafana(
                ctx, {"is_grafana": True, "auth_required": True, "server_version": "13.0.0"}, options
            )
            rows.append((credential, record))
        if read_mode == "basic_history":
            common = _ledger("grafana", rows)
            assert all("ok" not in row for row in common["attempted_credentials"])
            for index, count in ((0, 0), (1, 1)):
                assert common["attempted_credentials"][index]["credential_capabilities"]["datasource_count"] == count
            for index in (2, 3):
                assert common["attempted_credentials"][index]["credential_capabilities"] == {}
            completed = actions.collect_grafana_data(contexts[0], common, options)
            final = _json_record("grafana", completed)
            for name in ("attempted_credentials", "auth_attempts", "credential_attempts"):
                history = final[name]
                assert [item["ok"] for item in history] == [True, True, False, None]
                assert [history[index]["credential_capabilities"]["datasource_count"] for index in (0, 1)] == [0, 1]
                assert all("credential_capabilities" not in history[index] for index in (2, 3))
            assert state.effective_password == "one"
        else:
            completed = actions.collect_grafana_data(contexts[-1], rows[-1][1], options)
            final = _json_record("grafana", completed)
            expected_count = None if read_mode.endswith("late_failure") else 1
            assert final["provided_credentials_ok"] is None
            assert final["credential_capabilities"] == {}
            assert final["datasource_count"] == expected_count
            assert final["request_capabilities"]["datasource_count"] == expected_count
            for name in ("attempted_credentials", "auth_attempts", "credential_attempts"):
                history = final[name]
                assert all(item["ok"] is None and "credential_capabilities" not in item for item in history)
                assert history[0]["request_capabilities"]["datasource_count"] == 1
                if read_mode.endswith("late_failure"):
                    assert history[1]["request_capabilities"]["datasource_count"] is None
                    assert final["datasources"] is None
            assert headers == (
                ["Bearer first", "Bearer second"] if read_mode.endswith("late_failure") else ["Bearer first"]
            )
    finally:
        state.close()


@pytest.mark.parametrize("cleanup_confirmed", [False, True], ids=["cleanup-unconfirmed", "cleanup-confirmed"])
def test_kafka_root_lifecycle_aliases_preserve_optional_own_probe(monkeypatch: Any, cleanup_confirmed: bool) -> None:
    from redposture_core.modules.kafka import actions

    class Session:
        transport_mode = "plaintext"

        def __init__(self, ok: bool | None):
            self.ok = ok

        def bootstrap(self, **_kwargs: Any):
            return self.ok, None if self.ok is True else "unverified"

        def fetch_metadata(self, **_kwargs: Any):
            return {"auth_required": False, "topic_map": {}}, None

        def close(self) -> None:
            pass

    calls = []
    expected = {"create": True, "delete": True if cleanup_confirmed else None, "cleanup_complete": cleanup_confirmed}
    monkeypatch.setattr(
        actions, "probe_topic_lifecycle", lambda *_args, **kwargs: calls.append(kwargs["password"]) or dict(expected)
    )
    for identity_ok, enabled in ((True, True), (True, False), (None, True)):
        monkeypatch.setattr(actions.KafkaSession, "open", lambda *_args, _ok=identity_ok, **_kwargs: Session(_ok))
        state = actions.KafkaLifecycleState(is_kafka=True, auth_required=True, transport_mode="plaintext")
        try:
            ctx = SimpleNamespace(
                host="qa.invalid",
                port=9092,
                args=SimpleNamespace(timeout=1, retries=0, probe_topic=enabled),
                lifecycle_state=state,
                credential=AuditCredentialRun("same", "owned-secret", source="provided"),
            )
            final = _json_record("kafka", actions.authenticate_kafka(ctx, {"status": "auth_required"}, {}))
            if identity_ok is True and enabled:
                assert final["provided_credentials_ok"] is True
                for field, value in expected.items():
                    assert final["credential_capabilities"]["topic_lifecycle"][field] is value
                assert final["topic_lifecycle"] == final["credential_capabilities"]["topic_lifecycle"]
            else:
                assert "topic_lifecycle" not in final
                assert "topic_lifecycle" not in final.get("credential_capabilities", {})
        finally:
            state.close()
    assert calls == ["owned-secret"]


@pytest.mark.parametrize("admin_truncated", [False, True], ids=["admin-complete", "admin-truncated"])
def test_minio_actual_admin_and_inventory_aliases_keep_pair_scope(monkeypatch: Any, admin_truncated: bool) -> None:
    from redposture_core.clients.minio_api import MinioResponse
    from redposture_core.modules.minio import actions

    class Client:
        scheme, access_key = "http", "same"

        def __init__(self, password: str):
            self.password = password

        def account_info(self, *, signed: bool = True):
            return MinioResponse(200, {}, b'{"AccountName":"qa"}', truncated=admin_truncated)

        def list_users(self, *, signed: bool = True):
            return MinioResponse(200, {}, b"{}", truncated=admin_truncated)

        def list_canned_policies(self, *, signed: bool = True):
            return MinioResponse(200, {}, b"{}", truncated=admin_truncated)

        def get_service_root(self, *, signed: bool = True):
            body = b"" if self.password == "two" else b"<Bucket><Name>owned</Name></Bucket>"
            return MinioResponse(
                200, {}, b"<ListAllMyBucketsResult><Buckets>" + body + b"</Buckets></ListAllMyBucketsResult>"
            )

        def list_objects_v2(self, bucket: str, **_kwargs: Any):
            assert bucket == "owned"
            return MinioResponse(
                200,
                {},
                b"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>one</Key><Size>1</Size></Contents></ListBucketResult>",
            )

    monkeypatch.setattr(actions, "_client_for", lambda ctx, _credential: Client(ctx.credential.password))
    monkeypatch.setattr(
        actions,
        "verify_credential",
        lambda client, **_kwargs: actions.CredentialResult(
            "invalid"
            if client.password == "bad"
            else "verification_unavailable"
            if client.password == "unavailable"
            else "valid",
            "same",
        ),
    )
    rows = []
    for password in ("one", "two", "bad", "unavailable"):
        credential = AuditCredentialRun("same", password, source="default")
        ctx = SimpleNamespace(
            host="qa.invalid",
            port=9000,
            lifecycle_state=None,
            credential=credential,
            args=SimpleNamespace(show_buckets=True, show_objects=True, bucket=None),
        )
        row = actions.auth_record(ctx, {"host": ctx.host, "port": ctx.port, "is_minio": True, "auth_required": True})
        rows.append((credential, row))
    final = _ledger("minio", rows)
    for index, count in ((0, 1), (1, 0)):
        row = final["attempted_credentials"][index]
        assert row["password"] == ("one" if index == 0 else "two")
        assert row["credential_state"] == "valid"
        cap = row["credential_capabilities"]
        assert cap["admin_capability"] == ("unknown" if admin_truncated else "confirmed")
        assert cap["bucket_count"] == cap["objects_count"] == count
        root_cap = _json_record("minio", rows[index][1])["credential_capabilities"]
        if admin_truncated:
            assert root_cap["admin_evidence"]["diagnostics"]["list_users"]["truncated"] is True
        else:
            assert "diagnostics" not in root_cap["admin_evidence"]
    for index, state in ((2, "invalid"), (3, "verification_unavailable")):
        assert final["attempted_credentials"][index]["credential_state"] == state
        assert "credential_capabilities" not in final["attempted_credentials"][index]


@pytest.mark.parametrize("privilege_failure", [False, True], ids=["privilege-complete", "privilege-failure"])
def test_postgres_attempted_privilege_aliases_keep_own_verified_session(
    monkeypatch: Any, privilege_failure: bool
) -> None:
    from redposture_core.modules.postgres import actions, stage

    def startup(sock: dict[str, str], *, username: str, password: str, **_kwargs: Any):
        sock["password"] = password
        return actions._PgSession(
            auth_required=True,
            auth_method="scram-sha-256",
            server_version="16.4",
            credential_verified=None if password == "unavailable" else True,
        )

    calls = []

    def privileges(sock: dict[str, str], *, probe_readable_table_sample: bool):
        assert probe_readable_table_sample is False
        calls.append(sock["password"])
        if privilege_failure and sock["password"] == "two":
            raise OSError("privilege query interrupted")
        allowed = sock["password"] == "one"
        return allowed, allowed, allowed, None, None

    monkeypatch.setattr(actions, "_pg_open_socket", lambda *_args, **_kwargs: nullcontext({}))
    monkeypatch.setattr(actions, "_pg_startup_and_auth", startup)
    monkeypatch.setattr(actions, "_collect_postgres_privileges", privileges)
    monkeypatch.setattr(actions, "_pg_query_databases", lambda _sock: ([], None))
    monkeypatch.setattr(actions, "_pg_server_implementation", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(actions, "_pg_send_terminate", lambda _sock: None)
    rows = []
    for password in ("one", "two", "unavailable"):
        credential = AuditCredentialRun("same", password, source="default")
        ctx = AuditHookContext(
            SimpleNamespace(timeout=1, retries=0, defcreds=True), None, "qa.invalid", 5432, credential
        )
        rows.append((credential, stage._postgres_probe_credential(ctx)))
    final = _ledger("postgres", rows)
    own, peer, unknown = final["attempted_credentials"]
    assert own["credential_capabilities"]["superuser"] is True
    assert own["credential_capabilities"]["can_execute_commands"] is True
    if privilege_failure:
        assert "superuser" not in peer["credential_capabilities"]
        assert "can_execute_commands" not in peer["credential_capabilities"]
        assert "privilege query interrupted" in peer["credential_capabilities"]["query_error"]
    else:
        assert peer["credential_capabilities"]["superuser"] is False
        assert peer["credential_capabilities"]["can_execute_commands"] is False
    assert unknown["credential_capabilities"] == {}
    assert [item["password"] for item in (own, peer, unknown)] == ["one", "two", "unavailable"]
    assert calls == ["one", "two"]


@pytest.mark.parametrize(
    "method_status,grpc_status,expected_access",
    [
        ("ok", 0, "authenticated"),
        ("grpc_error", 7, "auth_required"),
        ("grpc_error", 16, "auth_required"),
        ("grpc_error", 12, "unsupported"),
        ("error", None, "unknown"),
        ("unsupported", None, "unsupported"),
        (None, None, "not_tested"),
    ],
    ids=["ok0", "denied7", "rejected16", "unsupported12", "transport", "helper-unsupported", "not-requested"],
)
def test_grpc_final_explicit_method_result_is_not_identity_proof(
    monkeypatch: Any, method_status: str | None, grpc_status: int | None, expected_access: str
) -> None:
    from redposture_core.modules.grpc import actions

    monkeypatch.setattr(
        actions,
        "_detect_grpc_target",
        lambda *_args, **_kwargs: {
            "status": "detected",
            "auth_required": None,
            "is_grpc": True,
            "transport_mode": "plaintext",
            "protocol_flavor": "grpc",
            "health_access": "anonymous",
            "health_supported": True,
            "reflection_access": "unsupported",
            "reflection_enabled": False,
        },
    )
    monkeypatch.setattr(
        actions,
        "_health_check_call",
        lambda *_args, **_kwargs: {
            "grpc_status": 0,
            "health_supported": True,
            "serving_status": "SERVING",
            "call": {"is_grpc": True},
        },
    )
    monkeypatch.setattr(
        actions, "_reflection_capability_call", lambda *_args, **_kwargs: {"grpc_status": 12, "call": {"is_grpc": True}}
    )
    monkeypatch.setattr(
        actions,
        "_reflection_list_services_call",
        lambda *_args, **_kwargs: {"grpc_status": 12, "reflection_enabled": False, "services": []},
    )
    calls = []

    def invoke(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs.get("authorization"))
        assert method_status is not None
        return {
            "path": "/qa.Inventory/Get",
            "status": method_status,
            "grpc_status": grpc_status,
            "response": {"status": "arbitrary-application-content"} if method_status == "ok" else None,
        }

    monkeypatch.setattr(actions, "_invoke_unary_method", invoke)
    record = actions._audit_grpc_host(
        "qa.invalid",
        50051,
        1,
        0,
        token="known-candidate",
        username=None,
        password=None,
        defcreds=False,
        preferred_scheme="http",
        run_deep_checks=True,
        invoke_path="/qa.Inventory/Get" if method_status is not None else None,
        invoke_request_json={},
    )
    final = _json_record("grpc", record)
    assert final["invoke_access"] == expected_access
    assert final["provided_credentials_ok"] is (False if grpc_status == 16 else None)
    assert calls == (["Bearer known-candidate"] if method_status is not None else [])
    if method_status is None:
        assert final["invoke_result"] is None
    else:
        assert final["invoke_result"]["status"] == method_status
        assert final["invoke_result"]["grpc_status"] == grpc_status
        if method_status == "ok":
            assert final["invoke_result"]["response"]["status"] == "arbitrary-application-content"
