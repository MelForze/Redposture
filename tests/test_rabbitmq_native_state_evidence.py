"""Native candidate proof, typed catalogues and scoped counts stay independent."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.rabbitmq_api import RabbitMQClient, RabbitMQCollection, RabbitMQResponse
from redposture_core.modules.rabbitmq import actions, render


def reply(data: Any, status: int = 200, **kwargs: Any) -> HttpResponse:
    return HttpResponse(status, json.dumps(data).encode(), kwargs.pop("headers", {}), **kwargs)


class Pool:
    def __init__(self, replies: list[HttpResponse]) -> None:
        self.replies = iter(replies)
        self.calls: list[dict[str, Any]] = []

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        return next(self.replies)


def client(pool: Any) -> RabbitMQClient:
    return RabbitMQClient(pool, host="qa.invalid", port=15672, scheme="http")


@pytest.mark.parametrize("path", ["vhosts", "users", "nodes", "queues", "exchanges"])
@pytest.mark.parametrize("bad", [None, {}, {"name": 12}])
def test_mixed_catalogue_preserves_valid_rows_and_marks_partial(path: str, bad: Any) -> None:
    pool = Pool([reply([{"name": "known", "vhost": "/"}, bad])])
    result = client(pool).collection("/api/" + path, limit=10, paginated=False)
    assert len(result.items) == 1 and result.items[0]["name"] == "known"
    assert result.truncated is True and result.status != "ok"
    assert result.error_detail
    line = render._section(
        "RABBITMQ\tqa\t15672\t", path, len(result.items), result.status, result.truncated, debug=False
    )
    assert "Count:1+" in line


@pytest.mark.parametrize("pages", [False, True, -1, "0", None])
def test_empty_page_needs_typed_nonnegative_page_count(pages: Any) -> None:
    result = client(Pool([reply({"items": [], "page_count": pages})])).collection("/api/vhosts", limit=10)
    assert result.status != "ok" and result.error_detail


def test_repeated_page_does_not_create_duplicate_objects_or_claim_completion() -> None:
    pool = Pool([reply({"items": [{"name": "known"}], "page_count": 2})] * 2)
    result = client(pool).collection("/api/vhosts", limit=10, page_size=1)
    assert result.items == [{"name": "known"}] and len(pool.calls) == 2
    assert result.truncated is True and result.status != "ok"
    assert "repeat" in result.error_detail.lower()


def test_malformed_row_does_not_shift_page_cursor_or_lose_valid_tail() -> None:
    pool = Pool(
        [
            reply({"items": [{"name": "first"}, None], "page_count": 2, "page": 1}),
            reply({"items": [{"name": "tail"}], "page_count": 2, "page": 2}),
        ]
    )
    result = client(pool).collection("/api/vhosts", limit=10, page_size=2)
    assert [row["name"] for row in result.items] == ["first", "tail"]
    assert result.truncated is True and result.status != "ok" and result.error_detail
    assert "page=2" in pool.calls[1]["url"]


@pytest.mark.parametrize("status", [401, 403, 429, 503])
def test_collection_retains_prefix_and_full_failed_read_reason(status: int) -> None:
    reason = "native read diagnostic " + "x" * 250
    pool = Pool([reply({"items": [{"name": "known"}], "page_count": 2}), reply({"reason": reason}, status)])
    result = client(pool).collection("/api/vhosts", limit=10)
    assert result.items == [{"name": "known"}] and result.truncated
    assert reason in result.error_detail and str(status) in result.error_detail


@pytest.mark.parametrize("tags", [[1], ["administrator", {}], None, True])
def test_malformed_identity_tags_are_not_a_verified_identity(tags: Any) -> None:
    assert actions._identity(RabbitMQResponse(200, data={"name": "reader", "tags": tags})) is None


@pytest.mark.parametrize("control", ["native_rejection", "any_basic", "generic401", "truncated", "transport"])
def test_native_positive_needs_independent_secret_control(monkeypatch: Any, control: str) -> None:
    seen: list[str] = []

    class Client:
        def __init__(self, secret: str) -> None:
            self.secret = secret

        def get(self, _path: str) -> RabbitMQResponse:
            seen.append(self.secret)
            if self.secret == "correct" or control == "any_basic":
                return RabbitMQResponse(200, data={"name": "reader", "tags": ["management"]})
            kwargs: dict[str, Any] = {}
            if control == "truncated":
                kwargs["truncated"] = True
            if control == "transport":
                kwargs["error"] = "reset while reading control"
            return RabbitMQResponse(
                401,
                data={"error": "not_authorised", "reason": "Not_Authorized"} if control != "generic401" else None,
                **kwargs,
            )

        def collection(self, _path: str, **_kwargs: Any) -> RabbitMQCollection:
            return RabbitMQCollection([], "denied", http_status=403)

    state = SimpleNamespace(client=lambda cred: Client(cred.password), anonymous_identity=None)
    monkeypatch.setattr(actions, "_state", lambda _ctx: state)
    row = actions.auth_record(
        SimpleNamespace(credential=SimpleNamespace(username="reader", password="correct")), {"is_rabbitmq": True}
    )
    assert row["provided_credentials_ok"] is (True if control == "native_rejection" else None)
    assert len(seen) == 2 and seen[0] == "correct" and seen[1] != "correct"
    assert row["credential_control"]["http_status"] == (200 if control == "any_basic" else 401)
    if control != "native_rejection":
        assert row.get("effective_username") is None and row["observed_username"] == "reader"
        assert row["credential_error"]


@pytest.mark.parametrize(
    "response",
    [
        RabbitMQResponse(401, data={"error": "not_authorised", "reason": "Not_Authorized"}),
        RabbitMQResponse(503, body=b"source unavailable"),
    ],
)
def test_new_candidate_cannot_inherit_previous_actor_rights_or_catalogue(
    monkeypatch: Any, response: RabbitMQResponse
) -> None:
    monkeypatch.setattr(
        actions, "_state", lambda _ctx: SimpleNamespace(client=lambda _cred: SimpleNamespace(get=lambda _: response))
    )
    prior = {
        "is_rabbitmq": True,
        "admin": True,
        "admin_status": "confirmed",
        "admin_evidence": {"endpoint": "/api/users"},
        "tags": ["administrator"],
        "effective_username": "old-admin",
        "enumeration": {"vhosts": {"items": [{"name": "old-private"}]}},
        "permissions": [{"vhost": "old-private"}],
        "permissions_status": "ok",
    }
    row = actions.auth_record(SimpleNamespace(credential=SimpleNamespace(username="reader", password="new")), prior)
    for field in [
        "admin",
        "admin_status",
        "admin_evidence",
        "tags",
        "effective_username",
        "enumeration",
        "permissions",
        "permissions_status",
    ]:
        assert field not in row, field


@pytest.mark.parametrize("bad", [{}, {"name": ""}, {"name": False}])
def test_malformed_users_catalogue_is_not_admin_proof(monkeypatch: Any, bad: Any) -> None:
    result = actions.check_admin(client(Pool([reply([bad])])))
    assert result["admin"] is None and result["admin_evidence"]["error_detail"]


@pytest.mark.parametrize("fault", ["truncated", "transport"])
def test_anonymous_gate_cannot_be_proven_by_incomplete401(monkeypatch: Any, fault: str) -> None:
    response = RabbitMQResponse(
        401,
        headers={"WWW-Authenticate": 'Basic realm="RabbitMQ Management"'},
        data={"error": "not_authorised"},
        truncated=fault == "truncated",
        error="read reset" if fault == "transport" else None,
    )
    source = SimpleNamespace(
        get=lambda *_a, **_kw: response,
        collection=lambda *_a, **_kw: RabbitMQCollection([], "response_limit", True, 401),
        base_url="http://qa.invalid",
    )
    state = SimpleNamespace(resolve=lambda: response, client=lambda: source, anonymous_identity=None)
    monkeypatch.setattr(actions, "_state", lambda _: state)
    record = actions.detect_record(SimpleNamespace(host="qa.invalid", port=15672))
    assert record["auth_required"] is None and record.get("anonymous") != "denied"


@pytest.mark.parametrize("value", ["False", 0, 1, None])
def test_invalid_node_booleans_remain_unknown_not_false(value: Any, monkeypatch: Any) -> None:
    source = SimpleNamespace(
        get=lambda *_a: RabbitMQResponse(404),
        collection=lambda *_a, **_kw: RabbitMQCollection(
            [{"name": "rabbit@qa", "running": value, "mem_alarm": value, "disk_free_alarm": value}], "ok"
        ),
    )
    monkeypatch.setattr(actions, "_read_client", lambda *_a: source)
    ctx = SimpleNamespace(args=SimpleNamespace(show_nodes=True, limit=10, page_size=10))
    row = actions.data_record(ctx, {"is_rabbitmq": True, "provided_credentials_ok": True})["enumeration"]["nodes"][
        "items"
    ][0]
    assert all(row[key] is None for key in ["running", "mem_alarm", "disk_free_alarm"])
    text = render._object_detail("nodes", row, debug=False)
    assert "(running:unknown)" in text and "None" not in text and "False" not in text


@pytest.mark.parametrize("value", [-1, True, "7", None])
def test_invalid_queue_counts_remain_unknown(value: Any, monkeypatch: Any) -> None:
    source = SimpleNamespace(
        get=lambda *_a: RabbitMQResponse(404),
        collection=lambda *_a, **_kw: RabbitMQCollection(
            [{"name": "q", "vhost": "/", "messages": value, "consumers": value}], "ok"
        ),
    )
    monkeypatch.setattr(actions, "_read_client", lambda *_a: source)
    ctx = SimpleNamespace(args=SimpleNamespace(show_queues=True, limit=10, page_size=10))
    row = actions.data_record(ctx, {"is_rabbitmq": True, "provided_credentials_ok": True})["enumeration"]["queues"][
        "items"
    ][0]
    assert row["messages"] is None and row["consumers"] is None
    text = render._object_detail("queues", row, debug=False)
    assert "(messages:unknown)" in text and "(consumers:unknown)" in text


@pytest.mark.parametrize(
    "body", [{"error": {}, "reason": "Not management user"}, {"error": "not_authorised", "reason": []}]
)
def test_malformed_rejection_body_remains_unknown_without_exception(monkeypatch: Any, body: dict[str, Any]) -> None:
    source = SimpleNamespace(get=lambda _: RabbitMQResponse(401, data=body))
    monkeypatch.setattr(actions, "_state", lambda _: SimpleNamespace(client=lambda _: source))
    row = actions.auth_record(SimpleNamespace(credential=SimpleNamespace(username="reader", password="correct")), {})
    assert row["provided_credentials_ok"] is None and row["credential_error"]


@pytest.mark.parametrize(
    "kind,bad",
    [
        ("queues", {"name": "q", "vhost": {}}),
        ("bindings", {"vhost": "/", "source": "", "destination": "q", "routing_key": "", "destination_type": {}}),
    ],
)
def test_malformed_identity_keys_are_not_hash_or_membership_errors(kind: str, bad: dict[str, Any]) -> None:
    result = client(Pool([reply([bad])])).collection("/api/" + kind, limit=10)
    assert result.status != "ok" and not result.items and result.error_detail


@pytest.mark.parametrize(
    "field,value,color",
    [
        ("running", "unknown", "orange"),
        ("memory alarm", "unknown", "orange"),
        ("messages", "unknown", "orange"),
        ("consumers", "unknown", "orange"),
        ("messages", "0", "bright_green"),
        ("messages", "3", "true_red"),
    ],
)
def test_metadata_count_unknown_palette_and_no_color(field: str, value: str, color: str, capsys: Any) -> None:
    from redposture_core.console import Console
    from tests.test_audit_output_contracts_extended import _RecordingConsole

    line = f"RABBITMQ\tqa\t15672\t object ({field}:{value})"
    painter = _RecordingConsole()
    assert render._render_colored_rabbitmq_line(painter, line)
    assert any(c == color and f"{field}:{value}" in text for text, c in painter.paint_calls), painter.paint_calls
    assert render._render_colored_rabbitmq_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out


def test_failed_resource_reason_is_complete_in_debug_only() -> None:
    reason = "full resource diagnostic " + "x" * 500
    row = {
        "host": "qa",
        "port": 15672,
        "enumeration": {
            "nodes": {"items": [], "status": "unexpected_response", "truncated": False, "error_detail": reason}
        },
    }
    assert reason not in "\n".join(render._format_detail_records(row, "txt", debug=False))
    assert reason in "\n".join(render._format_detail_records(row, "txt", debug=True))


def test_repeated_data_read_cannot_return_unrequested_old_catalogue(monkeypatch: Any) -> None:
    row = actions.data_record(
        SimpleNamespace(args=SimpleNamespace(show_nodes=True)),
        {
            "is_rabbitmq": True,
            "provided_credentials_ok": None,
            "enumeration": {"nodes": {"items": [{"name": "private"}]}},
            "cluster_id": "old-private",
        },
    )
    assert "enumeration" not in row and "cluster_id" not in row
