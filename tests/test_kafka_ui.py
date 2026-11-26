"""Network regressions for Kafka UI detection on the Kafka command."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.kafka import render as kafka_render
from redposture_core.modules.kafka import ui


def test_ui_discover_caps_message_response_before_body_is_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    class Pool:
        def __init__(self) -> None:
            self.calls: list[dict[str, object]] = []

        def request(self, _method: str, _url: str, **kwargs: object) -> HttpResponse:
            self.calls.append(kwargs)
            return HttpResponse(status=200, body=b"x" * 100, headers={}, truncated=True)

    monkeypatch.setattr(
        ui,
        "_get",
        lambda *_args, **_kwargs: HttpResponse(
            status=200, body=b'[{"name":"qa","brokerCount":1,"topicCount":1}]', headers={}
        ),
    )
    pool = Pool()
    result = ui.collect_ui(
        SimpleNamespace(
            args=SimpleNamespace(discover=True, discover_max_bytes=100, discover_time=30),
            discovery_started_at=time.monotonic(),
        ),
        {"status": "open_no_auth"},
        SimpleNamespace(ui_base="http://qa", ui_http=pool, ui_cookie="", ui_vendor="provectus"),
        {"dump": True, "query_topic": "orders"},
    )
    assert result["ui_dump_partial"] is True
    assert result["ui_dump_records"][0]["error"] == "byte_budget"
    assert pool.calls[0]["response_size_cap"] <= 100
    assert pool.calls[0]["retries"] == 0


def test_ui_discover_budget_exhausted_on_cluster_catalog_is_partial_without_stage_error() -> None:
    class Pool:
        def request(self, _method: str, _url: str, **kwargs: object) -> HttpResponse:
            assert kwargs["response_size_cap"] == 10
            return HttpResponse(status=200, body=b"x" * 10, headers={}, truncated=True)

    result = ui.collect_ui(
        SimpleNamespace(
            args=SimpleNamespace(discover=True, discover_max_bytes=10, discover_time=30),
            discovery_started_at=time.monotonic(),
        ),
        {"status": "open_no_auth"},
        SimpleNamespace(ui_base="http://qa", ui_http=Pool(), ui_cookie="", ui_vendor="provectus"),
        {"dump": True},
    )
    assert result["ui_dump_partial"] is True
    assert result["ui_discovery_budget_reason"] == "byte_budget"
    assert result.get("error") is None


def test_ui_discovery_uses_fifteen_minutes_instead_of_legacy_dump_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [1.0]
    monkeypatch.setattr(ui, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(
        ui,
        "_get",
        lambda *_a, **_k: HttpResponse(status=200, body=b'[{"name":"qa","brokerCount":1,"topicCount":1}]', headers={}),
    )
    calls = []

    def read(*_args, **_kwargs):
        calls.append(len(calls))
        clock[0] = 401.0
        return (
            [{"partition": 0, "offset": len(calls), "value": "safe"}],
            True,
            None,
            "next" if len(calls) == 1 else None,
            True,
        )

    monkeypatch.setattr(ui, "_read_ui_messages", read)
    result = ui.collect_ui(
        SimpleNamespace(args=SimpleNamespace(discover=True), discovery_started_at=1.0),
        {"status": "open_no_auth"},
        SimpleNamespace(ui_base="http://qa", ui_http=object(), ui_cookie="", ui_vendor="kafbat"),
        {"dump": True, "query_topic": "orders"},
    )
    assert len(calls) == 2
    assert result["ui_dump_records"][0]["complete"] is True
    assert result["ui_dump_partial"] is False


@pytest.mark.parametrize("discover", [False, True])
def test_ui_discovery_byte_budget_is_independent_of_ordinary_dump_cap(
    monkeypatch: pytest.MonkeyPatch, discover: bool
) -> None:
    monkeypatch.setattr(ui, "_MAX_DUMP_BYTES", 8)
    monkeypatch.setattr(
        ui,
        "_get",
        lambda *_a, **_k: HttpResponse(status=200, body=b'[{"name":"qa","brokerCount":1,"topicCount":1}]', headers={}),
    )
    monkeypatch.setattr(
        ui,
        "_read_ui_messages",
        lambda *_a, **_k: ([{"partition": 0, "offset": 0, "value": "safe"}], True, None, None, True),
    )
    result = ui.collect_ui(
        SimpleNamespace(args=SimpleNamespace(discover=discover)),
        {"status": "open_no_auth"},
        SimpleNamespace(ui_base="http://qa", ui_http=object(), ui_cookie="", ui_vendor="kafbat"),
        {"dump": True, "query_topic": "orders"},
    )
    assert result["ui_dump_records"][0]["complete"] is discover
    assert result["ui_dump_partial"] is (not discover)


def test_kafbat_message_cursor_follows_pages_without_repeating() -> None:
    calls: list[str] = []

    class Pool:
        def request(self, _method: str, url: str, **_kwargs: object) -> HttpResponse:
            calls.append(url)
            cursor = parse_qs(urlsplit(url).query).get("cursor")
            event = {
                "type": "MESSAGE",
                "message": {
                    "partition": 0,
                    "offset": 0 if not cursor else 1,
                    "value": "first" if not cursor else "second",
                },
            }
            done = {"type": "DONE", "cursor": {"id": "next" if not cursor else ""}}
            return HttpResponse(
                status=200,
                body=("\n".join("data: " + json.dumps(item) for item in (event, done)) + "\n").encode(),
                headers={"Content-Type": "text/event-stream"},
            )

    first = ui._read_ui_messages(Pool(), "http://qa", "cluster", "topic", vendor="kafbat", cookie="", limit=10)
    second = ui._read_ui_messages(
        Pool(), "http://qa", "cluster", "topic", vendor="kafbat", cookie="", limit=10, cursor=first[3]
    )
    assert [first[0][0]["value"], second[0][0]["value"]] == ["first", "second"]
    assert first[3] == "next"
    assert second[3] is None
    assert len(calls) == 2
    assert "cursor=next" in calls[1]


def test_repeated_kafka_ui_cursor_does_not_duplicate_message(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ui,
        "_get",
        lambda *_args, **_kwargs: HttpResponse(
            status=200, body=b'[{"name":"qa","brokerCount":1,"topicCount":1}]', headers={}
        ),
    )
    calls = 0

    def read(*_args: object, **_kwargs: object) -> tuple[list[dict[str, object]], bool, None, str, bool]:
        nonlocal calls
        calls += 1
        return ([{"partition": 0, "offset": calls, "value": f"value-{calls}"}], True, None, "repeat", True)

    monkeypatch.setattr(ui, "_read_ui_messages", read)
    result = ui.collect_ui(
        SimpleNamespace(),
        {"status": "open_no_auth"},
        SimpleNamespace(ui_base="http://qa", ui_http=object(), ui_cookie="", ui_vendor="kafbat"),
        {"dump": True, "query_topic": "topic"},
    )
    assert calls == 2
    assert result["ui_dump_records"][0]["messages"] == [
        {"partition": 0, "offset": 1, "value": "value-1"},
        {"partition": 0, "offset": 2, "value": "value-2"},
    ]
    assert result["ui_dump_records"][0]["error"] == "Kafka UI repeated a message cursor"
    assert result["ui_dump_records"][0]["complete"] is False
    assert result["ui_dump_partial"] is True


def test_show_topics_without_count_stops_on_repeated_page(monkeypatch: pytest.MonkeyPatch) -> None:
    pages: list[str] = []

    def get(_pool: object, _base: str, path: str, **_kwargs: object) -> HttpResponse:
        if path == "/api/clusters":
            value: object = [{"name": "qa", "status": "online"}]
        else:
            pages.append(path)
            value = [{"name": f"topic-{index}"} for index in range(200)]
        return HttpResponse(status=200, body=json.dumps(value).encode(), headers={})

    monkeypatch.setattr(ui, "_get", get)
    result = ui.collect_ui(
        SimpleNamespace(),
        {"status": "open_no_auth"},
        SimpleNamespace(ui_base="http://qa", ui_http=object(), ui_cookie="", ui_vendor="kafbat"),
        {"show_topics": True},
    )
    assert len(result["ui_topics"]) == 200
    assert result["ui_topics_partial"] is True
    assert len(pages) == 2


def test_show_topics_without_count_reads_all_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    names = [f"topic-{index}" for index in range(1205)]

    def get(_pool: object, _base: str, path: str, **_kwargs: object) -> HttpResponse:
        if path == "/api/clusters":
            value: object = [{"name": "qa", "status": "online"}]
        else:
            page = int(parse_qs(urlsplit(path).query)["page"][0])
            value = [{"name": name} for name in names[(page - 1) * 200 : page * 200]]
        return HttpResponse(status=200, body=json.dumps(value).encode(), headers={})

    monkeypatch.setattr(ui, "_get", get)
    result = ui.collect_ui(
        SimpleNamespace(),
        {"status": "open_no_auth"},
        SimpleNamespace(ui_base="http://qa", ui_http=object(), ui_cookie="", ui_vendor="kafbat"),
        {"show_topics": True},
    )
    assert len(result["ui_topics"]) == 1205
    assert result["ui_topics_partial"] is False


def test_show_consumer_groups_reads_all_pages(monkeypatch: pytest.MonkeyPatch) -> None:
    groups = [f"group-{index}" for index in range(205)]

    def get(_pool: object, _base: str, path: str, **_kwargs: object) -> HttpResponse:
        if path == "/api/clusters":
            value: object = [{"name": "qa", "status": "online"}]
        else:
            page = int(parse_qs(urlsplit(path).query)["page"][0])
            value = {"consumerGroups": [{"groupId": group} for group in groups[(page - 1) * 100 : page * 100]]}
        return HttpResponse(status=200, body=json.dumps(value).encode(), headers={})

    monkeypatch.setattr(ui, "_get", get)
    result = ui.collect_ui(
        SimpleNamespace(),
        {"status": "open_no_auth"},
        SimpleNamespace(ui_base="http://qa", ui_http=object(), ui_cookie="", ui_vendor="kafbat"),
        {"show_consumer_groups": True},
    )
    assert len(result["ui_consumer_groups"]) == 205
    assert result["ui_consumer_groups_partial"] is False


class _UiHandler(BaseHTTPRequestHandler):
    mode = "ui"
    posts = 0
    message_count = 2

    def log_message(self, *_args: object) -> None:
        return

    def _send(
        self,
        status: int,
        value: object,
        *,
        headers: dict[str, str] | None = None,
        content_type: str = "application/json",
    ) -> None:
        body = json.dumps(value).encode() if not isinstance(value, bytes) else value
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, item in (headers or {}).items():
            self.send_header(key, item)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0].removeprefix("/prefix")
        if self.mode == "foreign":
            self._send(200, {"version": "1.2.3", "name": "other"})
        elif path == "/api/info":
            if self.mode == "real_protected" and "session=ok" not in self.headers.get("Cookie", ""):
                self._send(302, b"", headers={"Location": "/login"})
                return
            brand = "Provectus Kafka UI" if self.mode == "provectus" else "Kafbat UI"
            self._send(200, {"build": {"version": "1.4.2", "commitId": "abc123"}, "name": brand})
        elif path == "/api/config/authentication":
            if self.mode == "provectus":
                self._send(404, {})
            else:
                self._send(200, {"authType": "LOGIN_FORM"})
        elif path == "/api/authorization":
            if self.mode == "protected" and "session=ok" not in self.headers.get("Cookie", ""):
                self._send(401, {"message": "Unauthorized"})
                return
            logged_in = "session=ok" in self.headers.get("Cookie", "")
            self._send(200, {"rbacEnabled": False, "userInfo": {"username": "admin"} if logged_in else None})
        elif path == "/api/clusters":
            if "session=ok" not in self.headers.get("Cookie", ""):
                if self.mode == "real_protected":
                    self._send(302, b"", headers={"Location": "/login"})
                else:
                    self._send(401, {"message": "Unauthorized"})
            else:
                self._send(200, [{"name": "local", "brokerCount": 1, "topicCount": 2, "readOnly": False}])
        elif path == "/api/clusters/local/topics":
            self._send(200, {"topics": [{"name": "events"}]})
        elif path == "/api/clusters/local/topics/events":
            self._send(
                200,
                {"partitions": [{"partition": 1, "offsetMin": 0, "offsetMax": self.message_count}]},
            )
        elif path == "/api/clusters/local/brokers":
            self._send(200, [{"id": 1, "host": "broker"}])
        elif path == "/api/clusters/local/consumer-groups":
            self._send(200, [{"groupId": "workers"}])
        elif path == "/api/clusters/local/consumer-groups/paged":
            self._send(200, {"consumerGroups": [{"groupId": "workers"}]})
        elif path in {
            "/api/clusters/local/topics/events/messages",
            "/api/clusters/local/topics/events/messages/v2",
        }:
            if self.mode == "real_protected" and "session=ok" not in self.headers.get("Cookie", ""):
                self._send(302, b"", headers={"Location": "/login"})
                return
            if path.endswith("/v2") != (self.mode != "provectus"):
                self._send(404, {})
                return
            query = parse_qs(urlsplit(self.path).query)
            requested = int(query.get("limit", ["10"])[0])
            start = int(query.get("seekTo", ["1::0"])[0].split("::")[-1])
            events = [
                {"type": "MESSAGE", "message": {"partition": 1, "offset": n, "value": f"event-{n}"}}
                for n in range(start, min(start + requested, self.message_count))
            ] + [{"type": "DONE"}]
            body = "\n\n".join("data:" + json.dumps(event) for event in events).encode() + b"\n\n"
            self._send(200, body, content_type="text/event-stream;charset=UTF-8")
        elif path == "/login":
            if self.mode == "real_protected":
                self._send(200, b"<!doctype html><html><head><title>Kafbat UI</title></head></html>")
                return
            self._send(
                200,
                b'<form method="post" action="/login"><input name="username">'
                b'<input name="password"><input name="_csrf" value="token"></form>',
                headers={"Set-Cookie": "session=start; Path=/"},
            )
        else:
            self._send(404, {})

    def do_POST(self) -> None:
        type(self).posts += 1
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        fields = parse_qs(body.decode())
        if self.mode == "limited":
            self._send(429, {"message": "Too many requests"})
            return
        if self.mode == "forbidden":
            self._send(403, {"message": "CSRF denied"})
            return
        if (
            self.path.endswith("/login")
            and fields.get("username") == ["admin"]
            and fields.get("password") == ["admin"]
            and (fields.get("_csrf") == ["token"] or self.mode == "real_protected")
        ):
            self._send(302, b"", headers={"Location": "/", "Set-Cookie": "session=ok; Path=/"})
        else:
            self._send(302, b"", headers={"Location": "/login?error"})


@pytest.fixture
def ui_server() -> Generator[tuple[str, type[_UiHandler]], None, None]:
    handler = type("Handler", (_UiHandler,), {"mode": "ui", "posts": 0, "message_count": 2})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"127.0.0.1:{server.server_port}", handler
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "redposture.py", "kafka", *args, "--timeout", "0.5"],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=20,
    )


def test_host_port_auto_detects_ui_and_reads_inventory(ui_server: tuple[str, type[_UiHandler]]) -> None:
    target, handler = ui_server
    result = _run(
        "-t",
        target,
        "-u",
        "admin",
        "-p",
        "admin",
        "--show-clusters",
        "--show-topics",
        "--show-brokers",
        "--show-consumer-groups",
    )
    assert result.returncode == 0, result.stderr
    assert "Kafbat UI" in result.stdout
    assert "admin:admin" in result.stdout
    assert "Clusters Enumeration" in result.stdout
    assert "Topics Enumeration" in result.stdout
    assert "Brokers Enumeration" in result.stdout
    assert "Consumer Groups Enumeration" in result.stdout
    assert handler.posts == 1


def test_url_prefix_and_json_are_preserved(ui_server: tuple[str, type[_UiHandler]], tmp_path: Path) -> None:
    target, _ = ui_server
    result = _run("-t", f"http://{target}/prefix", "-u", "admin", "-p", "admin", "--format", "json")
    assert result.returncode == 0, result.stderr
    record = json.loads(result.stdout.splitlines()[-1])
    assert record["is_kafka_ui"] is True
    assert record["detection_status"] == "confirmed"
    assert record["ui_base"] == f"http://{target}/prefix"
    assert "\x1b[" not in result.stdout
    output = tmp_path / "kafka-ui.txt"
    text_result = _run("-t", f"http://{target}/prefix", "-u", "admin", "-p", "admin", "-o", str(output))
    assert text_result.returncode == 0, text_result.stderr
    assert "Kafbat UI" in output.read_text()
    assert "\x1b[" not in output.read_text()


def test_foreign_http_response_does_not_trigger_login(ui_server: tuple[str, type[_UiHandler]]) -> None:
    target, handler = ui_server
    handler.mode = "foreign"
    result = _run("-t", target, "-u", "admin", "-p", "admin")
    assert "Kafka UI" not in result.stdout
    assert handler.posts == 0


def test_provectus_without_new_auth_config_is_detected(ui_server: tuple[str, type[_UiHandler]]) -> None:
    target, handler = ui_server
    handler.mode = "provectus"
    result = _run("-t", target, "-u", "admin", "-p", "admin", "--no-color")
    assert result.returncode == 0, result.stderr
    assert "Provectus Kafka UI" in result.stdout
    assert "[+] admin:admin" in result.stdout
    assert "\x1b[" not in result.stdout


def test_protected_kafbat_still_detected_by_login_form(ui_server: tuple[str, type[_UiHandler]]) -> None:
    target, handler = ui_server
    handler.mode = "protected"
    result = _run("-t", target, "-u", "admin", "-p", "admin", "--no-color")
    assert result.returncode == 0, result.stderr
    assert "Kafbat UI" in result.stdout
    assert "[+] admin:admin" in result.stdout


def test_real_kafbat_spa_login_with_redirected_api_info(ui_server: tuple[str, type[_UiHandler]]) -> None:
    target, handler = ui_server
    handler.mode = "real_protected"
    result = _run("-t", target, "-u", "admin", "-p", "admin", "--show-clusters", "--format", "json")
    assert result.returncode == 0, result.stderr
    record = json.loads(result.stdout.splitlines()[-1])
    assert record["is_kafka_ui"] is True
    assert record["ui_vendor"] == "kafbat"
    assert record["status"] == "valid_credentials"
    assert record["version"] == "1.4.2"
    assert record["cluster_count"] == 1
    assert handler.posts == 1


@pytest.mark.parametrize("mode", ["real_protected", "provectus"])
def test_ui_dump_reads_bounded_messages_and_no_write(ui_server: tuple[str, type[_UiHandler]], mode: str) -> None:
    target, handler = ui_server
    handler.mode = mode
    credentials = ("-u", "admin", "-p", "admin")
    result = _run("-t", target, *credentials, "--topic", "events", "--dump", "2", "--no-color")
    assert result.returncode == 0, result.stderr
    assert "Dump Topic local/events (messages:2)" in result.stdout
    assert "partition:1 offset:0 value:event-0" in result.stdout
    assert "partition:1 offset:1 value:event-1" in result.stdout
    assert "\x1b[" not in result.stdout
    assert handler.posts == 1
    structured = _run("-t", target, *credentials, "--topic", "events", "--dump", "2", "-f", "json")
    record = json.loads(structured.stdout.splitlines()[-1])
    assert record["ui_dump_records"][0]["messages"][1]["value"] == "event-1"
    assert record["ui_dump_records"][0]["complete"] is True
    assert record["ui_dump_partial"] is False
    assert "\x1b[" not in structured.stdout


def test_provectus_legacy_reads_all_1205_messages_by_offset(
    ui_server: tuple[str, type[_UiHandler]],
) -> None:
    target, handler = ui_server
    handler.mode = "provectus"
    handler.message_count = 1205
    result = _run(
        "-t",
        target,
        "-u",
        "admin",
        "-p",
        "admin",
        "--topic",
        "events",
        "--dump",
        "--max-messages",
        "1300",
        "-f",
        "json",
    )
    assert result.returncode == 0, result.stderr
    record = json.loads(result.stdout.splitlines()[-1])
    messages = record["ui_dump_records"][0]["messages"]
    assert len(messages) == 1205
    assert [message["offset"] for message in messages] == list(range(1205))
    assert record["ui_dump_records"][0]["complete"] is True
    assert record["ui_dump_partial"] is False
    assert "\x1b[" not in result.stdout
    text_result = _run("-t", target, "-u", "admin", "-p", "admin", "--topic", "events", "--dump", "--no-color")
    assert "UI Export (messages:1205)" in text_result.stdout
    assert "Dump coverage:partial" not in text_result.stdout
    assert "\x1b[" not in text_result.stdout


def test_provectus_dump_streams_without_duplicates(ui_server: tuple[str, type[_UiHandler]]) -> None:
    target, handler = ui_server
    handler.mode = "provectus"
    handler.message_count = 1205
    command = (
        "-t",
        target,
        "-u",
        "admin",
        "-p",
        "admin",
        "--topic",
        "events",
        "--dump",
        "-f",
        "json",
        "--no-color",
    )
    first = _run(*command)
    assert first.returncode == 0, first.stderr
    record = json.loads(first.stdout.splitlines()[-1])
    result = record["ui_export"]
    assert result["count"] == 1205
    assert result["partial"] is False
    assert record["ui_dump_records"] == []
    second = _run(*command)
    assert second.returncode == 0, second.stderr
    resumed = json.loads(second.stdout.splitlines()[-1])["ui_export"]
    assert resumed["count"] == 1205
    rows = [json.loads(line) for line in Path(result["path"]).read_text().splitlines()]
    assert [row["value"]["offset"] for row in rows] == list(range(1205))
    assert len({(row["value"]["partition"], row["value"]["offset"]) for row in rows}) == 1205
    assert "\x1b[" not in Path(result["path"]).read_text()
    text_result = _run("-t", target, "-u", "admin", "-p", "admin", "--topic", "events", "--dump", "--no-color")
    assert "UI Export (messages:1205)" in text_result.stdout
    assert "\x1b[" not in text_result.stdout


def test_ui_full_export_uses_airflow_count_and_value_palette() -> None:
    class PaintConsole:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def _paint(self, value: str, color: str, _stream: object) -> str:
            self.calls.append((value, color))
            return value

        def plain(self, _value: str) -> None:
            pass

    console = PaintConsole()
    line = "KAFKA\t127.0.0.1\t18099\t [*] UI Export (messages:1205) (file:/tmp/qa.jsonl)"
    assert kafka_render._render_colored_kafka_line(console, line)
    assert any("messages:1205" in value and color == "true_red" for value, color in console.calls)
    assert any("file:/tmp/qa.jsonl" in value and color == "orange" for value, color in console.calls)
    console.calls.clear()
    assert kafka_render._render_colored_kafka_line(
        console, "KAFKA\t127.0.0.1\t18099\t [*] Topics coverage:partial (reason:repeated page)"
    )
    assert any("coverage:partial" in value and color == "orange" for value, color in console.calls)
    record = {
        "is_kafka_ui": True,
        "host": "qa",
        "port": 8080,
        "ui_export": {"count": 1, "path": "/tmp/\x1b[31mqa.jsonl", "partial": True, "reason": "\x1b[31mHTTP 429"},
    }
    assert all("\x1b[" not in item for item in kafka_render._format_ui_detail_records(record, "txt"))


def test_provectus_offset_pages_cover_multiple_partitions_without_duplicates(monkeypatch: pytest.MonkeyPatch) -> None:
    class Pool:
        def request(self, _method: str, url: str, **_kwargs: object) -> HttpResponse:
            if "/v2?" in url:
                return _response(404, {})
            query = parse_qs(urlsplit(url).query)
            positions = {0: 0, 1: 5}
            for seek in query.get("seekTo", []):
                partition, offset = seek.split("::")
                positions[int(partition)] = int(offset)
            events = [
                {"type": "MESSAGE", "message": {"partition": part, "offset": offset, "value": "v"}}
                for part, offset in positions.items()
                if offset < (3 if part == 0 else 8)
            ] + [{"type": "DONE"}]
            return HttpResponse(
                200,
                ("\n\n".join("data:" + json.dumps(event) for event in events) + "\n\n").encode(),
                {"Content-Type": "text/event-stream"},
            )

    def get(_pool: object, _base: str, path: str, **_kw: object) -> HttpResponse:
        if path == "/api/clusters":
            return _response(200, [{"name": "qa", "brokerCount": 1}])
        return _response(
            200,
            {
                "partitions": [
                    {"partition": 0, "offsetMin": 0, "offsetMax": 3},
                    {"partition": 1, "offsetMin": 5, "offsetMax": 8},
                ]
            },
        )

    monkeypatch.setattr(ui, "_get", get)
    state = SimpleNamespace(ui_base="http://qa", ui_http=Pool(), ui_cookie="", ui_vendor="provectus")
    result = ui.collect_ui(SimpleNamespace(), {"status": "open_no_auth"}, state, {"dump": True, "query_topic": "t"})
    dump = result["ui_dump_records"][0]
    assert [(m["partition"], m["offset"]) for m in dump["messages"]] == [(0, 0), (1, 5), (0, 1), (1, 6), (0, 2), (1, 7)]
    assert dump["complete"] is True
    assert result["ui_dump_partial"] is False


def test_ui_dump_walks_all_topic_pages_beyond_old_ten_topic_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    class Pool:
        pass

    state = SimpleNamespace(ui_base="http://qa", ui_http=Pool(), ui_cookie="session=ok", ui_vendor="kafbat")
    paths: list[str] = []

    def get(_pool: object, _base: str, path: str, **_kw: object) -> HttpResponse:
        paths.append(path)
        if path == "/api/clusters":
            return _response(200, [{"name": "local", "brokerCount": 1}])
        if path.endswith("page=1&perPage=200"):
            return _response(200, {"topics": [{"name": f"topic-{i:03}"} for i in range(200)]})
        if path.endswith("page=2&perPage=200"):
            return _response(200, {"topics": [{"name": f"topic-{i:03}"} for i in range(200, 205)]})
        return _response(404, {})

    monkeypatch.setattr(ui, "_get", get)
    monkeypatch.setattr(
        ui,
        "_read_ui_messages",
        lambda *_args, **_kw: ([{"partition": 0, "offset": 0, "value": "qa"}], True, None, None, True),
    )
    result = ui.collect_ui(SimpleNamespace(), {}, state, {"dump": True, "max_messages": 10})
    assert len(result["ui_dump_records"]) == 205
    assert result["ui_dump_skipped_topics"] == 0
    assert result["ui_dump_partial"] is False
    assert "/api/clusters/local/topics?page=2&perPage=200" in paths


def test_ui_dump_marks_partial_when_topic_cap_is_reached(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ui, "_MAX_DUMP_TOPICS", 2)
    monkeypatch.setattr(
        ui,
        "_get",
        lambda _pool, _base, path, **_kw: _response(
            200,
            [{"name": "qa", "brokerCount": 1}]
            if path == "/api/clusters"
            else {"topics": [{"name": name} for name in ("a", "b", "c")]},
        ),
    )
    monkeypatch.setattr(ui, "_read_ui_messages", lambda *_args, **_kw: ([], True, None, None, True))
    state = SimpleNamespace(ui_base="http://qa", ui_http=object(), ui_cookie="", ui_vendor="kafbat")
    result = ui.collect_ui(SimpleNamespace(), {}, state, {"dump": True, "max_messages": 10})
    assert [item["topic"] for item in result["ui_dump_records"]] == ["a", "b"]
    assert result["ui_dump_skipped_topics"] == 1
    assert result["ui_dump_partial"] is True


def test_ui_dump_topic_page_budget_is_global_across_clusters(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ui, "_MAX_DUMP_TOPICS", 200)
    paths: list[str] = []

    def get(_pool: object, _base: str, path: str, **_kw: object) -> HttpResponse:
        paths.append(path)
        if path == "/api/clusters":
            return _response(200, [{"name": name, "brokerCount": 1} for name in ("one", "two")])
        return _response(200, {"topics": [{"name": f"topic-{i:03}"} for i in range(200)]})

    monkeypatch.setattr(ui, "_get", get)
    monkeypatch.setattr(ui, "_read_ui_messages", lambda *_args, **_kw: ([], True, None, None, True))
    state = SimpleNamespace(ui_base="http://qa", ui_http=object(), ui_cookie="", ui_vendor="kafbat")
    result = ui.collect_ui(SimpleNamespace(), {}, state, {"dump": True})
    assert len(result["ui_dump_records"]) == 200
    assert result["ui_dump_partial"] is True
    assert paths.count("/api/clusters/one/topics?page=1&perPage=200") == 1
    assert not any("/api/clusters/two/topics" in path for path in paths)


@settings(max_examples=250, deadline=None)
@given(body=st.binary(max_size=2048), limit=st.integers(min_value=1, max_value=10))
def test_message_event_parser_handles_broken_streams_without_unbounded_output(body: bytes, limit: int) -> None:
    response = HttpResponse(status=200, body=body, headers={"Content-Type": "text/event-stream"})
    messages, complete, error = ui._parse_message_events(response, limit=limit)
    assert len(messages) <= limit
    assert not complete or error is None


def test_failed_ui_login_is_not_reported_valid(ui_server: tuple[str, type[_UiHandler]]) -> None:
    target, handler = ui_server
    result = _run("-t", target, "-u", "admin", "-p", "bad", "--no-color")
    assert result.returncode == 0, result.stderr
    assert "[-] admin:bad" in result.stdout
    assert "[+] admin:bad" not in result.stdout
    assert handler.posts == 1


def test_ambiguous_403_does_not_claim_invalid_password(ui_server: tuple[str, type[_UiHandler]]) -> None:
    target, handler = ui_server
    handler.mode = "forbidden"
    result = _run("-t", target, "-u", "admin", "-p", "admin", "--no-color")
    assert result.returncode == 0, result.stderr
    assert "Kafbat UI" in result.stdout
    assert "admin:admin" not in result.stdout
    assert handler.posts == 1


def test_default_sweep_stops_on_rate_limit(ui_server: tuple[str, type[_UiHandler]]) -> None:
    target, handler = ui_server
    handler.mode = "limited"
    result = _run("-t", target, "--defcreds", "--no-color")
    assert result.returncode == 0, result.stderr
    assert "Kafbat UI" in result.stdout
    assert handler.posts == 1


@pytest.mark.parametrize("flag", ["--probe-write", "--probe-topic"])
def test_broker_write_flags_never_mutate_ui(ui_server: tuple[str, type[_UiHandler]], flag: str) -> None:
    target, handler = ui_server
    result = _run("-t", target, "-u", "admin", "-p", "admin", "--topic", "events", flag, "--no-color")
    assert result.returncode == 0, result.stderr
    assert "topic writes are unavailable through Kafka UI" in result.stdout
    assert handler.posts == 1


def test_ui_color_contract() -> None:
    class _Colors:
        def __init__(self) -> None:
            self.line = ""

        def _paint(self, value: str, color: str, _stream: object) -> str:
            return f"<{color}>{value}</{color}>"

        def plain(self, value: str) -> None:
            self.line = value

    console = _Colors()
    assert kafka_render._render_colored_kafka_line(
        console, "KAFKA\t127.0.0.1\t8080\t [*] Kafbat UI (auth required:True) (version:1.4.2)"
    )
    assert "bright_green" in console.line
    assert "<white>) (version:1.4.2)</white>" in console.line
    assert kafka_render._render_colored_kafka_line(
        console, "KAFKA\t127.0.0.1\t8080\t [*] Clusters Enumeration (clusters:0)"
    )
    assert "bright_green" in console.line
    assert kafka_render._render_colored_kafka_line(
        console, "KAFKA\t127.0.0.1\t8080\t [*] Dump Topic local/orders (messages:2) (max:3)"
    )
    assert "<true_red>messages:2</true_red>" in console.line
    assert kafka_render._render_colored_kafka_line(
        console, "KAFKA\t127.0.0.1\t8080\t [*] Dump completeness unverified: legacy Kafka UI has no cursor"
    )
    assert "<orange>Dump completeness unverified:" in console.line


def test_ui_fingerprint_requires_independent_signals() -> None:
    assert ui._info({"build": {"version": "1.2.3"}})[0] is False
    assert ui._auth_type({"authType": "LOGIN_FORM"}) == "LOGIN_FORM"
    assert ui._auth_type({"authType": "anything"}) is None
    assert ui._clusters([{"name": "local", "brokerCount": 1}]) is not None
    assert ui._clusters([{"name": "local"}]) is None


@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(max_size=32),
        lambda child: st.lists(child, max_size=5) | st.dictionaries(st.text(max_size=12), child, max_size=5),
        max_leaves=20,
    )
)
def test_malformed_ui_json_never_crashes_fingerprint(value: object) -> None:
    ui._info(value)
    ui._auth_type(value)
    ui._authorization(value)
    ui._clusters(value)


def _response(status: int, payload: object, *, headers: dict[str, str] | None = None, **extra: object) -> HttpResponse:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return HttpResponse(status=status, body=body, headers=headers or {}, **extra)


class _Pool:
    def __init__(self, replies: dict[tuple[str, str], HttpResponse]) -> None:
        self.replies = replies
        self.calls: list[tuple[str, str, dict[str, object]]] = []

    def request(self, method: str, url: str, **kwargs: object) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        path = urlsplit(url).path.removeprefix("/prefix")
        return self.replies.get((method, path), _response(404, {}))

    def request_once(self, method: str, url: str, **kwargs: object) -> HttpResponse:
        return self.request(method, url, **kwargs)


def _ui_context(*, path: str = "/prefix/api/info", source: str = "provided") -> SimpleNamespace:
    return SimpleNamespace(
        host="example.test",
        port=8080,
        target=SimpleNamespace(path=path, scheme="http"),
        args=SimpleNamespace(timeout=0.2, _proxy_config=None),
        credential=SimpleNamespace(username="admin", password="secret", source=source),
    )


def test_direct_ui_detection_preserves_prefix_and_requires_product_evidence() -> None:
    replies = {
        ("GET", "/api/info"): _response(200, {"build": {"version": "1.4.2", "commitId": "abc"}, "name": "Kafbat UI"}),
        ("GET", "/api/config/authentication"): _response(200, {"authType": "LOGIN_FORM"}),
        ("GET", "/api/authorization"): _response(200, {"rbacEnabled": False, "userInfo": None}),
        ("GET", "/api/clusters"): _response(401, {}),
    }
    pool = _Pool(replies)
    state = SimpleNamespace(ui_http=pool, ui_base=None, ui_auth_type=None, ui_anonymous_clusters=None, ui_vendor=None)
    record = ui.detect_ui(_ui_context(), state)
    assert record["detection_status"] == "confirmed"
    assert record["ui_vendor"] == "kafbat"
    assert record["version"] == "1.4.2"
    assert record["auth_required"] is True
    assert state.ui_base == "http://example.test:8080/prefix"
    assert all(urlsplit(url).path.startswith("/prefix/") for _, url, _ in pool.calls)
    assert {"ui_info_build", "ui_auth_config", "ui_authorization"} <= set(record["detection_signals"])

    foreign_pool = _Pool({("GET", "/api/info"): _response(200, {"version": "1.4.2", "name": "foreign"})})
    state.ui_http = foreign_pool
    foreign = ui.detect_ui(_ui_context(), state)
    assert foreign["detection_status"] == "not_service"
    assert foreign["is_kafka_ui"] is False


@pytest.mark.parametrize(
    ("post_response", "expected"),
    [
        (_response(302, b"", headers={"Location": "/", "Set-Cookie": "session=ok; Path=/"}), "valid_credentials"),
        (_response(302, b"", headers={"Location": "/login?error"}), "invalid_credentials"),
        (_response(429, {"message": "Too many requests"}), "rate_limited"),
        (_response(403, b"CAPTCHA required"), "rate_limited"),
    ],
)
def test_direct_ui_login_needs_verified_identity(
    post_response: HttpResponse, expected: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    pool = _Pool(
        {
            ("GET", "/login"): _response(
                200,
                b'<input name="_csrf" value="token">',
                headers={"Set-Cookie": "session=start; Path=/"},
            ),
            ("POST", "/login"): post_response,
            ("GET", "/api/authorization"): _response(200, {"rbacEnabled": False, "userInfo": {"username": "admin"}}),
        }
    )
    state = SimpleNamespace(
        ui_http=pool, ui_base="http://example.test:8080/prefix", ui_auth_type="LOGIN_FORM", ui_cookie=""
    )
    request = pool.request

    def scoped_request(method: str, url: str, **kwargs: object) -> HttpResponse:
        headers = kwargs.get("headers") or {}
        if url.endswith("/api/authorization") and isinstance(headers, dict) and not headers.get("Cookie"):
            pool.calls.append((method, url, kwargs))
            return _response(200, {"rbacEnabled": False, "userInfo": None})
        return request(method, url, **kwargs)

    monkeypatch.setattr(pool, "request", scoped_request)
    result = ui.authenticate_ui(_ui_context(), {"status": "auth_required"}, state)
    assert result["status"] == expected
    expected_credential_result = (
        True if expected == "valid_credentials" else False if expected == "invalid_credentials" else None
    )
    assert result["provided_credentials_ok"] is expected_credential_result
    assert bool(state.ui_cookie) is (expected == "valid_credentials")
    posts = [call for call in pool.calls if call[0] == "POST"]
    assert len(posts) == 1
    assert b"_csrf=token" in posts[0][2]["body"]
    identity_checked = any("/api/authorization" in url for _, url, _ in pool.calls)
    assert identity_checked is (expected == "valid_credentials")


def test_direct_ui_collect_bounds_inventory_and_marks_broker_only_actions() -> None:
    pool = _Pool(
        {
            ("GET", "/api/clusters"): _response(
                200, [{"name": "local", "brokerCount": 1, "topicCount": 2, "readOnly": False}]
            ),
            ("GET", "/api/clusters/local/topics"): _response(200, {"topics": [{"name": "first"}, {"name": "second"}]}),
            ("GET", "/api/clusters/local/brokers"): _response(200, [{"id": 1, "host": "broker"}]),
            ("GET", "/api/clusters/local/consumer-groups/paged"): _response(
                200, {"consumerGroups": [{"groupId": "workers"}]}
            ),
        }
    )
    state = SimpleNamespace(ui_http=pool, ui_base="http://example.test:8080/prefix", ui_cookie="session=ok")
    result = ui.collect_ui(
        _ui_context(),
        {"status": "valid_credentials"},
        state,
        {
            "show_clusters": True,
            "show_topics": True,
            "show_topics_limit": 1,
            "show_brokers": True,
            "show_consumer_groups": True,
            "probe_write": True,
        },
    )
    assert result["cluster_count"] == 1
    assert result["ui_clusters"][0]["name"] == "local"
    assert result["ui_topics"] == [{"cluster": "local", "name": "first"}]
    assert result["ui_brokers"] == [{"cluster": "local", "id": 1, "host": "broker"}]
    assert result["ui_consumer_groups"] == [{"cluster": "local", "name": "workers"}]
    assert "topic writes" in result["ui_unsupported_actions"]
    assert all(call[0] == "GET" for call in pool.calls)


def test_direct_ui_rendering_covers_detection_credentials_and_inventory() -> None:
    record = {
        "host": "127.0.0.1",
        "port": 8080,
        "is_kafka_ui": True,
        "ui_vendor": "provectus",
        "auth_required": True,
        "version": "1.4.2",
        "status": "valid_credentials",
        "provided_username": "admin",
        "provided_password": "secret",
        "attempted_credentials": [
            {"status": "valid_credentials", "username": "admin", "password": "secret"},
            {"status": "invalid_credentials", "username": "admin", "password": "bad"},
            {"status": "unknown_auth", "username": "admin", "password": "unknown"},
        ],
        "show_clusters": True,
        "show_brokers": True,
        "show_topics": True,
        "show_consumer_groups": True,
        "ui_clusters": [{"name": "local"}],
        "ui_brokers": [{"cluster": "local", "host": "broker"}],
        "ui_topics": [{"cluster": "local", "name": "events"}],
        "ui_consumer_groups": [{"cluster": "local", "name": "workers"}],
        "ui_unsupported_actions": "writes unavailable",
    }
    assert "Provectus Kafka UI" in kafka_render._format_detect_record(record, "txt")
    assert kafka_render._format_detect_record(record, "json") == ""
    assert kafka_render._format_record(record, "txt") == ""
    credential_lines = kafka_render._format_credential_attempts_records(record, "txt")
    assert len(credential_lines) == 2
    assert credential_lines[0].endswith("[+] admin:secret (UI)")
    assert credential_lines[1].endswith("[-] admin:bad (UI)")
    lines = kafka_render._format_ui_detail_records(record, "txt")
    assert [
        name for name in ("Clusters", "Brokers", "Topics", "Consumer Groups") if any(name in line for line in lines)
    ] == ["Clusters", "Brokers", "Topics", "Consumer Groups"]
    assert any("local/events" in line for line in lines)
    assert any("writes unavailable" in line for line in lines)
    assert kafka_render._format_ui_detail_records(record, "json") == []
    assert kafka_render._format_topics_detail_records(record, "txt") == []
    single = {**record, "attempted_credentials": []}
    assert "[+] admin:secret" in kafka_render._format_record(single, "txt")
    assert kafka_render._format_record({**single, "status": "unknown_auth"}, "txt") == ""
    assert "[-] admin:secret" in kafka_render._format_record({**single, "status": "invalid_credentials"}, "txt")


def test_ui_dump_rendering_reports_values_errors_and_partial_coverage() -> None:
    record = {
        "host": "127.0.0.1",
        "port": 8080,
        "is_kafka_ui": True,
        "dump": True,
        "max_messages": 3,
        "ui_dump_records": [
            {
                "cluster": "local",
                "topic": "orders",
                "messages": [
                    {"partition": 0, "offset": 7, "value": "first\nsecond"},
                    {"partition": 1, "offset": 9, "value": None},
                    "malformed",
                ],
                "error": "one partition denied",
            },
            {"cluster": "local", "topic": "empty", "messages": None},
            "malformed",
        ],
        "ui_dump_skipped_topics": 2,
        "ui_dump_limit_reduced": True,
    }
    lines = kafka_render._format_ui_detail_records(record, "txt")
    assert any("Dump Topic local/orders (messages:3) (max:3)" in line for line in lines)
    assert any("partition:0 offset:7 value:first\\nsecond" in line for line in lines)
    assert any("partition:1 offset:9 value:<null>" in line for line in lines)
    assert any("[-] one partition denied" in line for line in lines)
    assert any("Dump Topic local/empty (messages:0)" in line for line in lines)
    assert any("Dump coverage:partial (skipped topics:2)" in line for line in lines)
    assert any("Dump capped at 1000 messages per topic" in line for line in lines)
    assert not any("value:malformed" in line for line in lines)


@pytest.mark.parametrize(
    ("clusters", "reason"),
    (([], "no accessible clusters"), ([{"name": "local"}], "no accessible clusters or topics")),
)
def test_ui_dump_rendering_explains_unavailable_inventory_and_partial(
    clusters: list[dict[str, str]], reason: str
) -> None:
    record = {
        "host": "127.0.0.1",
        "port": 8080,
        "is_kafka_ui": True,
        "dump": True,
        "ui_clusters": clusters,
        "ui_dump_records": [],
        "ui_dump_partial": True,
    }
    lines = kafka_render._format_ui_detail_records(record, "txt")
    assert any(f"Dump unavailable: {reason}" in line for line in lines)
    assert any("Dump coverage:partial" in line for line in lines)
    assert not any("Dump Topic" in line for line in lines)


def test_direct_ui_response_validation_rejects_malformed_content() -> None:
    assert ui._json(_response(200, b"not json")) is None
    assert ui._json(_response(401, {})) is None
    assert ui._json(_response(200, {}, truncated=True)) is None
    assert ui._json(_response(200, {}, error="timeout")) is None
    assert ui._cookie(_response(200, {}, headers={"Set-Cookie": "session=ok; Path=/"})) == "session=ok"
    assert ui._header(_response(200, {}, headers={"x-test": "value"}), "X-Test") == "value"
    assert ui._authorization({"rbacEnabled": False, "userInfo": {"username": "admin"}})
    assert not ui._authorization({"rbacEnabled": "false"})
    assert ui._info({"build": {"buildTime": "today", "commitId": "abc"}, "name": "Kafbat UI"}) == (True, None, "kafbat")


@pytest.mark.parametrize("page_error", [None, "connection reset after completed message"])
def test_full_ui_discover_scans_completed_messages_and_propagates_export_partial(monkeypatch, tmp_path, page_error):
    from redposture_core.modules.kafka import ui

    original_export = ui.UIExport
    monkeypatch.setattr(ui, "UIExport", lambda _root, *args, **kw: original_export(str(tmp_path), *args, **kw))
    monkeypatch.setattr(
        ui, "_get", lambda *a, **kw: HttpResponse(200, b'[{"name":"local","brokerCount":1,"topicCount":1}]', {})
    )
    monkeypatch.setattr(ui, "_collect_cluster_inventory", lambda *a, **kw: None)
    monkeypatch.setattr(
        ui,
        "_read_ui_messages",
        lambda *a, **kw: (
            [{"partition": 0, "offset": 0, "value": '{"password":"DistinctSecret123"}', "key": None}],
            page_error is None,
            page_error,
            None,
            True,
        ),
    )
    emitted = []
    ctx = SimpleNamespace(
        args=SimpleNamespace(
            discover=True, discover_time=30, username=None, password=None, _discover_implicit_dump=True
        ),
        host="qa",
        port=8080,
        discovery_started_at=time.monotonic(),
        live_emit=emitted.append,
    )
    state = SimpleNamespace(ui_base="http://qa", ui_http=object(), ui_cookie="", ui_vendor="kafbat")
    result = ui.collect_ui(ctx, {"status": "open_no_auth"}, state, {"ui_dump_all": True, "query_topic": "events"})
    report = result["content_discovery"]
    assert report["status"] == ("partial" if page_error else "complete")
    assert [item["value"] for item in report["findings"]] == ["DistinctSecret123"]
    assert len(emitted) == 1


def test_discover_sse_streams_large_message_and_keeps_completed_before_broken_tail(monkeypatch):
    import hashlib

    from redposture_core.discovery_values import DiskBackedText

    value = "A1b2c3" * 20000 + "\r\nконец"
    body = (
        "data:"
        + json.dumps({"type": "MESSAGE", "message": {"partition": 0, "offset": 1, "value": value}}, ensure_ascii=False)
        + "\n\n"
    ).encode()

    class Pool:
        def request(self, *a, **kw):
            pytest.fail("discovery must use streaming HTTP")

        def request_stream(self, *a, on_chunk, on_response, **kw):
            on_response(200, {"Content-Type": "text/event-stream"})
            for start in range(0, len(body), 127):
                on_chunk(body[start : start + 127])
            on_chunk(b"data:{broken\n")
            return HttpResponse(200, b"", {"Content-Type": "text/event-stream"})

    page, done, error, _, _ = ui._read_ui_messages(
        Pool(),
        "http://qa",
        "local",
        "events",
        vendor="kafbat",
        cookie="",
        limit=500,
        budget=ui._UiDiscoveryBudget(2**63 - 1, time.monotonic() + 30),
    )
    assert not done and error
    assert len(page) == 1
    stored = page[0]["value"]
    assert isinstance(stored, DiskBackedText)
    assert stored.digest == hashlib.sha256(value.encode()).hexdigest()


def test_full_ui_discovery_streams_large_catalog_and_preserves_selector(monkeypatch, tmp_path):
    catalog = json.dumps(
        [{"name": "local", "brokerCount": 1, "topicCount": 1, "description": "neutral " * 30000}]
    ).encode()
    requested = []

    class Pool:
        def request_stream(self, method, url, *, on_chunk, on_response=None, **kwargs):
            requested.append(url)
            if on_response is not None:
                on_response(200, {"Content-Type": "application/json"})
            for start in range(0, len(catalog), 65536):
                on_chunk(catalog[start : start + 65536])
            return HttpResponse(200, b"", {})

    monkeypatch.setattr(ui, "_get", lambda *a, **kw: pytest.fail("full discovery catalog must stream"))
    monkeypatch.setattr(ui, "_read_ui_messages", lambda *a, **kw: ([], True, None, None, True))
    ctx = SimpleNamespace(
        args=SimpleNamespace(discover=True, discover_time=30, _discover_implicit_dump=True),
        discovery_started_at=time.monotonic(),
    )
    result = ui.collect_ui(
        ctx,
        {"status": "open_no_auth"},
        SimpleNamespace(ui_base="http://qa", ui_http=Pool(), ui_cookie="", ui_vendor="kafbat"),
        {"ui_dump_all": True, "query_topic": "selected"},
    )
    assert result["content_discovery"]["status"] == "complete"
    assert requested == ["http://qa/api/clusters"]
    assert result["ui_clusters"][0]["name"] == "local"
