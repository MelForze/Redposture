"""Completed audit transports transfer only at a direct Scan job boundary."""

from __future__ import annotations

import socketserver
import threading
from contextlib import closing
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.scan_audit_handoff import ScanAuditHandoff, after_request, before_request
from tests.test_http_detect_handoff import peer
from tests.test_proxy_end_to_end import _running


def _owner(*, budget=2, workers=2, args=None):
    return ScanAuditHandoff(args=args or SimpleNamespace(), workers=workers, idle_fd_allowance=budget)


def _endpoint(url):
    parsed = urlsplit(url)
    return parsed.hostname, parsed.port


def _request(pool, url, *, method="GET", headers=None, **options):
    # Explicit hook calls let this unit verify the candidate independently of
    # whether the parent has integrated its lazy hooks into HttpSessionPool.
    fields = {k: options[k] for k in ("body", "retries", "timeout", "replay_safe", "prepare_request") if k in options}
    before_request(pool, method, url, headers=headers, **fields)
    response = pool.request(method, url, headers=headers, **options)
    after_request(pool, method, url, response, headers=headers, **fields)
    return response


@pytest.mark.parametrize("secure", [False, True])
@pytest.mark.parametrize("framing", ["length", "chunked", "gzip"])
def test_two_completed_jobs_keep_exact_requests_and_one_tcp_tls_connection(secure, framing, mtls_material):
    with (
        peer(secure=secure, framing=framing, material=mtls_material) as (url, connections, requests),
        closing(_owner()) as owner,
    ):
        for path in ("/detect-a", "/detect-b"):
            with closing(HttpSessionPool(timeout=1, insecure=True)) as pool:
                with owner.scope(_endpoint(url)):
                    response = _request(pool, url + path, headers={"X-Custom": "kept"})
                    assert response.status == 200 and response.body == b'{"ok":true}'
                    # The manager cannot hide a retained socket during a retry pause.
                    assert owner.stats()["idle"] == 0
                assert owner.stats()["idle"] == 1
        assert len(connections) == 1
        assert requests == [("/detect-a", None, None), ("/detect-b", None, None)]
        assert owner.stats()["adopted"] == owner.stats()["claimed"] == 1


@pytest.mark.parametrize("change", ["headers", "cookie", "mount", "timeout", "retries", "tls"])
def test_changed_context_never_shares_a_socket(change, mtls_material):
    secure = change == "tls"
    with peer(secure=secure, material=mtls_material) as (url, connections, _requests), closing(_owner()) as owner:
        with closing(HttpSessionPool(timeout=1, insecure=True)) as first:
            with owner.scope(_endpoint(url)):
                assert _request(first, url + "/a", headers={"Authorization": "Basic first"}).status == 200
        kwargs = {"timeout": 2 if change == "timeout" else 1, "insecure": True}
        if change == "tls":
            # The shared fixture's server certificate is for localhost, while
            # this registry deliberately accepts numeric peers only. Vary the
            # client identity here without inventing a verified-IP fixture.
            kwargs["cert_file"] = mtls_material["client_cert"]
            kwargs["key_file"] = mtls_material["client_key"]
        headers = {"Authorization": "Basic second" if change == "headers" else "Basic first"}
        if change == "cookie":
            headers["Cookie"] = "session=new"
        with closing(HttpSessionPool(**kwargs)) as second:
            with owner.scope(_endpoint(url), mount="/new" if change == "mount" else ""):
                assert (
                    _request(
                        second,
                        url + ("/new/b" if change == "mount" else "/b"),
                        headers=headers,
                        **({"retries": 1} if change == "retries" else {}),
                    ).status
                    == 200
                )
        assert len(connections) == 2
        assert owner.stats()["adopted"] == 0


def test_wrong_tls_trust_never_adopts_an_insecure_detect_socket(mtls_material):
    with peer(secure=True, material=mtls_material) as (url, _connections, requests), closing(_owner()) as owner:
        with closing(HttpSessionPool(timeout=1, insecure=True)) as first:
            with owner.scope(_endpoint(url)):
                assert _request(first, url + "/insecure-detect").status == 200
        with closing(
            HttpSessionPool(timeout=1, insecure=False, ca_file=str(mtls_material["wrong_ca_cert"]))
        ) as verified:
            with owner.scope(_endpoint(url)):
                response = _request(verified, url + "/verified-must-fail")
                assert response.status == 0 and response.error
        assert owner.stats()["adopted"] == 0
        assert requests == [("/insecure-detect", None, None)]


@pytest.mark.parametrize("case", ["truncated", "codec_failure", "redirect", "session_cookie", "connection_login"])
def test_only_completed_unambiguous_transports_are_offered(case):
    def responder(url):
        headers = (
            {"Set-Cookie": "session=hidden"}
            if case == "session_cookie"
            else {"WWW-Authenticate": "Negotiate"}
            if case == "connection_login"
            else {}
        )
        return HttpResponse(200, b'{"ok":true}', headers)

    with peer(responder=responder) as (url, _connections, _requests), closing(_owner()) as owner:
        with closing(HttpSessionPool(timeout=1)) as pool:
            with owner.scope(_endpoint(url)):
                before_request(pool, "GET", url)
                response = pool.request("GET", url, response_size_cap=2 if case == "truncated" else 1024)
                if case == "codec_failure":
                    response = HttpResponse(200, b"", {}, error="invalid gzip HTTP response")
                elif case == "redirect":
                    response = HttpResponse(200, response.body, {}, redirect_history=(url,))
                after_request(pool, "GET", url, response)
        assert owner.stats()["idle"] == owner.stats()["offered"] == 0


@pytest.mark.parametrize("guard", ["proxy", "interposer", "disabled", "no_budget"])
def test_existing_runtime_guards_disable_transfer(monkeypatch, guard):
    monkeypatch.delenv("LD_PRELOAD", raising=False)
    monkeypatch.delenv("DYLD_INSERT_LIBRARIES", raising=False)
    args = SimpleNamespace(
        _proxy_config=object() if guard == "proxy" else None, _disable_async_detection=guard == "disabled"
    )
    if guard == "interposer":
        monkeypatch.setenv("LD_PRELOAD", "qa-interposer")
    with (
        peer() as (url, connections, _requests),
        closing(_owner(args=args, budget=0 if guard == "no_budget" else 2)) as owner,
    ):
        for _ in range(2):
            with closing(HttpSessionPool(timeout=1)) as pool:
                with owner.scope(_endpoint(url)):
                    assert _request(pool, url).status == 200
        assert owner.stats()["offered"] == owner.stats()["adopted"] == 0
        assert len(connections) == 2


def test_cache_budget_invalidation_and_close_release_all_idle_sockets():
    with peer() as (first_url, first_connections, _), peer() as (second_url, _, _), closing(_owner(budget=1)) as owner:
        for url in (first_url, second_url, first_url):
            with closing(HttpSessionPool(timeout=1)) as pool:
                with owner.scope(_endpoint(url)):
                    assert _request(pool, url).status == 200
            assert owner.stats()["idle"] <= 1
        assert len(first_connections) == 2
        assert owner.stats()["evictions"] == 2
        owner.invalidate(_endpoint(first_url))
        assert owner.stats()["idle"] == 0
        owner.close()
        assert owner.stats()["idle"] == 0


def test_cancelled_job_does_not_publish_and_command_close_stops_active_pool():
    with peer() as (url, _, _), closing(_owner()) as owner, closing(HttpSessionPool(timeout=1)) as pool:
        with pytest.raises(RuntimeError, match="cancelled"):
            with owner.scope(_endpoint(url)):
                assert _request(pool, url).status == 200
                raise RuntimeError("cancelled")
        assert owner.stats()["idle"] == 0
        with owner.scope(_endpoint(url)):
            assert _request(pool, url).status == 200
            owner.close()
            assert pool._closed
        assert owner.stats()["idle"] == owner.stats()["active_jobs"] == 0


def test_unknown_pool_extension_remains_owned_by_its_original_lifecycle():
    closes = []

    class Extension(HttpSessionPool):
        def close(self):
            closes.append("extension")
            super().close()

    with peer() as (url, _, _), closing(_owner()) as owner, closing(Extension(timeout=1)) as pool:
        with owner.scope(_endpoint(url)):
            assert _request(pool, url).status == 200
            owner.close()
            assert closes == []
        assert owner.stats()["offered"] == owner.stats()["adopted"] == 0
    assert closes == ["extension"]


@pytest.mark.parametrize("later", ["query", "userinfo", "post", "prepare_request"])
def test_later_unsupported_context_cannot_publish_earlier_anonymous_metadata(later):
    with peer() as (url, _, _), closing(_owner()) as owner, closing(HttpSessionPool(timeout=1)) as pool:
        with owner.scope(_endpoint(url)):
            assert _request(pool, url + "/anonymous").status == 200
            options: dict[str, Any] = {"headers": {"Authorization": "Basic changed"}}
            if later == "query":
                changed = url + "/auth?token=changed"
            elif later == "userinfo":
                changed = url.replace("://", "://qa:changed@") + "/auth"
            elif later == "post":
                changed = url + "/auth"
                options["method"] = "POST"
            else:
                changed = url + "/auth"
                options["prepare_request"] = lambda method, target, headers, body: headers
            assert _request(pool, changed, **options).status == 200
        assert owner.stats()["offered"] == owner.stats()["idle"] == 0


class _SequencePeer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = False
    block_on_close = True

    def __init__(self, response):
        super().__init__(("127.0.0.1", 0), _SequenceHandler)
        self.lock = threading.Lock()
        self.response = response
        self.requests = []


class _SequenceHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        while True:
            data = bytearray()
            try:
                while b"\r\n\r\n" not in data:
                    part = self.request.recv(4096)
                    if not part:
                        return
                    data.extend(part)
                with self.server.lock:
                    self.server.requests.append(bytes(data))
                    number = len(self.server.requests)
                if number == 2:
                    if self.server.response is not None:
                        self.request.sendall(self.server.response)
                    return
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            except OSError:
                return


@pytest.mark.parametrize(
    "partial",
    [
        b"HTTP/1.1 2",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Partial:",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab",
    ],
)
def test_adopted_get_does_not_replay_after_any_response_prefix(partial):
    server = _SequencePeer(partial)
    with _running(server), closing(_owner()) as owner:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        for path in ("/first", "/after"):
            with closing(HttpSessionPool(timeout=1)) as pool:
                with owner.scope(_endpoint(url)):
                    response = _request(pool, url + path)
                    if path == "/after":
                        assert response.error and response.status == 0
                        assert pool.stats()["retries"] == 0
        assert len(server.requests) == 2


@pytest.mark.parametrize("method", ["GET", "HEAD", "POST"])
def test_only_safe_empty_status_disconnect_can_use_existing_one_reconnect(method):
    server = _SequencePeer(None)
    with _running(server), closing(_owner()) as owner:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        with closing(HttpSessionPool(timeout=1)) as first:
            with owner.scope(_endpoint(url)):
                assert _request(first, url + "/first").status == 200
        with closing(HttpSessionPool(timeout=1)) as second:
            with owner.scope(_endpoint(url)):
                response = _request(second, url + "/after", method=method)
                if method in {"GET", "HEAD"}:
                    assert response.status == 200
                    assert second.stats()["retries"] == 1
                else:
                    assert response.error
                    assert second.stats()["retries"] == 0
        assert len(server.requests) == (3 if method in {"GET", "HEAD"} else 2)
