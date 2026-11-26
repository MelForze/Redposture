"""Bearer exchange belongs to one live target and one fresh identity check."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.modules.registry import actions
from tests.test_registry_verified_probe_handoff import context, detected

CHALLENGE = 'Bearer realm="http://issuer.invalid/token",service="registry",scope="repository:app:pull"'
BASIC = {"Authorization": "Basic cmVhZGVyOnNlY3JldA=="}


@pytest.fixture(autouse=True)
def restore_transport():
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    legacy_cache = getattr(actions, "_BEARER_TOKEN_CACHE", None)
    if legacy_cache is not None:
        legacy_cache.clear()
    yield
    current = actions._current_registry_transport()
    if current is not None and current is not previous:
        current.close()
    actions._THREAD_LOCAL_HTTP.state = previous
    if legacy_cache is not None:
        legacy_cache.clear()


def activate(host="registry.invalid"):
    state = actions.RegistryLifecycleState(http=HttpSessionPool(timeout=1), host=host, port=5000, scheme="http")
    actions._activate_registry_transport(state)
    return state


def exchange(headers=None):
    return actions._fetch_registry_bearer_token(CHALLENGE, 1, request_headers=BASIC if headers is None else headers)


def test_bearer_cache_cannot_cross_target_lifecycles_even_for_the_same_issuer(monkeypatch):
    calls = []

    def request(self, method, url, **kwargs):
        calls.append((url, kwargs["headers"].copy()))
        return HttpResponse(200, json.dumps({"token": f"issued-{len(calls)}", "expires_in": 60}).encode(), {})

    monkeypatch.setattr(HttpSessionPool, "request", request)
    first = activate()
    assert exchange() == exchange() == ("issued-1", None)
    second = activate("second.invalid")
    assert exchange() == ("issued-2", None)
    first.close()
    second.close()
    activate()
    assert exchange() == ("issued-3", None)
    assert len(calls) == 3 and all(row[1]["Authorization"] == BASIC["Authorization"] for row in calls)


def test_without_a_live_lifecycle_no_process_global_token_is_reused(monkeypatch):
    calls = []
    actions._THREAD_LOCAL_HTTP.state = None

    def get(self, url, **kwargs):
        calls.append(url)
        return HttpResponse(200, json.dumps({"token": f"issued-{len(calls)}"}).encode(), {})

    monkeypatch.setattr(actions.HttpApiClient, "get", get)
    assert exchange() == ("issued-1", None)
    assert exchange() == ("issued-2", None)


@pytest.mark.parametrize("expiry", [10, None])
def test_token_cache_expires_without_wall_clock_sleep(monkeypatch, expiry):
    clock = [100.0]
    monkeypatch.setattr(actions.time, "monotonic", lambda: clock[0])
    calls = []

    def request(self, method, url, **kwargs):
        calls.append(url)
        payload = {"token": f"issued-{len(calls)}"}
        if expiry is not None:
            payload["expires_in"] = expiry
        return HttpResponse(200, json.dumps(payload).encode(), {})

    monkeypatch.setattr(HttpSessionPool, "request", request)
    activate()
    assert exchange() == exchange() == ("issued-1", None)
    clock[0] += (expiry or 60) + 1
    assert exchange() == ("issued-2", None)


@pytest.mark.parametrize("expiry", [0, -1, True, "60", None, {}, []])
def test_invalid_expiry_cannot_make_a_permanent_cache_entry(monkeypatch, expiry):
    calls = []

    def request(self, method, url, **kwargs):
        calls.append(url)
        return HttpResponse(200, json.dumps({"token": f"issued-{len(calls)}", "expires_in": expiry}).encode(), {})

    monkeypatch.setattr(HttpSessionPool, "request", request)
    activate()
    assert exchange() == ("issued-1", None)
    assert exchange() == ("issued-2", None)


@pytest.mark.parametrize("issued_at", ["2000-01-01T00:00:00Z", "invalid-time", None, 7, True])
def test_expired_or_invalid_issue_time_does_not_cache_the_token(monkeypatch, issued_at):
    calls = []
    monkeypatch.setattr(actions.time, "time", lambda: datetime(2026, 11, 18, tzinfo=timezone.utc).timestamp())

    def request(self, method, url, **kwargs):
        calls.append(url)
        return HttpResponse(
            200, json.dumps({"token": f"issued-{len(calls)}", "expires_in": 60, "issued_at": issued_at}).encode(), {}
        )

    monkeypatch.setattr(HttpSessionPool, "request", request)
    activate()
    assert exchange() == ("issued-1", None)
    assert exchange() == ("issued-2", None)


@pytest.mark.parametrize("token", [True, 7, {}, ["opaque"], None, "", "   "])
def test_token_response_requires_an_actual_nonempty_string(monkeypatch, token):
    monkeypatch.setattr(
        HttpSessionPool, "request", lambda *_a, **_k: HttpResponse(200, json.dumps({"token": token}).encode(), {})
    )
    activate()
    issued, reason = exchange()
    assert issued is None and reason and "token" in reason


@pytest.mark.parametrize("product", ["docker-registry", "gitlab"])
@pytest.mark.parametrize("accepted", [False, True])
def test_a_supplied_bearer_is_not_replaced_by_an_anonymous_exchange(monkeypatch, product, accepted):
    calls = []
    fingerprint = {"docker-distribution-api-version": "registry/2.0", "www-authenticate": CHALLENGE}

    def request(self, method, url, **kwargs):
        calls.append((url, kwargs["headers"].copy()))
        if url.startswith("http://issuer.invalid/"):
            return HttpResponse(200, b'{"token":"public-token"}', {})
        auth = kwargs["headers"].get("Authorization")
        return HttpResponse(
            200 if (accepted and auth == "Bearer supplied-token") or auth == "Bearer public-token" else 401,
            b"{}",
            fingerprint,
            final_url=url,
        )

    monkeypatch.setattr(HttpSessionPool, "request", request)
    activate()
    gitlab_challenge = CHALLENGE.replace('/token"', '/jwt/auth"').replace(
        'service="registry"', 'service="container_registry"'
    )
    anonymous = (
        401,
        b"{}",
        {**fingerprint, "www-authenticate": gitlab_challenge if product == "gitlab" else CHALLENGE},
        None,
    )
    result, reason = actions._verify_registry_credential(
        product, "registry.invalid", 5000, 1, None, None, "supplied-token", anonymous_probe=anonymous
    )
    assert result is accepted
    assert len(calls) == (2 if accepted and product == "docker-registry" else 1)
    assert calls[0][1]["Authorization"] == "Bearer supplied-token"
    assert all(not url.startswith("http://issuer.invalid/") for url, _headers in calls)
    assert reason is None if accepted else "rejected" in reason


def test_rechecking_the_same_pair_cannot_reuse_an_accepted_token_after_revocation(monkeypatch):
    revoked = [False]
    exchanges = []
    fingerprint = {"docker-distribution-api-version": "registry/2.0", "www-authenticate": CHALLENGE}

    def request(self, method, url, **kwargs):
        if url.startswith("http://issuer.invalid/"):
            exchanges.append(url)
            return (
                HttpResponse(401, b"", {})
                if revoked[0]
                or kwargs["headers"].get("Authorization")
                != actions._auth_headers("reader", "correct", None)["Authorization"]
                else HttpResponse(200, b'{"token":"old-still-live"}', {})
            )
        status = 200 if kwargs["headers"].get("Authorization") == "Bearer old-still-live" else 401
        return HttpResponse(status, b"{}", fingerprint, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request", request)
    state = activate()
    state.anonymous_probe = (401, b"{}", fingerprint, None)
    ctx = context(state=state)
    first = actions.authenticate_registry(ctx, detected(), {"product": "docker-registry"})
    assert first["provided_credentials_ok"] is True
    revoked[0] = True
    second = actions.authenticate_registry(ctx, detected(), {"product": "docker-registry"})
    assert second["provided_credentials_ok"] is False
    assert len(exchanges) == 3 and not state.credential_probes


def test_a_rejected_cached_token_is_not_reused_on_the_next_normal_request(monkeypatch):
    issued = []
    active = ["token-1"]
    calls = []
    fingerprint = {"docker-distribution-api-version": "registry/2.0", "www-authenticate": CHALLENGE}

    def request(self, method, url, **kwargs):
        calls.append(url)
        if url.startswith("http://issuer.invalid/"):
            token = f"token-{len(issued) + 1}"
            issued.append(token)
            return HttpResponse(200, json.dumps({"token": token}).encode(), {})
        status = 200 if kwargs["headers"].get("Authorization") == "Bearer " + active[0] else 401
        return HttpResponse(status, b"{}", fingerprint, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request", request)
    activate()
    assert actions._http_request("registry.invalid", 5000, "GET", "/v2/", 1, headers=BASIC)[0] == 200
    active[0] = "token-2"
    assert actions._http_request("registry.invalid", 5000, "GET", "/v2/", 1, headers=BASIC)[0] == 401
    assert len(issued) == 1 and len(calls) == 5  # No new retry was added.
    assert actions._http_request("registry.invalid", 5000, "GET", "/v2/", 1, headers=BASIC)[0] == 200
    assert len(issued) == 2 and len(calls) == 8


def test_close_during_exchange_cannot_repopulate_disposed_state(monkeypatch):
    state = activate()

    def request(*_args, **_kwargs):
        state.close()
        return HttpResponse(200, b'{"token":"late-token"}', {})

    monkeypatch.setattr(HttpSessionPool, "request", request)
    assert exchange() == ("late-token", None)
    assert state.closed is True and not state.bearer_tokens


def test_token_cache_keeps_concurrent_target_proofs_separate(monkeypatch):
    barrier = threading.Barrier(4)
    results = []
    states = []

    def request(*_a, **_k):
        state = actions._current_registry_transport()
        assert state is not None
        barrier.wait(timeout=3)
        return HttpResponse(200, json.dumps({"token": state.host}).encode(), {})

    def worker(index):
        state = activate(f"target-{index}.invalid")
        states.append(state)
        try:
            results.append((index, exchange(), exchange()))
        finally:
            state.close()

    monkeypatch.setattr(HttpSessionPool, "request", request)
    workers = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in workers:
        thread.start()
    for thread in workers:
        thread.join(timeout=5)
    assert all(not thread.is_alive() for thread in workers)
    assert len(results) == 4
    assert all(first == second == (f"target-{i}.invalid", None) for i, first, second in results)
    assert all(state.closed and not state.bearer_tokens for state in states)


def test_expired_entries_are_pruned_and_many_scopes_do_not_grow_without_bound(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(actions.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        HttpSessionPool, "request", lambda *_a, **_k: HttpResponse(200, b'{"token":"opaque","expires_in":60}', {})
    )
    state = activate()
    for i in range(300):
        challenge = CHALLENGE.replace("repository:app:pull", f"repository:app-{i}:pull")
        assert actions._fetch_registry_bearer_token(challenge, 1, request_headers=BASIC) == ("opaque", None)
    assert len(state.bearer_tokens) <= 256
    clock[0] += 61
    assert exchange() == ("opaque", None)
    assert len(state.bearer_tokens) == 1


def test_oversized_numeric_expiry_does_not_raise_or_cache_forever(monkeypatch):
    monkeypatch.setattr(
        HttpSessionPool,
        "request",
        lambda *_a, **_k: HttpResponse(200, json.dumps({"token": "opaque", "expires_in": 10**400}).encode(), {}),
    )
    state = activate()
    assert exchange() == ("opaque", None)
    assert not state.bearer_tokens


@pytest.mark.parametrize("product", ["docker-registry", "harbor", "nexus"])
@pytest.mark.parametrize("kind", ["unavailable", "denied", "reset", "invalid_json", "invalid_token", "rejected"])
def test_unavailable_issuer_is_not_a_rejected_basic_password(monkeypatch, product, kind):
    fingerprint = {"docker-distribution-api-version": "registry/2.0", "www-authenticate": CHALLENGE}
    calls = []

    def request(self, method, url, **kwargs):
        calls.append(url)
        if url.startswith("http://issuer.invalid/"):
            if kind == "reset":
                return HttpResponse(0, b"", {}, error="full issuer transport reset reason " + "x" * 250)
            status = {"unavailable": 503, "denied": 403, "rejected": 401}.get(kind, 200)
            return HttpResponse(status, b"broken JSON" if kind == "invalid_json" else b'{"token":7}', {})
        return HttpResponse(401, b"{}", fingerprint, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request", request)
    activate()
    result, reason = actions._verify_registry_credential(
        product, "registry.invalid", 5000, 1, "reader", "secret", None, anonymous_probe=(401, b"{}", fingerprint, None)
    )
    assert result is (False if kind == "rejected" else None)
    assert reason
    assert len(calls) == 2
    if kind == "reset":
        assert "x" * 250 in reason
    elif kind in {"unavailable", "denied"}:
        assert str(503 if kind == "unavailable" else 403) in reason
