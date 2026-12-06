"""Bounded ownership, exact contexts and existing policy for Scan HTTP reuse."""

from __future__ import annotations

import asyncio
import http.client
import socket
import ssl
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.scan_http_sessions import (
    NativeScanHttpSessions,
    ScanHttpSessionKey,
    SessionLeaseBusy,
    SessionReuseUnavailable,
    SyncScanHttpSessions,
)
from redposture_core.http_headers import custom_http_headers


def key(port=8080, *, context=None, headers=None, route=None, bases=None, timeout=1, retries=0):
    return ScanHttpSessionKey.create(
        bases or (f"http://service.test:{port}/mounted",),
        tls_context=context,
        route_context=route,
        timeout=timeout,
        retries=retries,
        effective_headers=headers,
    )


def sync_manager(*, workers=4, allowance=8, args=None, max_idle=None):
    created = []

    def factory(scope):
        pool = HttpSessionPool(timeout=scope.timeout, retries=scope.retries)
        created.append(pool)
        return pool

    manager = SyncScanHttpSessions(
        args=args or SimpleNamespace(), workers=workers, idle_fd_allowance=allowance, max_idle=max_idle, factory=factory
    )
    return manager, created


class FakeNative:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True
        await asyncio.sleep(0)


def native_manager(*, workers=4, allowance=4, args=None, max_idle=None):
    created = []

    def factory(_scope) -> Any:
        pool = FakeNative()
        created.append(pool)
        return pool

    manager = NativeScanHttpSessions(
        args=args or SimpleNamespace(), workers=workers, idle_fd_allowance=allowance, max_idle=max_idle, factory=factory
    )
    return manager, created


@pytest.mark.parametrize(
    "workers,allowance,requested,expected", [(4, 8, 100, 4), (4, 2, 4, 1), (4, 0, 4, 0), (4, 8, 1, 1)]
)
def test_sync_capacity_uses_only_fixed_idle_fd_allowance_without_adjusting_detect(
    workers, allowance, requested, expected
):
    manager, _ = sync_manager(workers=workers, allowance=allowance, max_idle=requested)
    assert manager.capacity == expected
    manager.close()


def test_exact_contexts_and_changed_effective_auth_headers_are_separate_and_not_printed():
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    other_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    route = object()
    options = dict(bases=("https://service.test:8080/mounted",), context=tls, route=route)
    reference = key(**options, headers={"Authorization": "Bearer private-secret"})
    assert reference == key(**options, headers={"authorization": "Bearer private-secret"})
    assert reference != key(**{**options, "context": other_tls}, headers={"Authorization": "Bearer private-secret"})
    assert reference != key(**{**options, "route": object()}, headers={"Authorization": "Bearer private-secret"})
    assert reference != key(**options, headers={"Authorization": "Bearer another-secret"})
    assert "private-secret" not in repr(reference) and "Authorization" not in repr(reference)
    with custom_http_headers([("Authorization", "Bearer operator-priority")]):
        effective = key(headers={"Authorization": "Bearer replaced"})
    assert effective.headers == (("authorization", "Bearer operator-priority"),)


@pytest.mark.parametrize(
    "bases",
    [
        (),
        ("https://service.test/",),
        ("http://service.test/a", "http://service.test/b"),
        ("http://service.test:1", "http://other.test:1"),
        ("http://u:p@service.test",),
        ("http://service.test?token=secret",),
    ],
)
def test_invalid_or_unbound_transport_scopes_are_declined(bases):
    with pytest.raises(ValueError):
        ScanHttpSessionKey.create(bases, tls_context=None, route_context=None, timeout=1, retries=0)


def test_sync_lru_has_no_historical_target_map_and_closes_evicted_clients():
    manager, created = sync_manager(workers=2, allowance=4)
    try:
        for port in range(1000, 2000):
            with manager.acquire(key(port)):
                pass
            assert manager.stats()["idle"] <= 2 and manager.stats()["active"] == 0
        assert len(manager._idle) == 2 and not manager._active
        assert all(pool._closed for pool in created[:-2])
        assert manager.stats()["evictions"] == 998
    finally:
        manager.close()
    assert all(pool._closed for pool in created)


def test_sync_context_change_and_non_api_invalidation_close_before_new_job():
    manager, created = sync_manager()
    with manager.acquire(key(headers={"Cookie": "first=secret"})) as first:
        pass
    with manager.acquire(key(headers={"Cookie": "second=secret"})) as second:
        assert first._closed and first is not second
    manager.invalidate(key().endpoint)
    assert second._closed and manager.stats()["idle"] == 0
    assert len(created) == 2
    manager.close()


def test_sync_factory_must_use_the_exact_configured_tls_context():
    manager, created = sync_manager()
    scope = key(context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), bases=("https://service.test:8080/mounted",))
    with pytest.raises(SessionReuseUnavailable, match="TLS context differs"):
        manager.acquire(scope)
    assert len(created) == 1 and created[0]._closed and not manager._active
    manager.close()


def test_sync_origin_admission_conflict_never_opens_another_client_or_aborts_active():
    manager, created = sync_manager()
    lease = manager.acquire(key())
    with pytest.raises(SessionLeaseBusy):
        manager.acquire(key(headers={"Cookie": "another"}))
    with pytest.raises(SessionLeaseBusy):
        manager.invalidate(key().endpoint)
    assert len(created) == 1 and not lease.client._closed
    lease.release()
    manager.close()


def test_sync_error_and_cancellation_close_active_clients_and_do_not_return_them_idle():
    manager, created = sync_manager()
    with pytest.raises(ValueError), manager.acquire(key()):
        raise ValueError("failure")
    assert created[0]._closed and manager.stats()["idle"] == 0
    lease = manager.acquire(key())
    manager.close()
    assert lease.client._closed
    lease.release()
    assert not manager._idle and not manager._active


@pytest.mark.parametrize("field,value", [("_proxy_config", object()), ("_disable_async_detection", True)])
def test_sync_existing_proxy_and_runtime_guards_decline_before_factory(field, value):
    manager, created = sync_manager(args=SimpleNamespace(**{field: value}))
    with pytest.raises(SessionReuseUnavailable):
        manager.acquire(key())
    assert not created
    manager.close()


def test_sync_interposer_guard_is_checked_again_before_reuse(monkeypatch):
    manager, created = sync_manager()
    with manager.acquire(key()):
        pass
    monkeypatch.setenv("LD_PRELOAD", "/fixture/not-loaded")
    with pytest.raises(SessionReuseUnavailable):
        manager.acquire(key())
    assert len(created) == 1
    manager.close()


def test_native_lru_contexts_invalidation_and_cancel_own_all_clients():
    async def run():
        manager, created = native_manager(workers=2, allowance=2)
        for port in range(1000, 1100):
            async with await manager.acquire(key(port)):
                pass
            assert manager.stats()["idle"] <= 2
        assert all(pool.closed for pool in created[:-2])
        first = await manager.acquire(key(1099))
        assert manager.stats()["hits"] == 1
        with pytest.raises(SessionLeaseBusy):
            await manager.acquire(key(1099))
        with pytest.raises(SessionLeaseBusy):
            await manager.invalidate(key(1099).endpoint)
        await first.release()
        second = await manager.acquire(key(1099, headers={"Cookie": "different"}))
        assert first.client.closed
        await second.release()
        await manager.invalidate(key(1099).endpoint)
        assert second.client.closed
        active = await manager.acquire(key(1200))
        await manager.close()
        assert active.client.closed and all(pool.closed for pool in created)
        await active.release()
        assert manager.stats()["idle"] == manager.stats()["active"] == 0

    asyncio.run(run())


def test_native_zero_idle_budget_preserves_ephemeral_detection_and_never_reserves_more_fds():
    async def run():
        manager, created = native_manager(workers=4, allowance=0)
        async with await manager.acquire(key()):
            pass
        assert manager.capacity == 0 and created[0].closed and manager.stats()["idle"] == 0
        await manager.close()

    asyncio.run(run())


def test_native_clients_cannot_cross_event_loop_boundaries():
    async def create():
        manager, _ = native_manager()
        return manager

    manager = asyncio.run(create())

    async def wrong_loop():
        with pytest.raises(SessionReuseUnavailable, match="event loops"):
            await manager.acquire(key())

    asyncio.run(wrong_loop())


def test_native_error_and_existing_proxy_guard_do_not_cache_or_create_clients():
    async def run():
        manager, created = native_manager()
        with pytest.raises(ValueError):
            async with await manager.acquire(key()):
                raise ValueError("failure")
        assert created[0].closed and manager.stats()["idle"] == 0
        manager.args._proxy_config = object()
        with pytest.raises(SessionReuseUnavailable):
            await manager.acquire(key())
        assert len(created) == 1
        await manager.close()

    asyncio.run(run())


@pytest.mark.parametrize("phase", ["close", "invalidate", "release", "acquire"])
@pytest.mark.parametrize("error_type", [RuntimeError, asyncio.CancelledError])
def test_native_cleanup_visits_every_owned_client_when_first_close_permanently_fails(phase, error_type):
    async def run():
        failure = error_type("permanent first-close failure")

        class IO:
            def __init__(self, owner):
                self.owner = owner
                self.forced = False

            def close(self):
                self.forced = True
                self.owner.closed = True

        class Client:
            def __init__(self, error=None):
                self.error = error
                self.close_count = 0
                self.closed = False
                self._io = IO(self)

            async def close(self):
                self.close_count += 1
                if self.error is not None:
                    raise self.error
                self.closed = True
                await asyncio.sleep(0)

        clients: list[Any] = [Client(failure), Client(), Client()]
        created = []

        def factory(_scope) -> Any:
            created.append(clients[2])
            return clients[2]

        manager = NativeScanHttpSessions(args=SimpleNamespace(), workers=4, idle_fd_allowance=4, factory=factory)
        first_key = key(8080, headers={"Cookie": "first"})
        second_key = key(8080, headers={"Cookie": "second"}) if phase in {"invalidate", "acquire"} else key(8081)
        manager._idle[first_key] = clients[0]
        manager._idle[second_key] = clients[1]
        if phase in {"close", "release"}:
            lease = await manager.acquire(key(8082))
        with pytest.raises(error_type) as caught:
            if phase == "close":
                await manager.close()
            elif phase == "invalidate":
                await manager.invalidate(first_key.endpoint)
            elif phase == "release":
                manager.capacity = 1
                await lease.release()
            else:
                await manager.acquire(key(8080, headers={"Cookie": "new"}))
        assert caught.value is failure
        owned = clients[:2] if phase == "invalidate" else clients
        assert all(client.closed and client._io.forced and client.close_count == 1 for client in owned)
        assert not manager._active and not manager._idle
        if phase == "acquire":
            assert created == [clients[2]], "new lease must be closed when obsolete cleanup fails"
        await manager.close()

    asyncio.run(run())


@pytest.mark.parametrize("phase", ["close", "invalidate", "release", "acquire"])
@pytest.mark.parametrize("error_type", [RuntimeError, asyncio.CancelledError])
def test_sync_cleanup_visits_every_owned_pool_when_first_close_permanently_fails(phase, error_type):
    failure = error_type("permanent first-close failure")

    class Pool(HttpSessionPool):
        def __init__(self, error=None):
            super().__init__(timeout=1)
            self.error = error
            self.close_count = 0

        def close(self):
            self.close_count += 1
            super().close()
            if self.error is not None:
                raise self.error

    clients = [Pool(failure), Pool(), Pool()]
    created = []

    def factory(_scope):
        created.append(clients[2])
        return clients[2]

    manager = SyncScanHttpSessions(args=SimpleNamespace(), workers=4, idle_fd_allowance=8, factory=factory)
    first_key = key(8080, headers={"Cookie": "first"})
    second_key = key(8080, headers={"Cookie": "second"}) if phase in {"invalidate", "acquire"} else key(8081)
    manager._idle[first_key] = clients[0]
    manager._idle[second_key] = clients[1]
    if phase in {"close", "release"}:
        lease = manager.acquire(key(8082))
    with pytest.raises(error_type) as caught:
        if phase == "close":
            manager.close()
        elif phase == "invalidate":
            manager.invalidate(first_key.endpoint)
        elif phase == "release":
            manager.capacity = 1
            lease.release()
        else:
            manager.acquire(key(8080, headers={"Cookie": "new"}))
    assert caught.value is failure
    owned = clients if phase in {"close", "release"} else clients[:2]
    assert all(client._closed and client.close_count == 1 for client in owned)
    assert not manager._active and not manager._idle
    if phase == "acquire":
        assert not created, "obsolete sync pools close before constructing a new one"
    manager.close()


@pytest.mark.parametrize("fault", ["missing", "invalid_pem"])
def test_sync_tls_revalidation_error_closes_popped_idle_pool_and_actual_descriptor(tmp_path, mtls_material, fault):
    ca_file = tmp_path / "mutable-ca.pem"
    ca_file.write_bytes(mtls_material["ca_cert"].read_bytes())
    pool = HttpSessionPool(timeout=1, ca_file=str(ca_file))
    context = pool._target_context()
    scope = key(context=context, bases=("https://service.test:443/mounted",))
    manager = SyncScanHttpSessions(args=SimpleNamespace(), workers=1, idle_fd_allowance=2, factory=lambda _: pool)
    with manager.acquire(scope):
        pass
    left, right = socket.socketpair()
    connection = http.client.HTTPConnection("service.test", 443, timeout=1)
    connection.sock = left
    pool._connections.add(connection)
    pool._idle[("https", "service.test", 443)].append(connection)
    if fault == "missing":
        ca_file.unlink()
    else:
        ca_file.write_text("Not a certificate.\n")
    try:
        with pytest.raises((OSError, ValueError)):
            manager.acquire(scope)
        assert pool._closed and left.fileno() < 0
        assert not manager._idle and not manager._active
    finally:
        manager.close()
        left.close()
        right.close()
