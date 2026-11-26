"""Explicit API work starts with its selected request context, not detection's socket."""

from types import SimpleNamespace

import pytest

from redposture_core import web_panels
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.modules.elastic import endpoint
from redposture_core.scheduler import NestedSchedulerCancelled


def test_same_tls_policy_does_not_reuse_the_earlier_detection_connection_pool():
    old = HttpSessionPool(timeout=1, insecure=True)
    state = SimpleNamespace(_panel_http=old)
    ctx = SimpleNamespace(
        args=SimpleNamespace(timeout=1, secure=False, ca_file=None), lifecycle_state=state, cancelled=lambda: False
    )
    created = None
    try:
        with endpoint._request_pool(ctx, {"scheme": "https", "insecure_effective": True}) as created:
            assert created is not old
            assert old._closed is True and state._panel_http is created
            assert created.insecure is True and not created._closed
        web_panels.close_panel_http(state)
        assert created._closed is True and state._panel_http is None
    finally:
        old.close()
        if created is not None:
            created.close()


def test_previous_pool_is_closed_outside_the_shared_lock(monkeypatch):
    from redposture_core.clients import http_session

    closed = []

    class Previous:
        def close(self):
            assert web_panels._PANEL_POOL_LOCK.acquire(blocking=False)
            web_panels._PANEL_POOL_LOCK.release()
            closed.append(True)

    created = HttpSessionPool(timeout=1, insecure=True)

    class Factory:
        def __new__(cls, **_kwargs):
            assert web_panels._PANEL_POOL_LOCK.acquire(blocking=False)
            web_panels._PANEL_POOL_LOCK.release()
            return created

    monkeypatch.setattr(http_session, "HttpSessionPool", Factory)
    state = SimpleNamespace(_panel_http=Previous())
    ctx = SimpleNamespace(
        args=SimpleNamespace(timeout=1, secure=False, ca_file=None), lifecycle_state=state, cancelled=lambda: False
    )
    try:
        with endpoint._request_pool(ctx, {"insecure_effective": True}) as pool:
            assert pool is created and closed == [True]
    finally:
        created.close()


def test_terminal_lifecycle_rejects_a_new_explicit_context_before_creation(monkeypatch):
    from redposture_core.clients import http_session

    def forbidden(**_kwargs):
        raise AssertionError("closed target attempted a new pool")

    monkeypatch.setattr(http_session, "HttpSessionPool", forbidden)
    ctx = SimpleNamespace(
        args=SimpleNamespace(), lifecycle_state=SimpleNamespace(_panel_http_closed=True), cancelled=lambda: False
    )
    with pytest.raises(NestedSchedulerCancelled):
        with endpoint._request_pool(ctx, {}):
            raise AssertionError("closed context entered")
