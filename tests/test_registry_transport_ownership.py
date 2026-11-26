"""Closed target-local state must not redirect later standalone transfers."""

from __future__ import annotations

import threading

import pytest

from redposture_core.modules.registry import actions


@pytest.fixture(autouse=True)
def restore_transport():
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    yield
    actions._THREAD_LOCAL_HTTP.state = previous


@pytest.mark.parametrize("other_thread", [False, True])
def test_closed_lifecycle_cannot_rewrite_a_later_target(other_thread):
    state = actions.RegistryLifecycleState(host="first.invalid", port=5001, scheme="https", base_path="/old")
    actions._activate_registry_transport(state)
    if other_thread:
        worker = threading.Thread(target=state.close)
        worker.start()
        worker.join(timeout=2)
        assert not worker.is_alive()
    else:
        state.close()
    assert actions._registry_transfer_url("second.invalid", 5000, "/v2/new", 1, resolve=False) == (
        "http://second.invalid:5000/v2/new"
    )


def test_closing_an_old_state_does_not_remove_the_current_target():
    old = actions.RegistryLifecycleState(host="old.invalid", port=5000)
    active = actions.RegistryLifecycleState(host="active.invalid", port=443, scheme="https", base_path="/prefix")
    actions._activate_registry_transport(active)
    old.close()
    assert actions._registry_transfer_url("active.invalid", 443, "/v2/new", 1, resolve=False) == (
        "https://active.invalid:443/prefix/v2/new"
    )
