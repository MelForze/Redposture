"""Anonymous catalogue counts cannot fill a different credential's result."""

from __future__ import annotations

import pytest

from redposture_core.console import Console
from redposture_core.modules.registry import actions
from tests.test_registry_verified_probe_handoff import context, detected


@pytest.fixture(autouse=True)
def restore_transport():
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    yield
    actions._THREAD_LOCAL_HTTP.state = previous


@pytest.mark.parametrize(
    "count,rows",
    [
        ("harbor_project_count", "harbor_projects"),
        ("gitlab_repository_count", "gitlab_repositories"),
        ("nexus_repository_count", "nexus_repository_details"),
    ],
)
@pytest.mark.parametrize("items", [[], [{"name": "one"}, {"name": "two"}], None])
def test_current_credential_count_is_not_an_anonymous_count(monkeypatch, count, rows, items):
    ctx = context()
    prior = {**detected(), "status": "valid_credentials", "provided_credentials_ok": True, count: 7}
    result = {"status": "open_no_auth", "is_registry": True, rows: items, count: None}
    monkeypatch.setattr(actions, "_audit_registry_host_core", lambda *_a, **_k: dict(result))
    data = actions.collect_registry_data(ctx, prior, options())
    assert data.get(count) == (len(items) if items is not None else None)
    assert data["provided_credentials_ok"] is True and data["status"] == "valid_credentials"
    assert prior[count] == 7 and result[count] is None


def options():
    return dict(
        docker=False,
        show_images=False,
        show_repositories=False,
        show_tags=False,
        repository=None,
        tag=None,
        metadata=False,
        harbor=True,
        gitlab=False,
        nexus=False,
        assets=False,
        inspect=False,
        image=None,
        download=False,
        download_dir="unused",
        console=Console(),
    )
