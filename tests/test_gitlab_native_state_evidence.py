"""GitLab read proofs, metadata booleans and unread catalogues stay distinct."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.console import Console
from redposture_core.modules.gitlab import actions, render


@pytest.mark.parametrize("provided,verdict", [(False, None), (True, None), (True, False)])
def test_unread_token_catalogue_is_not_a_confirmed_zero(monkeypatch: Any, provided: bool, verdict: Any) -> None:
    calls = []

    def count(*_a: Any, token: Any, **_k: Any) -> tuple[int, None]:
        calls.append(token)
        return 4, None

    monkeypatch.setattr(actions, "_count_projects", count)
    ctx = SimpleNamespace(
        lifecycle_state=actions.GitLabLifecycleState(token_valid=verdict),
        host="qa.invalid",
        port=80,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token="candidate" if provided else None),
    )
    record = actions.collect_gitlab_data(
        ctx,
        {"https": False, "token_valid": verdict},
        {"count_only": True, "project_filters": [], "clone": False, "clone_dir": "/unused"},
    )
    assert record["public_projects_count"] == 4 and record["token_projects_count"] is None
    assert calls == [None]
    assert json.loads(render._format_record(record, "json"))["token_projects_count"] is None


@pytest.mark.parametrize("count_only", [True, False])
@pytest.mark.parametrize(
    "ending", [(0, None, {}, "connection reset"), (403, {}, {}, None), (503, {}, {}, None), (200, {}, {}, None)]
)
def test_completed_empty_page_survives_later_fault_as_partial(monkeypatch: Any, count_only: bool, ending: Any) -> None:
    replies = iter([(200, [], {"x-next-page": "2"}, None), ending])
    monkeypatch.setattr(actions, "_api_get_json", lambda *_a, **_k: next(replies))
    value, error = actions._read_project_pages(
        "qa.invalid", 80, 1, use_https=False, token=None, public_only=True, count_only=count_only
    )
    assert value == (0 if count_only else [])
    assert error and error.startswith("partial:")


@pytest.mark.parametrize("count_only", [True, False])
@pytest.mark.parametrize("payload", [[None], ["proxy row"], [7], [{"id": 1}, None]])
def test_malformed_project_rows_cannot_create_complete_zero_or_undercount(
    monkeypatch: Any, count_only: bool, payload: Any
) -> None:
    monkeypatch.setattr(actions, "_api_get_json", lambda *_a, **_k: (200, payload, {}, None))
    value, error = actions._read_project_pages(
        "qa.invalid", 80, 1, use_https=False, token=None, public_only=True, count_only=count_only
    )
    valid = [p for p in payload if isinstance(p, dict)]
    expected = (len(valid) if count_only else valid) if valid else None
    assert value == expected and error and "project" in error.lower()
    if valid:
        assert error.startswith("partial:")


def test_valid_rows_and_next_page_survive_a_malformed_row(monkeypatch: Any) -> None:
    replies = iter([(200, [{"id": 1}, "invalid"], {"x-next-page": "2"}, None), (200, [{"id": 2}], {}, None)])
    calls = []

    def request(*_a: Any, **_k: Any) -> Any:
        calls.append(_a[2])
        return next(replies)

    monkeypatch.setattr(actions, "_api_get_json", request)
    count, error = actions._count_projects("qa.invalid", 80, 1, use_https=False, token=None, public_only=True)
    assert count == 2 and error and error.startswith("partial:")
    assert len(calls) == 2 and "page=2" in calls[1]


@pytest.mark.parametrize("value", [None, "false", "true", 0, 1, [], {}])
def test_missing_or_malformed_feature_metadata_is_unknown(monkeypatch: Any, value: Any) -> None:
    monkeypatch.setattr(actions, "_api_get_json", lambda *_a, **_k: (200, [], {}, None))
    project = {
        "id": 1,
        **{name: value for name in ["issues_enabled", "merge_requests_enabled", "wiki_enabled", "snippets_enabled"]},
    }
    record = actions._probe_project_capabilities(
        "qa.invalid", 80, 1, use_https=False, token="candidate", project=project
    )
    assert record["issues_read"] is True
    assert all(
        record[name] is None
        for name in ["issues_enabled", "merge_requests_enabled", "wiki_enabled", "snippets_enabled"]
    )
    line = actions._token_access_summary_line(record)
    assert "(mr:unknown)" in line and "(wiki:unknown)" in line and "(snippets:unknown)" in line
    assert "(issues:True)" in line
    assert record.get("feature_errors")


@pytest.mark.parametrize("enabled", [True, False])
def test_completed_api_read_is_independent_of_feature_setting(monkeypatch: Any, enabled: bool) -> None:
    monkeypatch.setattr(actions, "_api_get_json", lambda *_a, **_k: (200, [], {}, None))
    project = {
        "id": 1,
        **{name: enabled for name in ["issues_enabled", "merge_requests_enabled", "wiki_enabled", "snippets_enabled"]},
    }
    result = actions._probe_project_capabilities(
        "qa.invalid", 80, 1, use_https=False, token="candidate", project=project
    )
    assert result["issues_read"] is True and result["issues_enabled"] is enabled
    assert (
        result["merge_requests_enabled"] is enabled
        and result["wiki_enabled"] is enabled
        and result["snippets_enabled"] is enabled
    )
    assert not result.get("feature_errors")


@pytest.mark.parametrize(
    "reply",
    [
        (200, {}, {}, None),
        (200, None, {}, None),
        (200, [None], {}, None),
        (404, {"message": "Tree Not Found"}, {}, None),
        (200, [], {}, "truncated " + "x" * 500),
    ],
)
def test_unavailable_or_malformed_resource_is_not_confirmed_access_or_denial(monkeypatch: Any, reply: Any) -> None:
    monkeypatch.setattr(actions, "_api_get_json", lambda *_a, **_k: reply)
    result = actions._probe_project_capabilities(
        "qa.invalid", 80, 1, use_https=False, token="candidate", project={"id": 1}
    )
    assert result["repo_read"] is None and result["issues_read"] is None and result["members_read"] is None
    assert all(result[name] for name in ["repo_error", "issues_error", "members_error"])
    if reply[3]:
        assert result["repo_error"] == reply[3]


@pytest.mark.parametrize("status", [401, 403])
def test_resource_denial_does_not_turn_feature_metadata_false(monkeypatch: Any, status: int) -> None:
    monkeypatch.setattr(actions, "_api_get_json", lambda *_a, **_k: (status, {"message": "Denied"}, {}, None))
    result = actions._probe_project_capabilities(
        "qa.invalid", 80, 1, use_https=False, token="candidate", project={"id": 1}
    )
    assert result["repo_read"] is False and result["issues_read"] is False and result["members_read"] is False
    assert result["issues_enabled"] is None and result["wiki_enabled"] is None


@pytest.mark.parametrize("value", [None, "false", [], {}, 1])
def test_unknown_archived_metadata_is_not_rendered_as_false_or_true(value: Any) -> None:
    assert "(archived:unknown)" in actions._project_summary_line({"id": 1, "archived": value})


def test_boolean_access_level_is_not_a_numeric_permission() -> None:
    assert actions._extract_access_level({"permissions": {"project_access": {"access_level": True}}}) is None


@pytest.mark.parametrize("value", [0, 2])
def test_partial_count_and_unknown_features_use_airflow_palette(capsys: Any, value: int) -> None:
    record = {
        "host": "qa.invalid",
        "port": 80,
        "status": "detected",
        "public_projects_count": value,
        "public_projects": None,
        "public_projects_error": "partial: invalid project item",
    }
    lines = render._format_detail_records(record, "txt")
    count_line = next(line for line in lines if "(projects:" in line)
    assert f"(projects:{value}+)" in count_line
    assert render._render_colored_gitlab_line(Console(no_color=False), count_line)
    colored = capsys.readouterr().out
    expected = "\x1b[1;38;5;208m" if value == 0 else "\x1b[1;38;5;196m"
    assert expected + f"projects:{value}+" in colored
    assert render._render_colored_gitlab_line(Console(no_color=True), count_line)
    assert "\x1b" not in capsys.readouterr().out + render._format_record(record, "json")
    feature_line = "GITLAB\tqa.invalid\t80\t [*] qa (repo:unknown) (issues:False) (members:True) (mr:unknown) (wiki:unknown) (snippets:unknown)"
    assert render._render_colored_gitlab_line(Console(no_color=False), feature_line)
    colored = capsys.readouterr().out
    assert "\x1b[1;38;5;208mmr:unknown" in colored


@pytest.mark.parametrize("scope", ["public", "token"])
def test_partial_inventory_lists_are_not_rendered_as_complete(scope: str) -> None:
    record = {
        "host": "qa.invalid",
        "port": 80,
        "status": "valid_credentials",
        "token_valid": True,
        "token_provided": True,
        "stages": [{"stage_name": "data"}],
        "public_projects": [{"id": 1, "path_with_namespace": "qa/public", "archived": False}],
        "token_projects": [{"id": 1, "path_with_namespace": "qa/public"}],
        "token_access": [{"id": 1, "path_with_namespace": "qa/public"}],
        f"{scope}_projects_error": "partial: invalid GitLab project items in catalogue",
    }
    lines = render._format_detail_records(record, "txt")
    target = "Public Projects" if scope == "public" else "Token Project Access"
    assert any(target in line and "(projects:1+)" in line for line in lines)
    assert any("partial:" in line for line in lines)
    assert "\x1b" not in "\n".join(lines) + render._format_record(record, "json")


def test_detail_feature_booleans_use_the_same_palette_without_marker(capsys: Any) -> None:
    line = "GITLAB\tqa.invalid\t80\t qa/project (repo:True) (issues:False) (members:unknown) (mr:unknown) (wiki:False) (snippets:True)"
    assert render._render_colored_gitlab_line(Console(no_color=False), line)
    text = capsys.readouterr().out
    assert "\x1b[1;38;5;196mrepo:True" in text
    assert "\x1b[1;92missues:False" in text
    assert "\x1b[1;38;5;208mmembers:unknown" in text and "\x1b[1;38;5;208mmr:unknown" in text
    assert render._render_colored_gitlab_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out


def test_catalogue_unknown_keeps_full_debug_reason_and_confirmed_identity(monkeypatch: Any) -> None:
    reason = "HTTP 503 from project API " + "x" * 500
    monkeypatch.setattr(actions, "_count_projects", lambda *_a, **_k: (None, reason))
    logs = []
    ctx = SimpleNamespace(
        lifecycle_state=actions.GitLabLifecycleState(token_valid=True),
        host="qa.invalid",
        port=80,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token="verified"),
        debug_emit=logs.append,
    )
    result = actions.collect_gitlab_data(
        ctx,
        {"https": False, "token_valid": True, "status": "valid_credentials"},
        {"count_only": True, "project_filters": [], "clone": False, "clone_dir": "/unused"},
    )
    assert result["token_valid"] is True and result["status"] == "valid_credentials"
    assert result["public_projects_count"] is None and result["token_projects_count"] is None
    assert result["public_projects_error"] == reason and result["token_projects_error"] == reason
    assert sum(reason in line for line in logs) == 2
