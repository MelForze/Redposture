"""Actual Harbor detection preserves raw systeminfo posture without actor grants."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.modules.harbor.stage import build_harbor_plan, build_harbor_spec
from redposture_core.modules.registry import actions
from redposture_core.stage_runtime import AuditCommandRunner

FIELDS = ("has_ca_root", "notification_enable", "primary_auth_mode", "read_only", "self_registration")


@pytest.mark.parametrize("mode", ["mixed", "inverse", "null", "missing", "foreign_nested", "unavailable"])
def test_actual_public_systeminfo_flags_keep_raw_metadata_scope(monkeypatch, tmp_path, mode):
    attributes: dict[str, Any] = {key: bool(index % 2) for index, key in enumerate(FIELDS)}
    if mode == "inverse":
        attributes = {key: not value for key, value in attributes.items()}
    elif mode == "null":
        attributes = dict.fromkeys(FIELDS)
    elif mode in {"missing", "foreign_nested", "unavailable"}:
        attributes = {}
    payload = {"harbor_version": "v2.11.1-6b7ecba1", "auth_mode": "db_auth", **attributes}
    if mode == "foreign_nested":
        payload["other_object"] = dict.fromkeys(FIELDS, True)
    calls = []

    def request(_host, _port, _method, path, _timeout, **_kwargs):
        calls.append(path)
        if path == "/v2/":
            return (
                401,
                b'{"errors":[{"code":"UNAUTHORIZED"}]}',
                {
                    "docker-distribution-api-version": "registry/2.0",
                    "www-authenticate": 'Bearer realm="http://harbor.local/service/token",service="harbor-registry"',
                },
                None,
            )
        assert path == "/api/v2.0/systeminfo"
        return (
            (503, b"upstream unavailable", {}, None)
            if mode == "unavailable"
            else (200, json.dumps(payload).encode(), {}, None)
        )

    monkeypatch.setattr(actions, "_http_request", request)
    args = parse_args(["harbor", "-t", "127.0.0.1:5000", "--no-color", "-f", "json"])
    args._registry_console = Console(no_color=True)
    lines = []
    outcome = AuditCommandRunner(args=args, spec=build_harbor_spec(args), emit_line=lines.append).run_plan(
        build_harbor_plan(args)
    )
    assert len(outcome.records) == 1
    documents = [json.loads(line) for line in lines if line.startswith("{")]
    assert len(documents) == 1
    public = documents[0]
    file = tmp_path / "result.json"
    file.write_text(json.dumps(public))
    saved = json.loads(file.read_text())
    if mode == "unavailable":
        assert saved["harbor_info"] is None
    else:
        assert saved["harbor_info"] == payload and saved["is_harbor"] is True
        for field in FIELDS:
            assert (field in saved["harbor_info"]) is (field in attributes)
            if field in attributes:
                assert saved["harbor_info"][field] is attributes[field]
    assert saved.get("provided_credentials_ok") is not True
    assert saved.get("harbor_repository_count") is None
    assert calls == ["/v2/", "/api/v2.0/systeminfo"]
    assert "\x1b" not in file.read_text() + "".join(lines)
