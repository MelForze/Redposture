"""Public root access cannot erase a completed protected-znode requirement."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.console import Console
from redposture_core.modules.zookeeper import actions


def authenticate(
    monkeypatch: pytest.MonkeyPatch, *, protected: bool, granted: bool = False
) -> tuple[SimpleNamespace, dict[str, Any], list[tuple[Any, ...]], dict[str, Any]]:
    calls: list[tuple[Any, ...]] = []

    class Client:
        def connect(self) -> None:
            calls.append(("connect",))

        def auth_digest(self, username: str, password: str) -> tuple[bool, None]:
            calls.append(("auth", username, password))
            return True, None

        def get_children2(self, path: str) -> tuple[list[str] | None, int, dict[str, Any]]:
            calls.append(("children", path))
            if path == "/":
                return ["protected"], 0, {}
            assert path == "/protected"
            return ([], 0, {}) if granted else (None, -102, {})

        def close(self) -> None:
            calls.append(("close",))

    state = actions.ZooKeeperLifecycleState(
        root_err=0,
        auth_required=protected,
        anonymous_auth_probe_results={"/": 0, **({"/protected": -102} if protected else {})},
        credential_verification_status="available" if protected else "not_requested",
        credential_verification_path="/protected" if protected else None,
    )
    ctx = SimpleNamespace(
        lifecycle_state=state,
        args=SimpleNamespace(retries=0, timeout=0.1),
        host="192.0.2.19",
        port=2181,
        credential=SimpleNamespace(username="fixture", password="unverified", source="provided"),
    )
    options: dict[str, Any] = {
        "show_znodes": False,
        "dump": True,
        "dump_limit": None,
        "query_znode": "/protected" if protected else "/",
        "probe_write": False,
        "max_znodes": 20,
    }
    monkeypatch.setattr(actions, "_zookeeper_lifecycle_client", lambda *_args: Client())
    record = actions.authenticate_zookeeper(
        ctx,
        {"module": "zookeeper", "status": "auth_required" if protected else "open_no_auth"},
        options,
    )
    return ctx, record, calls, options


@pytest.mark.parametrize(
    "protected,granted,status,verified",
    [
        (True, False, "auth_required", None),
        (False, False, "open_no_auth", None),
        (True, True, "valid_credentials", True),
    ],
)
def test_auth_policy_survives_public_root_with_unverified_digest(
    monkeypatch: pytest.MonkeyPatch, protected: bool, granted: bool, status: str, verified: bool | None
) -> None:
    ctx, record, calls, _options = authenticate(monkeypatch, protected=protected, granted=granted)
    assert record["status"] == status
    assert record["auth_required"] is protected
    assert record["provided_credentials_ok"] is verified
    assert record["anonymous_auth_probe_results"] == {"/": "ok", **({"/protected": "noauth"} if protected else {})}
    assert record["credential_auth_probe_results"] == {
        "/": "ok",
        **({"/protected": "ok" if granted else "noauth"} if protected else {}),
    }
    assert calls[:3] == [("connect",), ("auth", "fixture", "unverified"), ("children", "/")]
    assert calls.count(("children", "/protected")) == int(protected)
    assert bool(ctx.lifecycle_state.credential_clients) is bool(verified)
    assert calls.count(("close",)) == int(verified is not True)


def test_unverified_protected_actor_does_not_become_anonymous_write_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx, record, _calls, options = authenticate(monkeypatch, protected=True)

    def forbidden_client(*_args: Any) -> None:
        raise AssertionError("unverified protected actor opened an anonymous mutation session")

    monkeypatch.setattr(actions, "_zookeeper_lifecycle_client", forbidden_client)
    result = actions.probe_zookeeper_capabilities(ctx, record, {**options, "probe_write": True})
    assert result["probe_write_requested"] is True
    assert result["can_create_znode"] is None and result["can_delete_znode"] is None
    assert result["znode_capability_identity"] is None
    assert result["znode_capability_error"] == "no verified identity available"


@pytest.mark.parametrize("no_color", [False, True])
def test_unverified_protected_output_stays_neutral_with_full_json_policy(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], no_color: bool
) -> None:
    _ctx, record, _calls, _options = authenticate(monkeypatch, protected=True)
    line = actions._format_record(record, "txt")
    assert " [*] fixture:unverified " in line
    assert "credentials unverified" in line
    assert " [+] " not in line and " [-] " not in line
    assert "\x1b" not in line
    exported = json.loads(actions._format_record(record, "json"))
    assert exported["auth_required"] is True and exported["provided_credentials_ok"] is None
    assert exported["status"] == "auth_required"
    assert "\x1b" not in json.dumps(exported)
    assert actions._render_colored_zookeeper_line(Console(no_color=no_color), line)
    colored = capsys.readouterr().out
    if no_color:
        assert "\x1b" not in colored
    else:
        assert "\x1b[1;97m[*]\x1b[0m" in colored
        assert "\x1b[1;38;5;208m" in colored
