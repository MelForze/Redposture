"""Opt-in stand-wrapper readiness and owned-resource cleanup fixtures."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run item 55 QA wrapper fixtures", allow_module_level=True)

from scripts import qa_owned_lab  # noqa: E402
from scripts.qa_owned_lab import OwnedLab  # noqa: E402
from scripts.qa_owned_volumes import VolumeLedger  # noqa: E402


class _FakeEngine:
    def __init__(self, owner: str, label: str) -> None:
        self.owner, self.label = owner, label
        self.containers: dict[str, dict[str, Any]] = {
            "foreign-container": {
                "Id": "foreign-container",
                "State": {"Running": True},
                "Config": {"Labels": {"owner": "someone-else"}},
                "Mounts": [],
            }
        }
        self.volumes = {"foreign-volume"}
        self.networks = {
            "bridge-id": {"ID": "bridge-id", "Name": "bridge", "Driver": "bridge", "Labels": ""},
            "foreign-network-id": {
                "ID": "foreign-network-id",
                "Name": "foreign-network",
                "Driver": "bridge",
                "Labels": "owner=someone-else",
            },
        }
        self.readiness_failures = 0
        self.fail_start = False
        self.executed: list[tuple[str, ...]] = []

    def __call__(self, *args: str) -> str:
        if args[:2] == ("ps", "-aq"):
            filter_position = args.index("--filter") if "--filter" in args else -1
            selector = args[filter_position + 1] if filter_position >= 0 else ""
            if "label=" in selector:
                return "\n".join(
                    key
                    for key, value in self.containers.items()
                    if value["Config"]["Labels"].get(self.label) == self.owner
                )
            if "volume=" in selector:
                return ""
            return "\n".join(self.containers)
        if args and args[0] == "inspect":
            return json.dumps([self.containers[key] for key in args[1:]])
        if args[:2] == ("volume", "ls"):
            if "--filter" in args:
                return ""
            return "\n".join(sorted(self.volumes))
        if args[:2] == ("network", "ls"):
            if "--format" in args:
                return "\n".join(json.dumps(value) for value in self.networks.values())
            if "--filter" in args:
                return "\n".join(
                    key for key, value in self.networks.items() if value.get("Labels") == self.label + "=" + self.owner
                )
            return "\n".join(self.networks)
        if args[:2] == ("network", "create"):
            self.networks["owned-network-id"] = {
                "ID": "owned-network-id",
                "Name": self.owner,
                "Driver": "bridge",
                "Labels": self.label + "=" + self.owner,
            }
            return "owned-network-id"
        if args and args[0] == "run":
            if self.fail_start:
                raise RuntimeError("controlled fake container start failure")
            name = args[args.index("--name") + 1]
            self.containers["owned-container-id"] = {
                "Id": "owned-container-id",
                "State": {"Running": True},
                "Config": {"Labels": {self.label: self.owner}},
                "Mounts": [],
                "Name": name,
            }
            return "owned-container-id"
        if args and args[0] == "exec":
            self.executed.append(args)
            if self.readiness_failures:
                self.readiness_failures -= 1
                raise RuntimeError("controlled not-ready fixture")
            return "ready"
        if args[:2] == ("logs", "--tail"):
            return "fixture logs"
        if args[:2] == ("rm", "-f"):
            self.containers.pop(args[-1], None)
            return args[-1]
        if args[:2] == ("network", "rm"):
            self.networks.pop(args[-1], None)
            return args[-1]
        raise AssertionError(args)


def _lab(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, readiness_failures: int = 0
) -> tuple[OwnedLab, _FakeEngine]:
    owner = "item55-fixture"
    label = "io.redposture.qa.owner=" + owner
    out = tmp_path / "stand"
    out.mkdir()
    lab = OwnedLab.__new__(OwnedLab)
    lab.out, lab.owner, lab.label = out, owner, label
    lab.commands, lab.mounts, lab.names = [], set(), []
    engine = _FakeEngine(owner, "io.redposture.qa.owner")
    engine.readiness_failures = readiness_failures

    def run(*args: str, **_kwargs: Any) -> str:
        assert args[0] == "docker"
        return engine(*args[1:])

    lab.run = run  # type: ignore[method-assign]
    lab.before = lab.snapshot()
    lab.volume_ledger = VolumeLedger(out / "volumes.json", "io.redposture.qa.owner", owner, lab.docker)
    lab.volume_ledger.begin()
    monkeypatch.setattr(qa_owned_lab.time, "sleep", lambda _delay: None)
    return lab, engine


def _assert_foreign_resources_preserved(lab: OwnedLab, engine: _FakeEngine) -> None:
    preservation = lab.close()
    assert preservation["containers"] and preservation["volumes"] and preservation["networks"]
    assert set(engine.containers) == {"foreign-container"}
    assert engine.containers["foreign-container"]["State"]["Running"] is True
    assert engine.volumes == {"foreign-volume"}
    assert set(engine.networks) == {"bridge-id", "foreign-network-id"}
    assert preservation["owned_remaining"] == []
    assert preservation["new_volumes"] == []


def test_owned_lab_ready_retry_then_cleanup_preserves_foreign_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab, engine = _lab(tmp_path, monkeypatch, readiness_failures=1)
    lab.start("service", "inert-image")

    lab.ready("service", "health-check", seconds=1)

    assert len(engine.executed) == 2
    _assert_foreign_resources_preserved(lab, engine)


def test_owned_lab_readiness_failure_cleans_started_fixture_and_preserves_foreign_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab, engine = _lab(tmp_path, monkeypatch, readiness_failures=1)
    lab.start("service", "inert-image")

    with pytest.raises(TimeoutError, match="service not ready"):
        lab.ready("service", "health-check", seconds=0)

    _assert_foreign_resources_preserved(lab, engine)


def test_owned_lab_failed_start_still_cleans_network_and_preserves_foreign_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab, engine = _lab(tmp_path, monkeypatch)
    engine.fail_start = True

    with pytest.raises(RuntimeError, match="controlled fake container start failure"):
        lab.start("service", "inert-image")

    _assert_foreign_resources_preserved(lab, engine)
