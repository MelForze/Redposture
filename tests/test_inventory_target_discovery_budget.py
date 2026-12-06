"""A target's discovery deadline spans credential runs; authentication remains isolated."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core import inventory_live, storage_discovery, wazuh_live
from redposture_core.cli import main
from redposture_core.inventory_adapters import awx
from redposture_core.inventory_credentials import _DEFAULT_PAIRS
from redposture_core.inventory_discovery import new_collector


class Clock:
    now = 100.0


def exercise(
    monkeypatch: Any,
    capsys: Any,
    command: str,
    *,
    clock: Clock | None = None,
    targets: tuple[str, ...] = ("https://service.invalid",),
) -> tuple[list[dict[str, Any]], list[float]]:
    clock = clock or Clock()
    monkeypatch.setattr(storage_discovery.time, "monotonic", lambda: clock.now)
    pairs = (("first-reader", "first-password"), ("second-reader", "second-password"))
    monkeypatch.setitem(_DEFAULT_PAIRS, command, pairs)
    attempts: list[tuple[str, str]] = []
    deadlines: list[float] = []
    pools: list[Any] = []

    class Pool:
        def __init__(self, **_kwargs: Any) -> None:
            self.closed = False
            pools.append(self)

        def close(self) -> None:
            self.closed = True

    def row(base: str, user: str, password: str, seconds: float) -> dict[str, Any]:
        attempts.append((user, password))
        result: dict[str, Any] = {
            "product": "awx" if command == "awx" else "wazuh.manager",
            "surface": "manager",
            "status": "identified",
            "product_version": "24.6.1" if command == "awx" else "4.14.11",
            "auth": {"status": "accepted"},
            "auth_required": True,
            "inventory": {"visible_agent_count": len(attempts)},
            "sources": {},
        }
        collector = new_collector(command, base, result, seconds)
        deadlines.append(collector.deadline)
        if collector.allowed():
            collector.add("configuration", {"password": user + "-secret-12345678"})
            clock.now += 11
        result["content_discovery"] = collector.result()
        return result

    if command == "awx":

        def inspect(
            base: str, _pool: Any, *, token: str | None, username: str, password: str, **kwargs: Any
        ) -> dict[str, Any]:
            assert token is None and kwargs["discover"] is True
            return row(base, username, password, kwargs["discover_time"])

        monkeypatch.setattr(awx, "inspect", inspect)
        monkeypatch.setattr(inventory_live, "HttpSessionPool", Pool)
        assert len(targets) == 1
        options = ["awx", "-t", targets[0]]
    else:

        def manager(base: str, _pool: Any, username: str, password: str, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["discover"] is True
            return row(base, username, password, kwargs["discover_time"])

        monkeypatch.setitem(wazuh_live._READERS, "manager", manager)
        monkeypatch.setattr(wazuh_live, "HttpSessionPool", Pool)
        options = ["wazuh", "-t", ",".join(targets), "--surface", "manager", "--workers", "1"]
    assert main(options + ["--defcreds", "--discover", "--discover-time", "10", "-f", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)["targets"]
    count = 2 * len(targets)
    assert attempts == list(pairs) * len(targets)
    assert len(pools) == count and all(pool.closed for pool in pools)
    assert len({id(pool) for pool in pools}) == count
    assert [item["auth"]["status"] for item in rows] == ["accepted"] * count
    assert [item["inventory"]["visible_agent_count"] for item in rows] == list(range(1, count + 1))
    return rows, deadlines


def test_inventory_command_uses_one_target_budget_across_two_pairs(monkeypatch: Any, capsys: Any) -> None:
    rows, deadlines = exercise(monkeypatch, capsys, "awx")
    assert deadlines == [110.0, 110.0]
    assert rows[0]["content_discovery"]["status"] == "complete"
    assert [finding["value"] for finding in rows[0]["content_discovery"]["findings"]] == [
        "first-reader-secret-12345678"
    ]
    assert rows[1]["content_discovery"]["status"] == "partial"
    assert rows[1]["content_discovery"]["findings"] == []
    assert "discover_time" in rows[1]["content_discovery"]["partial_reasons"]


def test_wazuh_command_uses_one_target_budget_across_two_pairs(monkeypatch: Any, capsys: Any) -> None:
    rows, deadlines = exercise(monkeypatch, capsys, "wazuh")
    assert deadlines == [110.0, 110.0]
    assert rows[0]["content_discovery"]["status"] == "complete"
    assert rows[1]["content_discovery"]["status"] == "partial"
    assert rows[1]["content_discovery"]["findings"] == []


@pytest.mark.parametrize("command", ["awx", "wazuh"])
def test_new_command_on_the_same_target_starts_a_fresh_budget(monkeypatch: Any, capsys: Any, command: str) -> None:
    clock = Clock()
    _rows, first = exercise(monkeypatch, capsys, command, clock=clock)
    _rows, second = exercise(monkeypatch, capsys, command, clock=clock)
    assert first == [110.0, 110.0]
    assert second == [121.0, 121.0]


def test_wazuh_each_target_has_its_own_budget_even_on_one_worker(monkeypatch: Any, capsys: Any) -> None:
    rows, deadlines = exercise(monkeypatch, capsys, "wazuh", targets=("https://one.invalid", "https://two.invalid"))
    assert deadlines == [110.0, 110.0, 121.0, 121.0]
    assert [row["content_discovery"]["status"] for row in rows] == ["complete", "partial", "complete", "partial"]
    assert [row["host"] for row in rows] == ["one.invalid", "one.invalid", "two.invalid", "two.invalid"]


def test_scope_starts_lazily_and_plain_collectors_remain_independent(monkeypatch: Any) -> None:
    from redposture_core.inventory_discovery import target_discovery_budget

    clock = Clock()
    monkeypatch.setattr(storage_discovery.time, "monotonic", lambda: clock.now)
    row: dict[str, Any] = {"auth": {"status": "accepted"}}
    with target_discovery_budget("https://host.invalid/prefix/"):
        clock.now = 200
        first = new_collector("awx", "https://HOST.invalid:443/prefix", row, 10)
        clock.now = 205
        second = new_collector("awx", "https://host.invalid/prefix/", row, 10)
        assert first.deadline == second.deadline == 210
    clock.now = 220
    first = new_collector("awx", "https://host.invalid/prefix", row, 10)
    clock.now = 225
    second = new_collector("awx", "https://host.invalid/prefix", row, 10)
    assert (first.deadline, second.deadline) == (230, 235)


def test_nested_scope_and_exception_restore_the_outer_clock(monkeypatch: Any) -> None:
    from redposture_core.inventory_discovery import target_discovery_budget

    clock = Clock()
    monkeypatch.setattr(storage_discovery.time, "monotonic", lambda: clock.now)
    row: dict[str, Any] = {"auth": {"status": "accepted"}}
    with target_discovery_budget("https://first.invalid"):
        assert new_collector("awx", "https://first.invalid", row, 10).deadline == 110
        clock.now = 105
        with pytest.raises(RuntimeError, match="test interruption"):
            with target_discovery_budget("https://second.invalid"):
                assert new_collector("awx", "https://second.invalid", row, 10).deadline == 115
                raise RuntimeError("test interruption")
        clock.now = 109
        assert new_collector("awx", "https://first.invalid", row, 10).deadline == 110
    clock.now = 120
    assert new_collector("awx", "https://first.invalid", row, 10).deadline == 130


def test_different_target_or_mount_cannot_borrow_the_scoped_clock(monkeypatch: Any) -> None:
    from redposture_core.inventory_discovery import target_discovery_budget

    clock = Clock()
    monkeypatch.setattr(storage_discovery.time, "monotonic", lambda: clock.now)
    row: dict[str, Any] = {"auth": {"status": "accepted"}}
    with target_discovery_budget("https://host.invalid/one"):
        assert new_collector("awx", "https://host.invalid/one", row, 10).deadline == 110
        clock.now = 109
        assert new_collector("awx", "https://other.invalid/one", row, 10).deadline == 119
        assert new_collector("awx", "https://host.invalid/two", row, 10).deadline == 119
        assert new_collector("awx", "http://host.invalid/one", row, 10).deadline == 119
