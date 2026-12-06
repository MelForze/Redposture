"""Per-pair inventory authentication, validation and output contracts."""

from __future__ import annotations

import json
from argparse import Namespace
from types import SimpleNamespace

import pytest

from redposture_core import inventory_live
from redposture_core.cli import main
from redposture_core.inventory_adapters import awx
from redposture_core.inventory_credentials import _DEFAULT_PAIRS, credential_runs


@pytest.mark.parametrize(
    "options",
    [
        dict(username="u", password=None),
        dict(username="u", password="p", defcreds=True),
        dict(username="u", password="p", token_file="token"),
        dict(defcreds=True, token_file="token"),
    ],
)
def test_conflicting_credentials_fail_before_requests(options):
    with pytest.raises(ValueError):
        credential_runs(Namespace(command="awx", **options))


def test_empty_password_is_supported_and_defaults_do_not_repeat():
    runs = credential_runs(Namespace(command="awx", username="u", password=""))
    assert [(row.username, row.password) for row in runs] == [("u", "")]
    for module, pairs in _DEFAULT_PAIRS.items():
        assert len(pairs) == len(set(pairs))
        assert pairs
        assert len(credential_runs(Namespace(command=module, defcreds=True))) == len(pairs)


def test_every_pair_gets_independent_capabilities(monkeypatch, capsys):
    pools, calls = [], []

    class Pool:
        def __init__(self, **_):
            pools.append(self)
            self.closed = False

        def close(self):
            self.closed = True

    def inspect(base, pool, *, token, username, password):
        calls.append((username, password))
        assert not pool.closed and token is None
        state = "accepted" if len(calls) != 2 else "rejected"
        return {
            "status": "identified",
            "product": "awx",
            "product_version": "24.6.1",
            "auth": {"status": state},
            "inventory": {"count": len(calls)},
            "sources": {"catalog": "allowed"},
        }

    monkeypatch.setattr(awx, "inspect", inspect)
    monkeypatch.setattr(inventory_live, "HttpSessionPool", Pool)
    assert main(["awx", "-t", "https://awx.invalid", "--defcreds", "-f", "json"]) == 0
    rows = json.loads(capsys.readouterr().out)["targets"]
    assert calls == list(_DEFAULT_PAIRS["awx"])
    assert [row["auth"]["status"] for row in rows] == ["accepted", "rejected", "accepted"]
    assert [row["inventory"]["count"] for row in rows] == [1, 2, 3]
    assert all(pool.closed for pool in pools)
    assert len({id(pool) for pool in pools}) == len(calls)
    assert all(row["credential"]["source"] == "default" for row in rows)


def test_transport_failure_does_not_skip_other_pairs(monkeypatch, capsys):
    calls = []

    def inspect(*_, **kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise TimeoutError("sensitive response text")
        return {"status": "identified", "product_version": "24.6.1", "auth": {"status": "rejected"}}

    monkeypatch.setattr(awx, "inspect", inspect)
    monkeypatch.setattr(inventory_live, "HttpSessionPool", lambda **_: SimpleNamespace(close=lambda: None))
    assert main(["awx", "-t", "https://awx.invalid", "--defcreds", "-f", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert len(calls) == len(_DEFAULT_PAIRS["awx"]) == len(report["targets"])
    assert report["targets"][0]["auth"] == {"status": "unknown", "reason": "transport_error"}
    assert "sensitive response text" not in str(report)


def test_pair_render_uses_shared_palette(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    row = {
        "host": "awx.invalid",
        "port": 443,
        "status": "identified",
        "product_version": "24.6.1",
        "auth": {"status": "accepted"},
        "credential": {"username": "alice", "password": "pass"},
    }
    text = inventory_live._render("awx", row, color=True)
    assert "\x1b[1;92m[+]\x1b[0m" in text
    assert "\x1b[1;38;5;196malice:pass\x1b[0m" in text
    row["auth"]["status"] = "rejected"
    text = inventory_live._render("awx", row, color=True)
    assert "\x1b[1;38;5;196m[-]\x1b[0m" in text
    assert "\x1b[1;97malice:pass\x1b[0m" in text
    assert "\x1b" not in inventory_live._render("awx", row, color=False)


def test_existing_output_prevents_credential_request(monkeypatch, tmp_path):
    target = tmp_path / "existing"
    target.write_text("keep")
    monkeypatch.setattr(
        awx, "inspect", lambda *_args, **_kw: pytest.fail("output failure still made credential attempt")
    )
    assert main(["awx", "-t", "https://awx.invalid", "--defcreds", "-o", str(target)]) == 2
    assert target.read_text() == "keep"
