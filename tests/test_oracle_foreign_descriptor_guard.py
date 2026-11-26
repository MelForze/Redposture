"""A foreign service must not reach the full Oracle driver after STATUS fails."""

from __future__ import annotations

from typing import Any

import pytest

from redposture_core.modules.oracle import actions as oracle


@pytest.mark.parametrize(
    ("protocol", "wallet", "fingerprint", "expected_calls"),
    [
        ("tcp", None, False, ["fingerprint"]),
        ("tcp", None, True, ["fingerprint", "full_probe"]),
        ("tcps", "qa-wallet", False, ["full_probe"]),
    ],
)
def test_status_failed_descriptor_requires_bounded_tns_proof(
    monkeypatch: pytest.MonkeyPatch,
    protocol: str,
    wallet: str | None,
    fingerprint: bool,
    expected_calls: list[str],
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(
        oracle,
        "tns_listener_command",
        lambda *_args, **_kwargs: {"ok": False, "error": "unavailable", "text": ""},
    )

    def probe(*_args: Any, **kwargs: Any) -> bool:
        assert kwargs["service"] == "FREEPDB1"
        assert kwargs["protocol"] == protocol
        calls.append("fingerprint")
        return fingerprint

    def full_probe(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
        calls.append("full_probe")
        return [
            {
                "protocol": protocol,
                "service": "FREEPDB1",
                "sid": None,
                "status": "available",
                "exists": True,
                "auth_required": True,
                "error": "ORA-01017",
            }
        ]

    monkeypatch.setattr(oracle, "tns_service_fingerprint", probe, raising=False)
    monkeypatch.setattr(oracle, "_probe_listener_targets", full_probe)
    record = oracle._audit_oracle_host(
        "127.0.0.1",
        1521,
        0.5,
        0,
        protocol=protocol,
        service="FREEPDB1",
        sid=None,
        wallet=wallet,
        ssl_server_dn=None,
        insecure=False,
        credential_candidates=[],
        as_sysdba=False,
        show_pdbs=False,
        show_users=False,
        show_roles=False,
        show_privs=False,
        show_schemas=False,
        show_tables=False,
        schema=None,
        table=None,
        dump_rows=False,
        dump_limit=None,
        query=None,
        privesc_check=False,
        privesc_chain=False,
        exec_cmd=None,
        exec_method="auto",
        reverse_shell=None,
        reverse_shell_type="bash",
        os_read=None,
        os_write=None,
        download=None,
        delete=None,
        wallet_search=False,
        hashes=False,
        sensitive_scan=False,
        dblink_check=False,
    )
    assert calls == expected_calls
    assert record["is_oracle"] is ("full_probe" in expected_calls)
