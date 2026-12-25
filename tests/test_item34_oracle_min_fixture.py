"""Opt-in Oracle accuracy fixture regression; all traffic is loopback-only."""

from __future__ import annotations

import importlib.util
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run Oracle fixture regressions", allow_module_level=True)

from redposture_core.clients.oracle import OracleTnsError, build_tns_connect_packet, parse_tns_packet  # noqa: E402
from tests.test_network_fingerprint_matrix import _native_response  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


class _PacketSocket:
    def __init__(self, packet: bytes) -> None:
        self._remaining = packet[4:]
        self.sent = b""

    def recv(self, size: int) -> bytes:
        chunk, self._remaining = self._remaining[:size], self._remaining[size:]
        return chunk

    def sendall(self, data: bytes) -> None:
        self.sent += data


@pytest.mark.parametrize(
    ("connect_data", "expected_type"),
    [
        ("(DESCRIPTION=(CONNECT_DATA=(COMMAND=status)))", 6),
        ("(DESCRIPTION=(CONNECT_DATA=(COMMAND=services)))", 6),
        ("(DESCRIPTION=(CONNECT_DATA=(COMMAND=version)))", 6),
        ("(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=FREEPDB1)))", 4),
    ],
    ids=["listener-status", "listener-services", "listener-version", "database-service"],
)
def test_oracle_fixture_returns_packet_type_for_request_kind(connect_data: str, expected_type: int) -> None:
    request = build_tns_connect_packet(connect_data)
    sock = _PacketSocket(request)

    _native_response("oracle", sock, request[:4])

    response = parse_tns_packet(sock.sent)
    assert response["length"] == len(sock.sent)
    assert response["type"] == expected_type
    if expected_type == 6:
        assert "TNSLSNR" in response["text"]
        assert "FREEPDB1" in response["text"]
    else:
        payload = response["payload"]
        reason_length = struct.unpack(">H", payload[2:4])[0]
        assert payload[:2] == b"\x01\x00"
        assert reason_length == len(payload) - 4
        assert b"ORA-12514" in payload[4:]


def test_malformed_tns_frame_remains_parser_only_and_bounded() -> None:
    # Keep malformed-wire coverage at the parser boundary. The detector child
    # below exercises only valid loopback packets and therefore cannot hang on
    # an intentionally incomplete frame.
    with pytest.raises(OracleTnsError, match="truncated TNS packet body"):
        parse_tns_packet(b"\x00\x09\x00\x00\x06\x00\x00\x00")


def test_oracle_accuracy_module_cases_finish_with_installed_sdk() -> None:
    if importlib.util.find_spec("oracledb") is None:
        pytest.skip("python-oracledb is not installed in this environment")

    child = r"""
import json
from scripts.detection_accuracy import classify, module_cases
rows = module_cases("oracle")
print(json.dumps({"summary": classify(rows), "rows": len(rows), "errors": [row for row in rows if row.get("error_type")]}))
"""
    result = subprocess.run(
        [sys.executable, "-c", child],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert result.returncode == 0, result.stderr[-4000:]
    output = json.loads(result.stdout.strip().splitlines()[-1])
    assert output["rows"] >= 4
    assert output["summary"]["status"] == "PASS", json.dumps(output, indent=2)
