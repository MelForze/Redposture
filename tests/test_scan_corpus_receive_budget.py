"""Pure syscall-count regression; a coalesced request must not be read bytewise."""

from __future__ import annotations

import json

from tests.scan_corpus import serve_corpus_connection


class CountingSocket:
    def __init__(self, request: bytes):
        self.pending = bytearray(request)
        self.sent: list[bytes] = []
        self.recv_calls = 0

    def recv(self, count: int) -> bytes:
        self.recv_calls += 1
        value = bytes(self.pending[:count])
        del self.pending[:count]
        return value

    def sendall(self, value: bytes) -> None:
        self.sent.append(value)


def coalesced_request():
    body = b'{"jsonrpc":"2.0","id":1,"method":"apiinfo.version","params":[]}'
    first = (
        b"POST /api_jsonrpc.php HTTP/1.1\r\nHost: qa\r\nX-Filler: "
        + b"x" * 1800
        + b"\r\nContent-Type: application/json\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + body
    )
    second = b"GET /api/v2/ping/ HTTP/1.1\r\nHost: qa\r\nConnection: close\r\n\r\n"
    return first + second, body


def test_coalesced_http_packet_avoids_per_byte_receive_without_losing_body_or_next_request():
    packet, body = coalesced_request()
    sock = CountingSocket(packet)
    captures = []
    serve_corpus_connection("awx", sock, origin="http://qa", keep_alive=True, captures=captures)
    assert len(captures) == len(sock.sent) == 2 and not sock.pending
    assert captures[0][0:2] == ("POST", "/api_jsonrpc.php") and captures[0][3] == body
    assert captures[1][0:2] == ("GET", "/api/v2/ping/") and captures[1][3] == b""
    assert sock.sent[0].startswith(b"HTTP/1.1 404 ")
    assert json.loads(sock.sent[1].split(b"\r\n\r\n", 1)[1])["version"] == "24.6.1"
    assert sock.recv_calls <= 2, f"coalesced HTTP packet required {sock.recv_calls} recv calls"


def test_frozen_singlebyte_header_algorithm_exposes_the_expected_syscall_cost():
    packet, body = coalesced_request()
    sock = CountingSocket(packet)
    header = bytearray(sock.recv(4))
    while b"\r\n\r\n" not in header:
        header.extend(sock.recv(1))
    assert sock.recv(len(body)) == body
    assert sock.recv_calls > 1800
