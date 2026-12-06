"""Pure segmented/coalesced fixture reads preserve bounded carry and body bytes."""

from __future__ import annotations

import pytest

from tests.scan_corpus import _http_body
from tests.scan_wire_reader import BufferedWireReader
from tests.test_network_fingerprint_matrix import _read_exact
from tests.test_scan_corpus_receive_budget import CountingSocket, coalesced_request


class SegmentedSocket(CountingSocket):
    def __init__(self, request, fragment):
        super().__init__(request)
        self.fragment = fragment

    def recv(self, count):
        return super().recv(min(count, self.fragment))


def headers(document):
    return {
        name.decode().lower(): value.decode().strip()
        for line in document.split(b"\r\n")[1:]
        for name, value in [line.split(b":", 1)]
    }


@pytest.mark.parametrize("fragment", [1, 2, 7, 31, 4096])
def test_buffered_headers_body_and_next_request_share_one_carry(fragment):
    packet, body = coalesced_request()
    sock = SegmentedSocket(packet, fragment)
    reader = BufferedWireReader(sock, _read_exact(sock, 4))
    first = reader.read_headers()
    assert first.startswith(b"POST /api_jsonrpc.php HTTP/1.1\r\n")
    assert _http_body(reader, headers(first)) == body
    second = reader.read_headers()
    assert second.startswith(b"GET /api/v2/ping/ HTTP/1.1\r\n")
    assert _http_body(reader, headers(second)) == b""
    assert reader.buffered_bytes == 0 and not sock.pending
    if fragment == 4096:
        assert sock.recv_calls <= 2


@pytest.mark.parametrize("fragment", [1, 3, 29, 4096])
def test_chunked_utf8_and_trailers_preserve_the_next_request(fragment):
    payload = '{"label":"snow ☃ / Москва"}'.encode()
    pieces = [payload[index : index + 3] for index in range(0, len(payload), 3)]
    wire = b"".join(hex(len(piece))[2:].encode() + b";qa=1\r\n" + piece + b"\r\n" for piece in pieces)
    request = (
        b"POST /api_jsonrpc.php HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        + wire
        + b"0\r\nX-QA: trailer\r\n\r\nGET /api/ HTTP/1.1\r\nConnection: close\r\n\r\n"
    )
    sock = SegmentedSocket(request, fragment)
    reader = BufferedWireReader(sock)
    head = reader.read_headers()
    assert _http_body(reader, headers(head)) == payload
    assert reader.read_headers() == b"GET /api/ HTTP/1.1\r\nConnection: close"
    assert reader.buffered_bytes == 0 and not sock.pending


def test_header_limit_bounds_carry_instead_of_buffering_a_foreign_stream():
    sock = CountingSocket(b"x" * (65536 + 500))
    reader = BufferedWireReader(sock)
    with pytest.raises(ValueError, match="out-of-corpus"):
        reader.read_headers()
    assert reader.buffered_bytes == 65536 and len(sock.pending) == 500
    assert sock.recv_calls == 16


def test_short_or_truncated_body_is_not_returned_as_complete():
    reader = BufferedWireReader(CountingSocket(b"{}"))
    with pytest.raises(EOFError):
        _http_body(reader, {"content-length": "3"})
