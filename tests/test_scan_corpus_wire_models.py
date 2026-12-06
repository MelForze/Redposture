"""Pure wire-fixture contracts; no production classifier defines the labels."""

from __future__ import annotations

import json

import pytest

from tests.scan_corpus import serve_corpus_connection


class WireSocket:
    def __init__(self, request):
        self.request = bytearray(request)
        self.sent = []

    def recv(self, count):
        result = bytes(self.request[:count])
        del self.request[:count]
        return result

    def sendall(self, value):
        self.sent.append(value)


def test_zabbix_foreign_xml_is_a_framed_parse_error_instead_of_fixture_crash():
    payload = b"<soap:Envelope>foreign API probe</soap:Envelope>"
    sock = WireSocket(
        b"POST /api_jsonrpc.php HTTP/1.1\r\nHost: qa\r\nContent-Length: "
        + str(len(payload)).encode()
        + b"\r\n\r\n"
        + payload
    )
    captures = []
    serve_corpus_connection("zabbix", sock, origin="http://qa", captures=captures)
    assert captures[0][3] == payload
    head, body = b"".join(sock.sent).split(b"\r\n\r\n", 1)
    assert b"Content-Length: " + str(len(body)).encode() in head
    assert json.loads(body)["error"]["code"] == -32700


def test_opt_in_keepalive_preserves_two_framed_responses_and_final_close():
    sock = WireSocket(
        b"GET /api/v1/serverInfo HTTP/1.1\r\nHost: qa\r\n\r\nGET /api/v1/serverInfo HTTP/1.1\r\nHost: qa\r\nConnection: close\r\n\r\n"
    )
    serve_corpus_connection("veeam", sock, origin="http://qa", keep_alive=True)
    assert len(sock.sent) == 2
    for index, frame in enumerate(sock.sent):
        head, body = frame.split(b"\r\n\r\n", 1)
        assert b"Content-Length: " + str(len(body)).encode() in head
        assert b"Connection: " + (b"keep-alive" if index == 0 else b"close") in head
        assert json.loads(body)["platform"] == "Windows"


def test_opt_in_fragmentation_preserves_exact_bytes():
    request = b"GET /api/v1/serverInfo HTTP/1.1\r\nHost: qa\r\n\r\n"
    whole, split = WireSocket(request), WireSocket(request)
    serve_corpus_connection("veeam", whole, origin="http://qa")
    serve_corpus_connection("veeam", split, origin="http://qa", fragment_bytes=7)
    assert len(split.sent) > 10 and all(len(part) <= 7 for part in split.sent)
    assert b"".join(whole.sent) == b"".join(split.sent)


@pytest.mark.parametrize(
    "wire_request,expected",
    [
        (b"GET / HTTP/1.1\r\n", b"-ERR wrong number of arguments for 'get' command\r\n"),
        (b"WHATEVER\r\n", b"-ERR unknown command 'WHATEVER'\r\n"),
        (b"POST / HTTP/1.1\r\n", b""),
        (b"\x16\x03\x01\x00\x01", b""),
    ],
)
def test_opt_in_redis_foreign_protocol_profiles_are_distinct(wire_request, expected):
    sock = WireSocket(wire_request)
    serve_corpus_connection("redis", sock, origin="http://qa", realistic_foreign=True)
    assert b"".join(sock.sent) == expected


def test_resp_ping_and_info_are_parsed_as_complete_commands():
    sock = WireSocket(b"*1\r\n$4\r\nPING\r\n*1\r\n$4\r\nINFO\r\n")
    serve_corpus_connection("redis", sock, origin="http://qa", realistic_foreign=True)
    response = b"".join(sock.sent)
    assert response.startswith(b"+PONG\r\n$") and response.endswith(b"\r\n")
    bulk = response.removeprefix(b"+PONG\r\n$")
    size, value = bulk.split(b"\r\n", 1)
    assert len(value) == int(size) + 2 and b"redis_version:7.0.3" in value


@pytest.mark.parametrize("module,identity_path", [("awx", "/api/"), ("splunk", "/services/server/info")])
@pytest.mark.parametrize("framing", ["length", "chunked"])
@pytest.mark.parametrize(
    "payload", [b'{"jsonrpc":"2.0","id":1,"method":"apiinfo.version"}', b"<soap:Envelope/>", b"[]"]
)
def test_foreign_post_body_is_fully_consumed_before_404_and_next_identity(module, identity_path, framing, payload):
    if framing == "length":
        wire = b"Content-Length: " + str(len(payload)).encode() + b"\r\n\r\n" + payload
    else:
        pieces = [payload[index : index + 7] for index in range(0, len(payload), 7)]
        wire = (
            b"Transfer-Encoding: chunked\r\n\r\n"
            + b"".join(hex(len(piece))[2:].encode() + b";qa=1\r\n" + piece + b"\r\n" for piece in pieces)
            + b"0\r\nX-QA: trailer\r\n\r\n"
        )
    request = b"POST /api_jsonrpc.php HTTP/1.1\r\nHost: qa\r\n" + wire
    request += b"GET " + identity_path.encode() + b" HTTP/1.1\r\nHost: qa\r\nConnection: close\r\n\r\n"
    sock = WireSocket(request)
    captures = []
    serve_corpus_connection(module, sock, origin="http://qa", keep_alive=True, captures=captures)
    assert len(sock.sent) == 2 and not sock.request
    assert captures[0][3] == payload and captures[1][0:2] == ("GET", identity_path)
    for index, frame in enumerate(sock.sent):
        head, body = frame.split(b"\r\n\r\n", 1)
        assert head.startswith(b"HTTP/1.1 " + (b"404" if index == 0 else b"200"))
        assert b"Content-Length: " + str(len(body)).encode() in head
        assert b"Connection: " + (b"keep-alive" if index == 0 else b"close") in head
        assert isinstance(json.loads(body), dict)


@pytest.mark.parametrize("module,path", [("awx", "/api/"), ("splunk", "/services/server/info")])
def test_get_identity_document_cannot_be_borrowed_by_foreign_post(module, path):
    sock = WireSocket(b"POST " + path.encode() + b" HTTP/1.1\r\nHost: qa\r\nContent-Length: 2\r\n\r\n{}")
    serve_corpus_connection(module, sock, origin="http://qa")
    assert b"".join(sock.sent).startswith(b"HTTP/1.1 404 QA\r\n")


def test_head_keepalive_never_injects_a_body_before_the_next_response():
    sock = WireSocket(
        b"HEAD /api/v1/serverInfo HTTP/1.1\r\nHost: qa\r\n\r\nGET /api/v1/serverInfo HTTP/1.1\r\nHost: qa\r\nConnection: keep-alive, close\r\n\r\n"
    )
    serve_corpus_connection("veeam", sock, origin="http://qa", keep_alive=True)
    assert len(sock.sent) == 2
    head, body = sock.sent[0].split(b"\r\n\r\n", 1)
    assert b"Content-Length: 0" not in head and not body
    assert b"Connection: close\r\n" in sock.sent[1] and sock.sent[1].endswith(b"}")


@pytest.mark.parametrize(
    "framing,body",
    [
        (b"Content-Length: -1", b""),
        (b"Content-Length: 1048577", b""),
        (b"Content-Length: 2\r\nContent-Length: 2", b"{}"),
        (b"Transfer-Encoding: chunked\r\nContent-Length: 2", b"{}"),
        (b"Transfer-Encoding: chunked", b"-1\r\n"),
        (b"Transfer-Encoding: chunked", b"2\r\n{}x\n"),
    ],
)
def test_ambiguous_or_invalid_body_framing_is_rejected_before_application_dispatch(framing, body):
    sock = WireSocket(b"POST /api_jsonrpc.php HTTP/1.1\r\nHost: qa\r\n" + framing + b"\r\n\r\n" + body)
    with pytest.raises(ValueError):
        serve_corpus_connection("awx", sock, origin="http://qa")
    assert not sock.sent


def test_recursive_or_nonobject_json_is_a_framed_error_instead_of_fixture_exception():
    payload = b"[" * 1500 + b"0" + b"]" * 1500
    sock = WireSocket(
        b"POST /api_jsonrpc.php HTTP/1.1\r\nHost: qa\r\nContent-Length: "
        + str(len(payload)).encode()
        + b"\r\n\r\n"
        + payload
    )
    serve_corpus_connection("zabbix", sock, origin="http://qa")
    head, body = b"".join(sock.sent).split(b"\r\n\r\n", 1)
    assert b"200" in head and json.loads(body)["error"]["code"] in {-32700, -32600}
