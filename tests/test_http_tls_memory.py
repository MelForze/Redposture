"""Memory TLS contracts with real OpenSSL, no network stands."""

from __future__ import annotations

import ssl
from typing import Any, cast

import pytest

from redposture_core.clients import http_tls as tls


class _MemoryPeer:
    """Raw-socket-shaped BIO server with deliberately partial client writes."""

    def __init__(self, context, *, chunk=7):
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.engine = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.chunk = chunk
        self.timeout = 1.0
        self.closed = self.handshake = False
        self.failed = None
        self.wire = bytearray()
        self.application = bytearray()

    def _pump(self):
        if self.failed is not None:
            return
        try:
            if not self.handshake:
                self.engine.do_handshake()
                self.handshake = True
            while True:
                data = self.engine.read(16384)
                if not data:
                    return
                self.application.extend(data)
                self.engine.write(data.upper())
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
            pass
        except ssl.SSLError as error:
            self.failed = error

    def send(self, data):
        count = min(self.chunk, len(data))
        part = bytes(data[:count])
        self.wire.extend(part)
        self.incoming.write(part)
        self._pump()
        return count

    def recv(self, size):
        self._pump()
        if self.outgoing.pending:
            return self.outgoing.read(size)
        if self.failed is not None:
            return b""
        if self.timeout == 0:
            raise BlockingIOError("memory peer has no pending TLS bytes")
        raise TimeoutError("memory peer has no pending TLS bytes")

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout = value

    def fileno(self):
        return -1 if self.closed else 71

    def close(self):
        self.closed = True


def _contexts(material, version, *, mutual=False, wrong_ca=False):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(material["server_cert"], material["server_key"])
    server.minimum_version = server.maximum_version = version
    client = ssl.create_default_context(cafile=str(material["wrong_ca_cert" if wrong_ca else "ca_cert"]))
    client.minimum_version = client.maximum_version = version
    if mutual:
        server.verify_mode = ssl.CERT_REQUIRED
        server.load_verify_locations(cafile=str(material["ca_cert"]))
        client.load_cert_chain(material["client_cert"], material["client_key"])
    return client, server


def _records(data):
    result = []
    offset = 0
    while offset < len(data):
        assert len(data) - offset >= 5
        length = int.from_bytes(data[offset + 3 : offset + 5], "big")
        assert len(data) - offset >= 5 + length
        result.append((data[offset], data[offset + 1 : offset + 3], data[offset + 5 : offset + 5 + length]))
        offset += 5 + length
    return result


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
@pytest.mark.parametrize("mutual", [False, True])
def test_openssl_trust_sni_mtls_keepalive_and_file_ownership(mtls_material, version, mutual):
    client, server = _contexts(mtls_material, version, mutual=mutual)
    client.minimum_version = ssl.TLSVersion.TLSv1_2
    client.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
    seen = []
    server.set_servername_callback(lambda sslobj, hostname, context: seen.append(hostname))
    raw = _MemoryPeer(server)
    sock = tls.BlockingHttpTlsSocket(raw, client, server_hostname="localhost")
    assert sock.context is client and seen == ["localhost"]
    assert sock.getpeercert() and raw.timeout == 1.0
    assert sock.version() == ("TLSv1.2" if version is ssl.TLSVersion.TLSv1_2 else "TLSv1.3")
    sock.sendall(b"hello")
    reader = sock.makefile("rb")
    assert reader.read(5) == b"HELLO"
    reader.close()
    assert not raw.closed
    sock.setblocking(False)
    with pytest.raises((ssl.SSLWantReadError, BlockingIOError)):
        sock.recv(1)
    sock.settimeout(1)
    sock.sendall(b"again")
    assert sock.recv(5) == b"AGAIN"
    records = _records(bytes(raw.wire))
    assert len(records[0][2]) == 266 and records[0][0] == records[1][0] == 22
    payload = b"z" * 100000
    sock.sendall(payload)
    reader = sock.makefile("rb")
    sock.close()
    assert not raw.closed, "HTTP Connection:close must keep the body file readable"
    assert reader.read(len(payload)) == payload.upper()
    reader.close()
    assert raw.closed


@pytest.mark.parametrize("wrong_ca,hostname", [(True, "localhost"), (False, "wrong-name.example")])
def test_wrong_trust_and_sni_fail_without_reconnect(mtls_material, wrong_ca, hostname):
    client, server = _contexts(mtls_material, ssl.TLSVersion.TLSv1_2, wrong_ca=wrong_ca)
    client.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
    raw = _MemoryPeer(server)
    with pytest.raises(ssl.SSLCertVerificationError):
        tls.BlockingHttpTlsSocket(raw, client, server_hostname=hostname)
    assert raw.closed


def test_exact_hello_reassembly_and_pre_io_short_decline():
    context = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    engine = context.wrap_bio(incoming, outgoing, server_hostname="service.test")
    with pytest.raises(ssl.SSLWantReadError):
        engine.do_handshake()
    original = outgoing.read()
    shaped = tls.fragment_client_hello(original)
    before, after = _records(original), _records(shaped)
    assert len(after) == 2 and len(after[0][2]) == 266
    assert after[0][2] + after[1][2] == before[0][2]
    for payload in (b"", b"x" * 266):
        data = b"\x16\x03\x01" + len(payload).to_bytes(2, "big") + payload
        with pytest.raises(tls.HelloNotFragmented):
            tls.fragment_client_hello(data)


@pytest.mark.parametrize("variable", ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES"])
def test_interposed_transport_delegates_before_bio(monkeypatch, variable):
    context = ssl.create_default_context()
    calls = []
    sentinel = object()
    monkeypatch.setenv(variable, "qa-interposer")
    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", lambda self, raw, **opts: calls.append(opts) or sentinel)
    monkeypatch.setattr(context, "wrap_bio", lambda *args, **opts: pytest.fail("interposed TLS must remain unchanged"))

    class Raw:
        def gettimeout(self):
            return 1.0

    assert tls.wrap_http_tls(Raw(), context, "service.test") is sentinel
    assert calls == [{"server_hostname": "service.test"}]


def test_partial_write_keeps_exact_ciphertext_suffix():
    class Raw:
        def __init__(self):
            self.calls = 0
            self.sent = bytearray()

        def settimeout(self, value):
            pass

        def send(self, data):
            self.calls += 1
            if self.calls == 2:
                raise BlockingIOError("paused")
            count = min(3, len(data))
            self.sent.extend(data[:count])
            return count

    raw = Raw()
    outgoing = ssl.MemoryBIO()
    outgoing.write(b"ciphertext-unchanged")
    sock = tls.BlockingHttpTlsSocket.__new__(tls.BlockingHttpTlsSocket)
    sock._raw, sock._outgoing, sock._first = cast(Any, raw), outgoing, False
    sock._wire_pending, sock._wire_offset, sock._timeout = b"", 0, None
    with pytest.raises(BlockingIOError):
        sock._flush(None)
    assert bytes(raw.sent) == b"cip"
    sock._flush(None)
    assert bytes(raw.sent) == b"ciphertext-unchanged"


def test_custom_sslsocket_factory_is_honored_before_bio(monkeypatch):
    context = ssl.create_default_context()
    sentinel = object()
    calls = []

    class CustomSocket:
        @staticmethod
        def _create(**options):
            calls.append(options)
            return sentinel

    context.sslsocket_class = cast(Any, CustomSocket)
    monkeypatch.setattr(context, "wrap_bio", lambda *a, **k: pytest.fail("custom SSL socket must not be bypassed"))

    class Raw:
        def gettimeout(self):
            return 1.0

    raw = Raw()
    assert tls.wrap_http_tls(raw, context, "service.test") is sentinel
    assert len(calls) == 1 and calls[0]["sock"] is raw and calls[0]["server_hostname"] == "service.test"
