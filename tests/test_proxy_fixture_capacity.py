"""The shared SOCKS fixture must queue one Scan worker burst without loss."""

from __future__ import annotations

import http.client
import json
import socket
from contextlib import ExitStack

from tests.scan_corpus import corpus_peer
from tests.test_proxy_end_to_end import _recv_exact, _running, _TunnelProxy


def test_socks_fixture_accepts_worker_burst_and_preserves_positive_zabbix_response():
    # Queue the connections before the accept loop starts. This isolates the
    # fixture's listening capacity from scheduling speed: eight Scan workers
    # must not lose their first probes because this test helper defaults to a
    # five-connection backlog. Each upstream is separate, as in the 20-origin
    # diagnostic; no upstream's queue is overloaded by this regression.
    with ExitStack() as stack:
        peers = [stack.enter_context(corpus_peer("zabbix")) for _ in range(8)]
        proxy = _TunnelProxy("socks5h")
        stack.callback(proxy.server_close)
        clients = []
        for _ in range(8):
            client = socket.create_connection(proxy.server_address, timeout=1)
            stack.callback(client.close)
            clients.append(client)
        stack.enter_context(_running(proxy))
        for client, peer in zip(clients, peers, strict=True):
            client.sendall(b"\x05\x01\x00")
            assert _recv_exact(client, 2) == b"\x05\x00"
            client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + peer.port.to_bytes(2, "big"))
            assert _recv_exact(client, 10) == b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00"
            connection = http.client.HTTPConnection("127.0.0.1", peer.port, timeout=1)
            connection.sock = client
            stack.callback(connection.close)
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "apiinfo.version", "params": {}}).encode()
            connection.request("POST", "/api_jsonrpc.php", body=body, headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            assert response.status == 200
            assert json.loads(response.read()) == {"jsonrpc": "2.0", "id": 1, "result": "7.4.2"}
            response.close()
        assert len(proxy.requested_hosts) == 8
        assert all(len(peer.requests) == 1 for peer in peers)
