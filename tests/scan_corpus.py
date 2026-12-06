"""Known-answer wire mocks, independent of production identity classifiers.

The 32 staged protocols reuse the checked-in network fingerprint fixtures.
Additional API documents follow the existing vendor-contract fixtures named in
REFERENCES. Nothing here invokes an inspector to decide a response or label.
"""

from __future__ import annotations

import json
import socketserver
import ssl
import struct
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from bson.errors import InvalidBSON
from h2.exceptions import ProtocolError as H2ProtocolError

from tests.scan_wire_reader import BufferedWireReader
from tests.test_network_fingerprint_matrix import HTTP_PRODUCTS, PRODUCTS, _http_response, _native_response, _read_exact
from tests.test_vmware_live import about

API_PRODUCTS = ("zabbix", "veeam", "ksc", "awx", "splunk", "graylog", "netbox", "fleetdm", "vmware", "wazuh")
ALL_PRODUCTS = (*PRODUCTS, *API_PRODUCTS)
REFERENCES = {m: f"tests/test_inventory_{m}.py" for m in API_PRODUCTS}
REFERENCES.update(
    veeam="tests/test_inventory_cli.py", vmware="tests/test_vmware_live.py", wazuh="tests/test_wazuh_http.py"
)
HTTP_ALL = (*HTTP_PRODUCTS, *API_PRODUCTS)


def api_document(
    module: str, method: str, path: str, body: bytes, origin: str, newer: bool
) -> tuple[int, Any, dict[str, str]]:
    """Fixed versioned documents; unspecified routes are an explicit 404."""
    # Foreign detector POSTs must not borrow a GET identity document. The
    # three declared POST APIs below are read-only metadata operations.
    if method not in ({"POST"} if module in {"zabbix", "ksc", "vmware"} else {"GET", "HEAD"}):
        return 404, {}, {}
    version = {
        "zabbix": "7.4.2" if newer else "7.0.32",
        "veeam": "13.1.2.57" if newer else "13.0.1.180",
        "ksc": "17.0.0.3992" if newer else "16.1.0.388",
        "awx": "24.6.1" if newer else "24.6.0",
        "splunk": "9.2.2" if newer else "9.1.2",
        "graylog": "6.1.2" if newer else "6.0.1",
        "netbox": "4.5.3" if newer else "4.4.0",
        "fleetdm": "4.70.0" if newer else "4.69.0",
        "wazuh": "4.14.0" if newer else "4.13.0",
    }
    if module == "zabbix" and path == "/api_jsonrpc.php" and method == "POST":
        try:
            query = json.loads(body)
        except (ValueError, UnicodeError, RecursionError):
            return 200, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, {}
        if not isinstance(query, dict) or query.get("jsonrpc") != "2.0" or not isinstance(query.get("method"), str):
            return 200, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}, {}
        result = {"jsonrpc": "2.0", "id": query.get("id")}
        if query["method"] == "apiinfo.version":
            result["result"] = version[module]
        else:
            result["error"] = {"code": -32602, "message": "Not authorized"}
        return 200, result, {}
    if module == "veeam" and path == "/api/v1/serverInfo":
        return (
            200,
            {"vbrId": "b2838e12-c368-4023-8801-a61629788def", "platform": "Windows", "buildVersion": version[module]},
            {},
        )
    if module == "ksc" and path == "/api/v1.0/HostGroup.GetStaticInfo":
        return (
            200,
            {
                "PxgRetVal": {
                    "KLADMSRV_SERVER_VERSION_ID": 100,
                    "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
                    "KLADMSRV_PRODUCT_FULL_VERSION": version[module],
                    "KLADMSRV_LINUX_EDITION": True,
                    "KLSRV_NETSIZE": 0,
                }
            },
            {},
        )
    if module == "awx":
        if path == "/api/":
            return 200, {"description": "AWX REST API", "available_versions": {"v2": origin + "/api/v2/"}}, {}
        if path == "/api/v2/":
            return (
                200,
                {
                    k: origin + "/api/v2/" + k + "/"
                    for k in ("ping", "config", "me", "inventory", "job_templates", "jobs", "organizations", "projects")
                },
                {},
            )
        if path == "/api/v2/ping/":
            return (
                200,
                {
                    "ha": False,
                    "version": version[module],
                    "active_node": "qa-node",
                    "install_uuid": "00000000-0000-4000-8000-000000000001",
                    "instances": [
                        {
                            "node": "qa-node",
                            "node_type": "hybrid",
                            "uuid": "00000000-0000-4000-8000-000000000002",
                            "capacity": 100,
                            "version": version[module],
                        }
                    ],
                    "instance_groups": [{"name": "default", "capacity": 100, "instances": ["qa-node"]}],
                },
                {},
            )
        if path == "/api/v2/me/":
            return 403, {"detail": "Authentication credentials were not provided."}, {}
    if module == "splunk" and path == "/services/server/info":
        return 200, {"entry": [{"content": {"_product_type": "enterprise", "_version": version[module]}}]}, {}
    if module == "graylog" and path == "/api/cluster":
        return 200, {"qa-node": {"facility": "graylog-server", "version": version[module], "node_id": "qa-node"}}, {}
    if module == "netbox":
        if path == "/api/":
            return (
                200,
                {"dcim": origin + "/api/dcim/", "ipam": origin + "/api/ipam/", "status": origin + "/api/status/"},
                {"API-Version": version[module].rsplit(".", 1)[0]},
            )
        if path == "/api/status/":
            return 200, {"netbox-version": version[module]}, {}
    if module == "fleetdm":
        if path == "/api/v1/fleet/version":
            return (
                200,
                {
                    "version": version[module],
                    "branch": "version",
                    "revision": "0123456789abcdef",
                    "go_version": "go1.23.0",
                },
                {},
            )
        if path == "/api/v1/fleet/me":
            return 401, {"message": "Authentication required"}, {}
    if module == "vmware" and path == "/sdk" and method == "POST":
        response = about()
        return (
            200,
            response.body.replace(b"8.0.3", b"8.0.2") if not newer else response.body,
            {"Content-Type": "text/xml"},
        )
    if module == "wazuh":
        if path == "/":
            return 200, {"title": "Wazuh API", "api_version": version[module]}, {}
        if path == "/manager/info":
            return (
                200,
                {"data": {"affected_items": [{"version": version[module], "type": "master", "name": "qa-manager"}]}},
                {},
            )
    return 404, {}, {}


@dataclass
class Peer:
    module: str
    port: int
    requests: list[tuple[str, str, dict[str, str], bytes]]
    scheme: str
    prefix: str

    @property
    def target(self) -> str:
        return (
            f"{self.scheme}://127.0.0.1:{self.port}{self.prefix}"
            if self.module in HTTP_ALL
            else f"127.0.0.1:{self.port}"
        )


# Expected failures when an unrelated protocol reaches the reference peer.
# Other exceptions remain fixture bugs and must not disappear as silent EOF.
FOREIGN_WIRE_ERRORS = (OSError, EOFError, ValueError, struct.error, H2ProtocolError, InvalidBSON)


class _ResponseSocket:
    def __init__(self, sock: Any, delay: float, fragment_bytes: int | None, fragment_pause: float):
        self.sock, self.delay, self.fragment_bytes, self.fragment_pause = sock, delay, fragment_bytes, fragment_pause

    def __getattr__(self, name: str) -> Any:
        return getattr(self.sock, name)

    def sendall(self, value: bytes) -> None:
        if self.delay:
            time.sleep(self.delay)
        size = self.fragment_bytes or max(1, len(value))
        for offset in range(0, len(value), size):
            if offset and self.fragment_pause:
                time.sleep(self.fragment_pause)
            self.sock.sendall(value[offset : offset + size])


class _RedisCommands:
    def __init__(self, sock: Any, initial: bytes):
        self.sock, self.buffer = sock, bytearray(initial)

    def take(self, size: int) -> bytes:
        if not 0 <= size <= 65536:
            raise ValueError("out-of-corpus Redis field")
        while len(self.buffer) < size:
            value = self.sock.recv(min(4096, size - len(self.buffer)))
            if not value:
                raise EOFError
            self.buffer.extend(value)
        value = bytes(self.buffer[:size])
        del self.buffer[:size]
        return value

    def line(self) -> bytes:
        while True:
            end = self.buffer.find(b"\r\n")
            if end >= 0:
                return self.take(end + 2)[:-2]
            if len(self.buffer) >= 65536:
                raise ValueError("out-of-corpus Redis line")
            value = self.sock.recv(4096)
            if not value:
                raise EOFError
            self.buffer.extend(value)

    def command(self) -> list[bytes]:
        line = self.line()
        if not line.startswith(b"*"):
            return line.split()
        count = int(line[1:])
        if not 0 < count <= 64:
            raise ValueError("out-of-corpus Redis command")
        values = []
        for _ in range(count):
            field = self.line()
            if not field.startswith(b"$"):
                raise ValueError("out-of-corpus Redis argument")
            size = int(field[1:])
            value = self.take(size)
            if self.take(2) != b"\r\n":
                raise ValueError("invalid Redis field terminator")
            values.append(value)
        return values


def _realistic_redis(sock: Any, initial: bytes) -> None:
    """Model the measured slow foreign-TLS branch; never PONG arbitrary bytes.

    This is a declared wire model, not an assertion that all Redis versions
    behave identically. HTTP POST/Host are closed as a cross-protocol guard;
    complete GET arity errors retain a full RESP boundary for classification.
    """
    if initial.startswith(b"\x16\x03"):
        while sock.recv(4096):
            pass
        return
    reader = _RedisCommands(sock, initial)
    while True:
        try:
            command = reader.command()
        except EOFError:
            return
        if not command:
            continue
        name = command[0].upper()
        if name in {b"POST", b"HOST:"}:
            return
        if name == b"PING" and len(command) == 1:
            sock.sendall(b"+PONG\r\n")
        elif name == b"INFO" and len(command) in (1, 2):
            body = b"# Server\r\nredis_version:7.0.3\r\nredis_mode:standalone\r\n"
            sock.sendall(f"${len(body)}\r\n".encode() + body + b"\r\n")
        elif name == b"DBSIZE" and len(command) == 1:
            sock.sendall(b":0\r\n")
        elif name == b"GET" and len(command) == 2:
            sock.sendall(b"$-1\r\n")
        elif name in {b"GET", b"PING", b"INFO", b"DBSIZE"}:
            sock.sendall(b"-ERR wrong number of arguments for '" + name.lower() + b"' command\r\n")
        else:
            word = command[0].replace(b"'", b"\\'")
            sock.sendall(b"-ERR unknown command '" + word + b"'\r\n")


def _http_line(sock: Any) -> bytes:
    if isinstance(sock, BufferedWireReader):
        return sock.read_line()
    line = bytearray()
    while not line.endswith(b"\r\n"):
        if len(line) >= 8192:
            raise ValueError("out-of-corpus HTTP line")
        line.extend(_read_exact(sock, 1))
    return bytes(line[:-2])


def _http_body(sock: Any, headers: Mapping[str, str]) -> bytes:
    """Consume the complete framed body before replying, avoiding close/RST.

    The wire model bounds a detector request to 1 MiB. It accepts ordinary
    Content-Length or chunked requests; ambiguous framing is never processed.
    """
    maximum = 1024 * 1024
    transfer = headers.get("transfer-encoding")
    length = headers.get("content-length")
    if transfer is None:
        if length is None:
            return b""
        if not length.isascii() or not length.isdigit() or int(length) > maximum:
            raise ValueError("out-of-corpus Content-Length")
        return _read_exact(sock, int(length))
    if length is not None or transfer.strip().lower() != "chunked":
        raise ValueError("ambiguous or unsupported request framing")
    body = bytearray()
    while True:
        raw_size = _http_line(sock).partition(b";")[0]
        if not raw_size or any(char not in b"0123456789abcdefABCDEF" for char in raw_size):
            raise ValueError("invalid HTTP chunk size")
        size = int(raw_size, 16)
        if size > maximum - len(body):
            raise ValueError("out-of-corpus HTTP body")
        if size == 0:
            trailer_size = 0
            while trailer := _http_line(sock):
                trailer_size += len(trailer) + 2
                if trailer_size > 65536 or b":" not in trailer:
                    raise ValueError("invalid HTTP trailer")
            return bytes(body)
        body.extend(_read_exact(sock, size))
        if _read_exact(sock, 2) != b"\r\n":
            raise ValueError("invalid HTTP chunk terminator")


def _keep_alive(enabled: bool, headers: Mapping[str, str]) -> bool:
    return enabled and "close" not in {part.strip().lower() for part in headers.get("connection", "").split(",")}


def serve_corpus_connection(
    module: str,
    sock: Any,
    *,
    origin: str,
    prefix: str = "",
    newer: bool = True,
    gate: bool = False,
    negative: bool = False,
    keep_alive: bool = False,
    realistic_foreign: bool = False,
    response_delay: float = 0.0,
    fragment_bytes: int | None = None,
    fragment_pause: float = 0.0,
    route_overrides: Mapping[Any, tuple[int, Any, dict[str, str]]] | None = None,
    captures: list[tuple[str, str, dict[str, str], bytes]] | None = None,
) -> None:
    """Serve one of 42 independent wire models on a caller-owned connection.

    Reusable by a port-dispatching scale stand. The caller owns TLS negotiation,
    timeout and close; do not retain captures for a large stand. No detector is
    consulted to produce or label a response.
    """
    if module not in ALL_PRODUCTS:
        raise ValueError("unknown corpus product")
    if response_delay < 0 or fragment_pause < 0 or fragment_bytes is not None and fragment_bytes < 1:
        raise ValueError("invalid corpus timing/fragmentation")
    wrapped = _ResponseSocket(sock, response_delay, fragment_bytes, fragment_pause)
    initial = _read_exact(sock, 4)
    if module not in HTTP_ALL:
        if captures is not None:
            captures.append(("NATIVE", "", {}, initial))
        if module == "redis" and realistic_foreign:
            _realistic_redis(wrapped, initial)
        else:
            _native_response(module, wrapped, initial)
        return
    if initial not in {b"GET ", b"POST", b"HEAD", b"OPTI", b"PUT ", b"DELE", b"PATC", b"TRAC", b"CONN"}:
        return
    reader = BufferedWireReader(sock, initial)
    while True:
        header = reader.read_headers()
        if header[:4] not in {b"GET ", b"POST", b"HEAD", b"OPTI", b"PUT ", b"DELE", b"PATC", b"TRAC", b"CONN"}:
            return
        method, path, _ = header.split(b"\r\n", 1)[0].decode().split(" ", 2)
        headers: dict[str, str] = {}
        for line in header.split(b"\r\n")[1:]:
            key, separator, value = line.partition(b":")
            name = key.decode("ascii").lower()
            if not separator or not name or name in headers:
                raise ValueError("invalid or duplicate HTTP request header")
            headers[name] = value.decode("latin1").strip()
        body = _http_body(reader, headers)
        if captures is not None:
            captures.append((method, path, headers, body))
        route = urlsplit(path).path
        relative = route[len(prefix) :] or "/"
        selected = (route_overrides or {}).get((method, relative), (route_overrides or {}).get(relative))
        if prefix and not route.startswith(prefix + "/") and route != prefix:
            status, document, extra = 404, {}, {}
        elif selected is not None:
            status, document, extra = selected
        elif negative:
            status, document, extra = 200, {"version": "99.0.0", "name": "unrelated service"}, {}
        elif gate:
            status, document, extra = 401, {"error": "Unauthorized"}, {"WWW-Authenticate": 'Basic realm="Restricted"'}
        elif module in API_PRODUCTS:
            status, document, extra = api_document(module, method, relative, body, origin, newer)
        else:
            reply = _http_response(module, relative, origin=origin)
            alive = _keep_alive(keep_alive, headers)
            if alive:
                reply = reply.replace(b"Connection: close\r\n", b"Connection: keep-alive\r\n")
            if method == "HEAD":
                reply = reply.partition(b"\r\n\r\n")[0] + b"\r\n\r\n"
            wrapped.sendall(reply)
            if not alive:
                return
            continue
        alive = _keep_alive(keep_alive, headers)
        payload = document if isinstance(document, bytes) else json.dumps(document).encode()
        values = {
            "Content-Type": "application/json",
            "Content-Length": str(len(payload)),
            "Connection": "keep-alive" if alive else "close",
            **extra,
        }
        wrapped.sendall(
            f"HTTP/1.1 {status} QA\r\n".encode()
            + b"".join(f"{k}: {v}\r\n".encode() for k, v in values.items())
            + b"\r\n"
            + (payload if method != "HEAD" else b"")
        )
        if not alive:
            return


@contextmanager
def corpus_peer(
    module: str,
    *,
    prefix: str = "",
    tls_context: ssl.SSLContext | None = None,
    newer: bool = True,
    gate: bool = False,
    negative: bool = False,
    keep_alive: bool = False,
    realistic_foreign: bool = False,
    response_delay: float = 0.0,
    fragment_bytes: int | None = None,
    fragment_pause: float = 0.0,
    route_overrides: Mapping[Any, tuple[int, Any, dict[str, str]]] | None = None,
) -> Iterator[Peer]:
    captures: list[tuple[str, str, dict[str, str], bytes]] = []
    errors = []
    scheme = "https" if tls_context else "http"

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            sock.settimeout(1)
            try:
                if tls_context:
                    if module == "postgres":
                        if _read_exact(sock, 8) != struct.pack(">ii", 8, 80877103):
                            return
                        sock.sendall(b"S")
                    sock = tls_context.wrap_socket(sock, server_side=True)
                serve_corpus_connection(
                    module,
                    sock,
                    origin=f"{scheme}://127.0.0.1:{server.server_address[1]}{prefix}",
                    prefix=prefix,
                    newer=newer,
                    gate=gate,
                    negative=negative,
                    keep_alive=keep_alive,
                    realistic_foreign=realistic_foreign,
                    response_delay=response_delay,
                    fragment_bytes=fragment_bytes,
                    fragment_pause=fragment_pause,
                    route_overrides=route_overrides,
                    captures=captures,
                )
            except FOREIGN_WIRE_ERRORS:
                return
            finally:
                sock.close()

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = False
        block_on_close = True
        request_queue_size = 128

        def handle_error(self, *_):
            errors.append("Unexpected fixture exception")

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield Peer(module, server.server_address[1], captures, scheme, prefix)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)
        assert not thread.is_alive() and not errors, errors
