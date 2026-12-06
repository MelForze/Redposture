"""One-socket anonymous Scan transport, reusing the normal Mongo audit decisions.

Unsupported wire shapes request the original SDK; no auth or data commands are
implemented. All TCP connections use the explicitly selected proxy route.
"""

from __future__ import annotations

import struct
from typing import Any
from urllib.parse import urlsplit

from ..network_proxy import open_connection_via_proxy
from .tls_cache import shared_client_ssl_context

_OP_REPLY_AWAIT_CAPABLE = 1 << 3


class WireUnsupported(ValueError):
    pass


class ScanMongoFactory:
    def __init__(self, proxy: Any) -> None:
        self.proxy = proxy
        self.needs_sdk = False

    def __call__(self, uri: str, **options: Any) -> Any:
        return ScanMongoWire(self, uri, options)


class ScanMongoWire:
    def __init__(self, factory: ScanMongoFactory, uri: str, options: dict[str, Any]) -> None:
        parsed = urlsplit(uri)
        self.factory = factory
        self.host = str(parsed.hostname)
        self.port = parsed.port or 27017
        self.timeout = float(options["socketTimeoutMS"]) / 1000
        self.options = options
        self.sock: Any = None
        self.request_id = 0
        self.wire_version: int | None = None

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def __getitem__(self, database: str) -> Any:
        client = self

        class Database:
            def command(self, command: Any) -> Any:
                return client.command(database, command)

        return Database()

    def _open(self) -> None:
        if self.sock is not None:
            return
        raw = open_connection_via_proxy(self.factory.proxy, (self.host, self.port), timeout=self.timeout)
        raw.settimeout(self.timeout)
        self.sock = raw
        if self.options.get("tls"):
            try:
                context = shared_client_ssl_context(
                    insecure=bool(self.options.get("tlsAllowInvalidCertificates")),
                    ca_file=self.options.get("tlsCAFile"),
                    cert_file=self.options.get("tlsCertificateKeyFile"),
                )
                self.sock = context.wrap_socket(raw, server_hostname=self.host)
            except BaseException:
                self.close()
                raise

    def _read(self, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                raise ConnectionError("unexpected EOF in MongoDB frame")
            data.extend(chunk)
        return bytes(data)

    def command(self, database: str, command: Any) -> dict[str, Any]:
        from bson import BSON
        from bson.errors import InvalidBSON
        from pymongo.errors import OperationFailure

        doc = {command: 1} if isinstance(command, str) else dict(command)
        name = next(iter(doc)).lower()
        if name not in {"hello", "ismaster", "buildinfo", "listdatabases"} or database != "admin":
            self.factory.needs_sdk = True
            raise WireUnsupported("Scan wire client does not implement this operation")
        try:
            self._open()
            self.request_id += 1
            legacy = name in {"hello", "ismaster"} or (self.wire_version is not None and self.wire_version < 6)
            if legacy:
                body = struct.pack("<i", 0) + b"admin.$cmd\0" + struct.pack("<ii", 0, 1) + BSON.encode(doc)
                opcode = 2004
            else:
                body = struct.pack("<iB", 0, 0) + BSON.encode({**doc, "$db": database})
                opcode = 2013
            self.sock.sendall(struct.pack("<iiii", 16 + len(body), self.request_id, 0, opcode) + body)
            (length,) = struct.unpack("<i", self._read(4))
            if not 21 <= length <= 16 * 1024 * 1024:
                raise WireUnsupported("MongoDB detection frame length or correlation is unsupported")
            _, response_to, reply_opcode = struct.unpack("<iii", self._read(12))
            if response_to != self.request_id:
                raise WireUnsupported("MongoDB detection frame length or correlation is unsupported")
            if reply_opcode not in {1, 2013}:
                raise WireUnsupported("MongoDB opcode requires the original SDK")
            payload = self._read(length - 16)
            if reply_opcode == 1:
                if len(payload) < 25:
                    raise WireUnsupported("Incomplete legacy MongoDB envelope")
                flags, cursor, start, count = struct.unpack("<iqii", payload[:20])
                # AwaitCapable advertises awaitData support and is normal on
                # legacy Hello replies. Other flags still require the SDK.
                if flags not in {0, _OP_REPLY_AWAIT_CAPABLE} or cursor or start or count != 1:
                    raise WireUnsupported("Unsupported legacy MongoDB envelope")
                bson = payload[20:]
            elif reply_opcode == 2013:
                flags = struct.unpack("<I", payload[:4])[0]
                if flags or payload[4] != 0:
                    raise WireUnsupported("MongoDB flags/sequences require the original SDK")
                bson = payload[5:]
            else:
                raise WireUnsupported("MongoDB opcode requires the original SDK")
            if len(bson) < 5 or struct.unpack("<i", bson[:4])[0] != len(bson):
                raise WireUnsupported("MongoDB BSON envelope is incomplete")
            try:
                result = BSON(bson).decode()
            except InvalidBSON as exc:
                raise WireUnsupported("MongoDB BSON requires original SDK verification") from exc
            if result.get("ok") != 1 or isinstance(result.get("ok"), bool):
                if type(result.get("code")) is int:
                    raise OperationFailure(
                        str(result.get("errmsg") or "MongoDB command failed"), code=result["code"], details=result
                    )
                raise WireUnsupported("MongoDB command acknowledgement is unverified")
            if name in {"hello", "ismaster"} and (
                any(key in result for key in ("setName", "hosts", "serviceId"))
                or result.get("msg") == "isdbgrid"
                or result.get("isreplicaset")
            ):
                # Replica selection, routers and load balancing belong to the
                # SDK. A one-socket transport must not silently change which
                # member verifies commands after the initial handshake.
                raise WireUnsupported("MongoDB topology requires original SDK selection")
            if name in {"hello", "ismaster"} and type(result.get("maxWireVersion")) is int:
                self.wire_version = result["maxWireVersion"]
            return result
        except WireUnsupported:
            self.factory.needs_sdk = True
            self.close()
            raise
        except Exception:
            self.close()
            raise

    def server_info(self) -> dict[str, Any]:
        return self.command("admin", "buildInfo")

    def list_database_names(self) -> list[str]:
        result = self.command("admin", {"listDatabases": 1, "nameOnly": True})
        rows = result.get("databases")
        if not isinstance(rows, list) or any(
            not isinstance(r, dict) or not isinstance(r.get("name"), str) for r in rows
        ):
            self.factory.needs_sdk = True
            raise WireUnsupported("MongoDB database catalog is not typed")
        return [r["name"] for r in rows]
