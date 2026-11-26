"""Read returned Kafka configuration on the selected, already verified session.

Negotiate DescribeConfigs v0-v4, using flexible compact strings for large v4
values. Retain wire bytes, large strings and the duplicate-key index on disk;
scan only completed, non-sensitive entries, without opening another endpoint.
"""

from __future__ import annotations

import codecs
import hashlib
import ipaddress
import json
import sqlite3
import struct
import tempfile
import time
from collections.abc import Mapping, Sequence
from contextlib import closing
from typing import Any, BinaryIO

from ...clients import kafka
from ...discovery_keys import disk_key_hint
from ...discovery_paths import concat_discovery_text
from ...discovery_spool import SpoolingValues
from ...discovery_values import DiskBackedText, iter_json_chunks
from ...scheduler import NestedSchedulerCancelled
from ...storage_discovery import DiscoveryCollector

_API = 32
_TOPIC = 2
_BROKER = 4
_BATCH = 32
_BROKER_SOURCE = "kafka.broker_configurations"
_TOPIC_SOURCE = "kafka.topic_configurations"


def _source(kind: int) -> str:
    return _BROKER_SOURCE if kind == _BROKER else _TOPIC_SOURCE


def _host(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.removeprefix("[").removesuffix("]")))
    except ValueError:
        return value.casefold().rstrip(".")


def _broker_identity(session: kafka.KafkaSession, metadata: Mapping[str, Any], host: str, port: int) -> str | None:
    endpoints = {(_host(host), port)}
    try:
        peer = session.sock.getpeername()
        endpoints.add((_host(str(peer[0])), int(peer[1])))
    except (AttributeError, OSError, TypeError, ValueError, IndexError):
        pass
    matches = set()
    brokers = metadata.get("broker_map")
    if isinstance(brokers, Mapping):
        for node, endpoint in brokers.items():
            if (
                type(node) is int
                and node >= 0
                and isinstance(endpoint, (tuple, list))
                and len(endpoint) == 2
                and isinstance(endpoint[0], str)
                and type(endpoint[1]) is int
                and (_host(endpoint[0]), endpoint[1]) in endpoints
            ):
                matches.add(node)
    return str(next(iter(matches))) if len(matches) == 1 else None


class _Frame:
    def __init__(
        self, session: kafka.KafkaSession, collector: DiscoveryCollector, stream: BinaryIO, version: int
    ) -> None:
        self.sock = session.sock
        self.collector = collector
        self.stream = stream
        self.version = version
        self.pos = self.loaded = 0
        header = bytearray()
        while len(header) < 4:
            self._check()
            part = self.sock.recv(4 - len(header))
            if not part:
                raise ConnectionError("unexpected EOF in DescribeConfigs frame header")
            header.extend(part)
        self.size = struct.unpack(">i", header)[0]
        if self.size <= 0:
            raise ValueError("invalid DescribeConfigs frame size")
        if not collector.charge(4):
            raise ValueError("discover_max_bytes")

    def _check(self) -> None:
        if not self.collector.allowed():
            raise TimeoutError("discover_time")
        previous = self.sock.gettimeout()
        remaining = max(0.001, self.collector.deadline - time.monotonic())
        self.sock.settimeout(min(previous, remaining) if previous is not None else remaining)

    def read(self, size: int) -> bytes:
        self._check()
        if size < 0 or self.pos + size > self.size:
            raise ValueError("unexpected EOF while parsing DescribeConfigs response")
        while self.loaded < self.pos + size:
            self._check()
            chunk = self.sock.recv(min(65536, self.size - self.loaded))
            if not chunk:
                raise ConnectionError("unexpected EOF while receiving DescribeConfigs response")
            self.stream.seek(self.loaded)
            self.stream.write(chunk)
            self.loaded += len(chunk)
            if not self.collector.charge(len(chunk)):
                raise ValueError("discover_max_bytes")
        self.stream.seek(self.pos)
        value = self.stream.read(size)
        self.pos += size
        return value

    def number(self, fmt: str) -> int:
        return int(struct.unpack(fmt, self.read(struct.calcsize(fmt)))[0])

    def unsigned(self) -> int:
        value = 0
        for shift in range(0, 35, 7):
            byte = self.number(">B")
            if shift == 28 and byte > 15:
                raise ValueError("invalid DescribeConfigs unsigned varint")
            value |= (byte & 127) << shift
            if not byte & 128:
                return value
        raise ValueError("invalid DescribeConfigs unsigned varint")

    def string(self, *, nullable: bool = False) -> str | DiskBackedText | None:
        size = self.unsigned() - 1 if self.version == 4 else self.number(">h")
        if size == -1 and nullable:
            return None
        if size < 0:
            raise ValueError("invalid DescribeConfigs string length")
        if size <= 65536:
            return self.read(size).decode("utf-8", errors="strict")
        value = DiskBackedText()
        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        try:
            while size:
                portion = min(size, 65536)
                value.append_text(decoder.decode(self.read(portion), final=False))
                size -= portion
            value.append_text(decoder.decode(b"", final=True))
            value.finish()
            return value
        except BaseException:
            value.close()
            raise

    def boolean(self) -> bool:
        value = self.number(">b")
        if value not in (0, 1):
            raise ValueError("invalid DescribeConfigs boolean")
        return bool(value)

    def count(self, minimum: int) -> int:
        count = self.unsigned() - 1 if self.version == 4 else self.number(">i")
        if count < 0 or count > (self.size - self.pos) // minimum:
            raise ValueError("invalid DescribeConfigs array count")
        return count

    def tags(self) -> None:
        if self.version != 4:
            return
        count = self.unsigned()
        previous = -1
        for _ in range(count):
            tag, size = self.unsigned(), self.unsigned()
            if tag <= previous:
                raise ValueError("unsorted or duplicate DescribeConfigs tag")
            previous = tag
            while size:
                portion = min(size, 65536)
                self.read(portion)
                size -= portion


def _key_digest(key: str | DiskBackedText) -> str:
    digest = hashlib.sha256()
    for chunk in key.iter_text_chunks() if isinstance(key, DiskBackedText) else (key,):
        digest.update(chunk.encode("utf-8"))
    return digest.hexdigest()


def _path(kind: int, name: str, key: str | DiskBackedText) -> str | DiskBackedText:
    family = "broker_configs" if kind == _BROKER else "topic_configs"
    prefix = f"kafka.{family}[{json.dumps(name, ensure_ascii=False)}].configs["
    if isinstance(key, str):
        return prefix + json.dumps(key, ensure_ascii=False) + "].value"
    escaped = DiskBackedText()
    for chunk in iter_json_chunks(key):
        escaped.append_text(chunk)
    escaped.finish()
    return concat_discovery_text(prefix, escaped, "].value")


def _error_store_failure(collector: DiscoveryCollector, summary: dict[str, Any], exc: BaseException) -> None:
    retained = []
    try:
        for row in summary["errors"]:
            retained.append(row)
            if len(retained) == 63:
                break
    except (OSError, sqlite3.Error):
        pass
    last = summary.get("_last_error")
    if last is not None and not any(row is last for row in retained):
        retained.append(last)
    summary["errors"] = retained
    summary["error_storage_failure"] = str(exc)
    collector.partial("configuration_errors", f"storage_failure: {exc}")


def _append_error(collector: DiscoveryCollector, summary: dict[str, Any], row: dict[str, Any]) -> None:
    summary["_last_error"] = row
    if summary.get("error_storage_failure") and len(summary["errors"]) >= 64:
        summary["errors"][-1] = row
        summary["error_records_omitted"] = int(summary.get("error_records_omitted", 0)) + 1
        return
    try:
        summary["errors"].append(row)
    except (OSError, sqlite3.Error) as exc:
        _error_store_failure(collector, summary, exc)


def _finish_errors(collector: DiscoveryCollector, summary: dict[str, Any]) -> None:
    try:
        finish = getattr(summary["errors"], "finish", None)
        if callable(finish):
            finish()
    except (OSError, sqlite3.Error) as exc:
        _error_store_failure(collector, summary, exc)
    finally:
        summary.pop("_last_error", None)


def _error(
    collector: DiscoveryCollector,
    summary: dict[str, Any],
    resource: tuple[int, str],
    reason: str | DiskBackedText,
    *,
    denied: bool = False,
    unsupported: bool = False,
) -> None:
    kind, name = resource
    source = _source(kind)
    assert collector.source_manifest is not None
    collector.source_manifest.finish(source, complete=False, denied=denied, unsupported=unsupported)
    preview = next(reason.iter_text_chunks(max_chars=200), "") if isinstance(reason, DiskBackedText) else reason
    collector.partial(f"{source}.{name}", "access_denied" if denied else preview)
    _append_error(collector, summary, {"resource_type": kind, "resource_name": name, "error": reason})
    debug = getattr(collector.ctx, "debug_emit", None)
    if callable(debug) and bool(getattr(collector.ctx.args, "debug", False)):
        debug(f"Kafka DescribeConfigs type={kind} name={name!r}:")
        for chunk in reason.iter_text_chunks() if isinstance(reason, DiskBackedText) else (reason,):
            debug(chunk)


def _request(
    collector: DiscoveryCollector,
    session: kafka.KafkaSession,
    resources: Sequence[tuple[int, str]],
    summary: dict[str, Any],
    version: int,
) -> bool:
    manifest = collector.source_manifest
    assert manifest is not None
    for kind, _name in resources:
        manifest.request(_source(kind), scope="selected_identity_existing_session")
    previous_timeout = None
    restore_timeout = False
    try:
        previous_timeout = session.sock.gettimeout()
        restore_timeout = True
        if not collector.allowed():
            raise TimeoutError("discover_time")
        correlation = session.correlation_id
        session.correlation_id += 1
        if version == 4:

            def unsigned(value: int) -> bytes:
                output = bytearray()
                while value > 127:
                    output.append((value & 127) | 128)
                    value >>= 7
                output.append(value)
                return bytes(output)

            body = (
                unsigned(len(resources) + 1)
                + b"".join(
                    struct.pack(">b", kind) + unsigned(len(name.encode()) + 1) + name.encode() + b"\x00\x00"
                    for kind, name in resources
                )
                + b"\x00\x00\x00"
            )  # No synonyms/documentation; root tags.
        else:
            body = (
                struct.pack(">i", len(resources))
                + b"".join(
                    struct.pack(">b", kind) + kafka._encode_kafka_string(name) + struct.pack(">i", -1)
                    for kind, name in resources
                )
                + (b"\x00" if version >= 1 else b"")
                + (b"\x00" if version >= 3 else b"")
            )
        request = kafka._build_request_header(_API, version, correlation, kafka.KAFKA_CLIENT_ID)
        request += (b"\x00" if version == 4 else b"") + body
        remaining = max(0.001, collector.deadline - time.monotonic())
        session.sock.settimeout(min(previous_timeout, remaining) if previous_timeout is not None else remaining)
        session.sock.sendall(struct.pack(">i", len(request)) + request)
        with (
            tempfile.TemporaryFile() as wire,
            tempfile.TemporaryDirectory(prefix="redposture-kafka-config-") as directory,
        ):
            with closing(sqlite3.connect(directory + "/keys.sqlite3")) as keys:
                keys.execute("PRAGMA cache_size=-512")
                keys.execute(
                    "CREATE TABLE seen(kind INTEGER, resource TEXT, name TEXT, PRIMARY KEY(kind,resource,name))"
                )
                reader = _Frame(session, collector, wire, version)
                if reader.number(">i") != correlation:
                    raise ValueError("DescribeConfigs correlation mismatch")
                reader.tags()
                if reader.number(">i") < 0:
                    raise ValueError("negative DescribeConfigs throttle time")
                count = reader.count(7 if version == 4 else 10)
                wanted = set(resources)
                seen: set[tuple[int, str]] = set()
                for _ in range(count):
                    code, message = reader.number(">h"), reader.string(nullable=True)
                    kind, name = reader.number(">b"), reader.string()
                    if not isinstance(name, str):
                        raise ValueError("DescribeConfigs resource identity differs from the request")
                    resource = kind, name
                    if resource not in wanted or resource in seen:
                        raise ValueError("unexpected or repeated DescribeConfigs resource identity")
                    seen.add(resource)
                    invalid = False
                    entries = reader.count(8 if version == 4 else 7 if version == 0 else 11)
                    for _ in range(entries):
                        key, value = reader.string(), reader.string(nullable=True)
                        reader.boolean()  # ReadOnly metadata, not a privilege check.
                        if version == 0:
                            reader.boolean()  # IsDefault metadata, not an access grant.
                        else:
                            reader.number(">b")  # ConfigSource is protocol metadata.
                        sensitive = reader.boolean()
                        synonyms = reader.count(4 if version == 4 else 5) if version >= 1 else 0
                        for _ in range(synonyms):
                            reader.string()
                            reader.string(nullable=True)
                            reader.number(">b")
                            reader.tags()
                        if version >= 3:
                            reader.number(">b")  # ConfigType metadata.
                            reader.string(nullable=True)  # Documentation was not requested.
                        reader.tags()
                        if not key:
                            raise ValueError("empty DescribeConfigs configuration name")
                        try:
                            keys.execute("INSERT INTO seen VALUES (?,?,?)", (*resource, _key_digest(key)))
                        except sqlite3.IntegrityError:
                            invalid = True
                            _error(collector, summary, resource, "duplicate_configuration_name")
                            continue
                        if code:
                            continue  # An error payload supplies no configuration proof.
                        if synonyms:
                            invalid = True
                            _error(collector, summary, resource, "unexpected_configuration_synonyms")
                        if sensitive:
                            summary["hidden_values"] += 1
                            collector.partial("configuration_visibility", "sensitive_configuration_values_unavailable")
                        elif value is None:
                            summary["unset_values"] += 1
                        else:
                            hint = disk_key_hint(key, collector.deadline) if isinstance(key, DiskBackedText) else key
                            if not collector.add(_path(*resource, key), value, charge=False, field_name=hint):
                                invalid = True
                    reader.tags()
                    if code:
                        _error(
                            collector,
                            summary,
                            resource,
                            concat_discovery_text(
                                f"DescribeConfigs error_code={code}: ", message or kafka._kafka_error_name(code)
                            ),
                            denied=code in {29, 31},
                            unsupported=code == 35,
                        )
                    elif not invalid:
                        collector.mark_accessible_source()
                        manifest.read(_source(resource[0]))
                        manifest.finish(_source(resource[0]), complete=True)
                reader.tags()
                if seen != wanted or reader.pos != reader.size:
                    raise ValueError("missing resources or trailing bytes in DescribeConfigs response")
        return True
    except KeyboardInterrupt:
        for resource in resources:
            _error(collector, summary, resource, "interrupted")
        session.close()
        raise
    except NestedSchedulerCancelled:
        for resource in resources:
            _error(collector, summary, resource, "cancelled")
        session.close()
        summary["cancelled"] = True
        return False
    except (OSError, ValueError, TimeoutError, sqlite3.Error) as exc:
        # Framing may no longer be synchronized. Never replay on this actor.
        for resource in resources:
            _error(collector, summary, resource, str(exc))
        session.close()
        return False
    finally:
        if restore_timeout and not session.closed:
            try:
                session.sock.settimeout(previous_timeout)
            except OSError:
                session.close()


def discover_configurations(
    collector: DiscoveryCollector,
    *,
    session: kafka.KafkaSession | None,
    metadata: Mapping[str, Any] | None,
    host: str,
    port: int,
    topics: Sequence[str],
    selected_topic: bool,
    identity: tuple[str | None, str | None],
) -> dict[str, Any]:
    """Read only selected resources; no authentication, reconnect or network expansion."""
    collector.declare_sources("broker_configurations", "topic_configurations")
    manifest = collector.source_manifest
    assert manifest is not None
    requested_kinds = ([_BROKER] if not selected_topic else []) + ([_TOPIC] if topics else [])
    summary: dict[str, Any] = {"hidden_values": 0, "unset_values": 0, "errors": []}
    try:
        summary["errors"] = SpoolingValues()
    except OSError as exc:
        for kind in requested_kinds:
            manifest.request(_source(kind), scope="selected_identity_existing_session")
            _error(collector, summary, (kind, ""), f"storage_failure: {exc}")
        _finish_errors(collector, summary)
        return summary
    reason = None
    if session is None or session.closed:
        reason = "selected_session_unavailable"
    elif session.identity != identity:
        reason = "selected_session_identity_mismatch"
    else:
        advertised = (session.api_versions or {}).get(_API)
        if (
            not isinstance(advertised, tuple)
            or len(advertised) != 2
            or type(advertised[0]) is not int
            or type(advertised[1]) is not int
            or not 0 <= min(4, advertised[1])
            or advertised[0] > min(4, advertised[1])
        ):
            reason = "unsupported_DescribeConfigs_versions_0_to_4"
        else:
            version = min(4, advertised[1])
    if reason is not None:
        for kind in requested_kinds:
            manifest.request(_source(kind), scope="selected_identity_existing_session")
            _error(collector, summary, (kind, ""), reason, unsupported=reason.startswith("unsupported_"))
        _finish_errors(collector, summary)
        return summary
    assert session is not None
    try:
        if not selected_topic:
            broker = _broker_identity(session, metadata or {}, host, port)
            if broker is None:
                manifest.request(_BROKER_SOURCE, scope="selected_identity_existing_session")
                _error(collector, summary, (_BROKER, ""), "broker_identity_unresolved")
            elif not _request(collector, session, [(_BROKER, broker)], summary, version):
                return summary
        for start in range(0, len(topics), _BATCH):
            resources = [(_TOPIC, topic) for topic in topics[start : start + _BATCH]]
            if not _request(collector, session, resources, summary, version):
                break
    finally:
        _finish_errors(collector, summary)
    return summary
