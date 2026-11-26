"""Read-only Jenkins computer configuration, without a DOM or eager catalog."""

from __future__ import annotations

import codecs
import re
import zlib
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from typing import Any
from urllib.parse import quote, urlsplit
from xml.parsers import expat

from ...discovery_frontier import DiscoveryFrontier
from ...discovery_json import DiskJSONDocument
from ...discovery_keys import disk_key_hint
from ...discovery_paths import Text, concat_discovery_text
from ...discovery_spool import SpoolingRecords
from ...discovery_values import DiskBackedText
from ...scheduler import NestedSchedulerCancelled
from ...storage_discovery import DiscoveryCollector
from .xml_stream import BoundedXMLStream
from .xml_stream import XMLText as _Text

CATALOGUE = "jenkins.agent_catalog"
CONFIGS = "jenkins.agent_configs"
CONTROLLER = "jenkins.controller_config"
TREE = "/computer/api/json?tree=computer[_class,displayName,offline,temporarilyOffline,numExecutors]"
_BUILTIN = frozenset({"hudson.model.Hudson$MasterComputer", "jenkins.model.Jenkins$MasterComputer"})


class _Catalogue(DiskJSONDocument):
    def __init__(self, *, deadline: float) -> None:
        self.members: set[str] = set()
        self.duplicate = False
        super().__init__(deadline=deadline)

    def _put(self, path: Any, value: Any) -> None:
        if len(path) == 1 and path[0] in {"_class", "computer"}:
            if path[0] in self.members:
                self.duplicate = True
            self.members.add(path[0])
        super()._put(path, value)


class _StopRead(Exception):
    pass


class AgentXML:
    """Only closed leaves from an XML document bound to the selected node.

    XStream's native EnvVars tree-map serializes alternating string keys and
    values. These are reconstructed one pair at a time, never as a full map.
    DTDs/entities are rejected before expansion. The parser does not load an
    external document or treat a login/error page as a configuration.
    """

    def __init__(self, name: str, collector: DiscoveryCollector, source: str) -> None:
        self.name, self.collector, self.source = name, collector, source
        self.parser = BoundedXMLStream(
            lambda tag: self.start(tag, {}), self.text, self.end, self.attribute, check=self.check
        )
        self.stack: list[Text] = []
        self.value: _Text | None = None
        self.pending = SpoolingRecords()
        self.verified = False
        self.root_closed = False
        self.env_key: str | DiskBackedText | None = None
        self.env_map: tuple[Text, ...] | None = None
        self.env_count: int | None = None
        self.env_pairs = 0

    @staticmethod
    def forbid_doctype(*_args: Any) -> Any:
        raise ValueError("xml_dtd_or_entity_forbidden")

    def check(self) -> None:
        if not self.collector.allowed():
            raise TimeoutError("discover_time")

    @staticmethod
    def xml_path(parts: tuple[Text, ...] | list[Text]) -> Text:
        components: list[Text] = []
        for part in parts:
            components.extend(("/", part))
        return concat_discovery_text(*components) if components else "/"

    def start(self, tag: Text, _attrs: Mapping[str, str]) -> None:
        root_valid = (
            bool(getattr(tag, "_jenkins_root_name_valid", False))
            if isinstance(tag, DiskBackedText)
            else tag.lower() not in {"html", "error", "errors", "login", "exception"}
            and re.fullmatch(r"[A-Za-z_][\w.$-]*", tag) is not None
        )
        if not self.stack and (not root_valid):
            raise ValueError("unexpected_configuration_root")
        if len(self.stack) >= 256:
            raise ValueError("configuration_nesting_unsupported")
        if self.value is not None:
            # Whitespace between children is structure, never a candidate.
            previous = self.value.finish()
            if isinstance(previous, DiskBackedText) or previous.strip():
                self.collector.partial(self.source, "mixed_xml_text")
            self.value.close()
        self.stack.append(tag)
        self.value = _Text()
        if (
            tag == "tree-map"
            and self.env_map is None
            and "hudson.slaves.EnvironmentVariablesNodeProperty" in self.stack
            and len(self.stack) >= 2
            and self.stack[-2] == "envVars"
        ):
            self.env_map = tuple(self.stack)
            self.env_count, self.env_pairs, self.env_key = None, 0, None

    def text(self, text: str) -> None:
        if self.value is not None:
            self.value.append(text)

    def attribute(self, field: Text, value: Text) -> None:
        path = concat_discovery_text(self.xml_path(self.stack), "/@", field)
        self.emit(path, field, value, attribute=True)

    def emit(self, path: Text, field: Text, value: Text, *, attribute: bool = False) -> None:
        item = {"path": path, "field": field, "value": value, "attribute": attribute}
        if not self.verified:
            self.pending.append(item)
            return
        with self.collector.source_location(
            {"source_kind": "agent_configuration", "object": self.source, "agent": self.name, "xml_path": path}
        ):
            if attribute:
                hint = disk_key_hint(field, self.collector.deadline) if isinstance(field, DiskBackedText) else field
                self.collector.add(
                    concat_discovery_text(self.source, path),
                    value,
                    charge=False,
                    prefer_specific=True,
                    field_name=hint,
                )
            else:
                self.collector.add(
                    concat_discovery_text(self.source, path), {field: value}, charge=False, prefer_specific=True
                )

    def end(self, tag: Text) -> None:
        path = tuple(self.stack)
        text = self.value.finish() if self.value is not None else ""
        if self.value is not None:
            self.value.close()
        self.value = None
        if len(path) == 2 and tag == "name":
            if self.verified or not isinstance(text, str) or text != self.name:
                raise ValueError("agent_name_mismatch")
            self.verified = True
            self.pending.finish()
            with closing(self.pending.iter_appended(0)) as rows:
                for row in rows:
                    self.emit(row["path"], row["field"], row["value"], attribute=row.get("attribute", False))
            self.pending = SpoolingRecords()
        elif self.env_map is not None and path == (*self.env_map, "int"):
            if self.env_count is not None or not isinstance(text, str) or not text.isdecimal():
                raise ValueError("invalid_environment_map_count")
            self.env_count = int(text)
        elif self.env_map is not None and path in {(*self.env_map, "string"), (*self.env_map, "entry", "string")}:
            if self.env_key is None:
                self.env_key = text
            else:
                self.emit(concat_discovery_text(self.xml_path(self.env_map), "/env"), self.env_key, text)
                self.env_key = None
                self.env_pairs += 1
        elif self.env_map == path:
            if self.env_key is not None or (self.env_count is not None and self.env_count != self.env_pairs):
                raise ValueError("incomplete_environment_map")
            self.env_map = None
        elif isinstance(text, DiskBackedText) or text.strip():
            self.emit(self.xml_path(path[:-1]), tag, text)
        self.stack.pop()
        if not self.stack:
            self.root_closed = True

    def feed(self, chunk: bytes) -> None:
        self.parser.feed(chunk)

    def finish(self) -> None:
        self.parser.finish()
        if not self.verified or not self.root_closed:
            raise ValueError("unverified_agent_configuration")

    def close(self) -> None:
        if self.value is not None:
            self.value.close()
            self.value = None
        self.env_key = None
        self.env_map = None
        self.stack.clear()
        self.parser.close()


def _read(
    collector: DiscoveryCollector,
    pool: Any,
    url: str,
    source: str,
    source_class: str,
    headers: Mapping[str, str],
    timeout: float,
    feed: Callable[[bytes], None],
    finish: Callable[[], None],
    *,
    media: str,
) -> bool:
    """One same-origin GET, bounded gzip decoding and the target-wide deadline."""
    reason: str | None = None
    status: int | None = None
    inflater: Any = None
    tail = b""

    def accept(code: int, response_headers: Mapping[str, str]) -> None:
        nonlocal reason, status, inflater
        status = code
        if code != 200:
            reason = "access_denied" if code in {401, 403} else f"HTTP {code}"
            raise _StopRead
        typed = {key.lower(): value.lower() for key, value in response_headers.items()}
        if media not in typed.get("content-type", ""):
            reason = "unexpected_content_type"
            raise _StopRead
        encoding = typed.get("content-encoding", "").strip()
        if encoding == "gzip":
            inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding not in {"", "identity"}:
            reason = "unsupported_content_encoding"
            raise _StopRead

    def deliver(chunk: bytes) -> None:
        if not collector.allowed():
            raise TimeoutError("discover_time")
        feed(chunk)

    def chunk(data: bytes) -> None:
        nonlocal tail
        if status != 200:
            raise _StopRead
        if not collector.charge(len(data)):
            raise TimeoutError("discover_time")
        if inflater is None:
            deliver(data)
            return
        # Hold the CRC/length trailer until all valid prefix bytes were handed
        # to the parser. A corrupt trailer must not discard a closed finding.
        buffered = tail + data
        if len(buffered) <= 8:
            tail = buffered
            return
        compressed, tail = buffered[:-8], buffered[-8:]
        while compressed:
            part = inflater.decompress(compressed, 65_536)
            compressed = inflater.unconsumed_tail
            if part:
                deliver(part)
            if inflater.unused_data:
                raise ValueError("unexpected_gzip_tail")

    with collector.source_attempt(source_class, scope=source) as evidence:
        try:
            if not collector.allowed():
                raise TimeoutError("discover_time")
            response = pool.request_stream(
                "GET",
                url,
                headers={"User-Agent": "RedPosture/1.0", "Accept-Encoding": "identity", **headers},
                timeout=timeout,
                deadline=collector.deadline,
                chunk_size=65_536,
                on_response=accept,
                on_chunk=chunk,
                allow_cross_origin_redirects=False,
                stream_response_body=True,
            )
            evidence.status = status
            if reason or response.status != 200 or response.error or response.truncated:
                reason = reason or response.error or "truncated_response"
                raise _StopRead
            if inflater is not None:
                part = inflater.decompress(tail, 65_536)
                if part:
                    deliver(part)
                if not inflater.eof or inflater.unconsumed_tail or inflater.unused_data:
                    raise ValueError("incomplete_gzip")
            finish()
            evidence.accept()
            return True
        except (ValueError, UnicodeError, expat.ExpatError, zlib.error, OSError, _StopRead) as exc:
            evidence.status = status
            collector.partial(
                source,
                reason
                or (
                    "discover_time"
                    if isinstance(exc, TimeoutError)
                    else "storage_failure"
                    if isinstance(exc, OSError)
                    else str(exc) or "invalid_response"
                ),
            )
            return False


def discover_agent_configs(
    ctx: Any,
    prior: Mapping[str, Any],
    collector: DiscoveryCollector,
    client: Any,
    base: str,
    basic: str | None,
) -> None:
    """Inspect confirmed visible agents only; controller files are not an API."""
    collector.declare_sources("agent_catalog", "agent_configs", "controller_config")
    if prior.get("is_jenkins") is not True or not getattr(ctx.args, "discover", False):
        return
    parsed = urlsplit(base)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        collector.partial(CATALOGUE, "unverified_api_origin")
        return
    pool = getattr(client, "pool", None)
    if not callable(getattr(pool, "request_stream", None)):
        collector.partial(CATALOGUE, "stream_transport_unavailable")
        return
    headers = {"Accept": "application/json"}
    if basic:
        headers["Authorization"] = basic
    timeout = float(getattr(ctx.args, "timeout", 5.0) or 5.0)
    document = _Catalogue(deadline=collector.deadline)
    utf8 = codecs.getincrementaldecoder("utf-8")("strict")
    catalogue: Any = None

    def feed(data: bytes) -> None:
        try:
            text = utf8.decode(data)
        except UnicodeDecodeError as exc:
            # Preserve already closed catalog rows preceding a corrupt byte
            # in the same wire portion. Never attach the unfinished string.
            prefix = exc.object[: exc.start]
            if prefix:
                document.feed(prefix)
            raise
        if text:
            document.feed(text.encode())

    def finish() -> None:
        nonlocal catalogue
        utf8.decode(b"", final=True)
        catalogue = document.finish()
        if (
            document.duplicate
            or not isinstance(catalogue, Mapping)
            or catalogue.get("_class") != "hudson.model.ComputerSet"
            or not isinstance(catalogue.get("computer"), Sequence)
            or isinstance(catalogue["computer"], (str, bytes))
        ):
            catalogue = None
            raise ValueError("invalid_computer_catalogue")

    try:
        complete = _read(collector, pool, base + TREE, TREE, CATALOGUE, headers, timeout, feed, finish, media="json")
        if not complete:
            catalogue = document.partial_value(completed_arrays_only=True)
            if (
                document.duplicate
                or not isinstance(catalogue, Mapping)
                or catalogue.get("_class") != "hudson.model.ComputerSet"
            ):
                return
        nodes = catalogue.get("computer") if isinstance(catalogue, Mapping) else None
        if not isinstance(nodes, Sequence) or isinstance(nodes, (str, bytes)):
            return
        selected_limit = getattr(ctx.args, "show_nodes", None)
        if type(selected_limit) is not int:
            selected_limit = None
        selected = 0
        with DiscoveryFrontier() as visited:
            for index, node in enumerate(nodes):
                if not collector.allowed():
                    break
                if document.is_open_container(("computer", index)):
                    continue
                if selected_limit is not None and selected >= max(0, selected_limit):
                    break
                if (
                    not isinstance(node, Mapping)
                    or not isinstance(node.get("displayName"), str)
                    or not isinstance(node.get("_class"), str)
                    or not node["_class"].endswith("Computer")
                ):
                    collector.partial(CATALOGUE, "invalid_computer_row")
                    assert collector.source_manifest is not None
                    collector.source_manifest.finish(CATALOGUE, complete=False)
                    continue
                name = node["displayName"]
                if node.get("_class") in _BUILTIN:
                    if not visited.claim("built-in"):
                        continue
                    selected += 1
                    # Versioned core explicitly rejects MasterComputer.config.xml.
                    # This is an API limitation, not an anonymous ACL verdict.
                    with collector.source_attempt(CONTROLLER, scope="built_in_core_api") as evidence:
                        evidence.unsupported = True
                        collector.partial(CONTROLLER, "core_controller_configuration_api_unsupported")
                    continue
                if (
                    not name
                    or name in {".", ".."}
                    or any(c in name for c in "/\\\r\n\x00")
                    or any(ord(c) < 32 for c in name)
                ):
                    collector.partial(CATALOGUE, "unsafe_agent_name")
                    continue
                path = "/computer/" + quote(name, safe="") + "/config.xml"
                if not visited.claim(path):
                    continue
                selected += 1
                xml = AgentXML(name, collector, path)
                try:
                    _read(
                        collector,
                        pool,
                        base + path,
                        path,
                        CONFIGS,
                        {**headers, "Accept": "application/xml"},
                        timeout,
                        xml.feed,
                        xml.finish,
                        media="xml",
                    )
                finally:
                    xml.close()
    except NestedSchedulerCancelled:
        raise
    except (OSError, ValueError, TimeoutError) as exc:
        collector.partial(CATALOGUE, "discover_time" if isinstance(exc, TimeoutError) else str(exc) or "source_failure")
    finally:
        document.close()


__all__ = ["discover_agent_configs"]
