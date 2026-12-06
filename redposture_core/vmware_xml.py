"""Incremental SOAP property documents with disk-owned text and catalogs.

Only closed XML values are recoverable after a failed response. DTDs and external
entities are rejected before expansion; SOAP faults never become property data.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from xml.parsers import expat

from .clients.http_api import HttpResponse
from .clients.http_session import HttpSessionPool
from .discovery_mapping import DiskObjectStore
from .discovery_values import DiskBackedText

_SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
_VIM = "urn:vim25"


@dataclass
class _Node:
    name: str
    children: Any
    parts: list[str] = field(default_factory=list)
    length: int = 0
    disk: DiskBackedText | None = None
    closed: bool = False
    completed_text: Any = None

    def text(self, value: str) -> None:
        self.length += len(value)
        if self.disk is None and self.length > 65536:
            self.disk = DiskBackedText()
            for part in self.parts:
                self.disk.append_text(part)
            self.parts.clear()
        if self.disk is None:
            self.parts.append(value)
        else:
            self.disk.append_text(value)

    def finish(self) -> Any:
        self.closed = True
        text: Any
        if self.disk is not None:
            self.disk.finish()
            text, self.disk = self.disk, None
        else:
            text = "".join(self.parts)
        self.completed_text = text
        if not len(self.children):
            return text
        if text and (not isinstance(text, str) or text.strip()):
            try:
                self.children["$text"] = text
            except (OSError, TimeoutError):
                self.children.reference_owner.attach_partial(self.children, "$text", text)
                raise
        # OptionValue is a named setting, not a credential whose field named
        # "key" contains the secret. Normalize its pair before secret scanning.
        key, value = first(self.children, "key"), first(self.children, "value")
        if self.name == "OptionValue" and isinstance(key, str) and 0 < len(key) <= 512 and value is not None:
            if len(self.children.get("key", ())) != 1 or len(self.children.get("value", ())) != 1:
                raise ValueError("ambiguous_option_value")
            return {key: value}
        return self.children

    def recover(self) -> Any:
        if self.closed and not len(self.children):
            return self.completed_text
        if self.name != "OptionValue":
            return self.children if len(self.children) else None
        keys, values = self.children.get("key", ()), self.children.get("value", ())
        if len(keys) == len(values) == 1 and isinstance(keys[0], str) and 0 < len(keys[0]) <= 512:
            return {keys[0]: values[0]}
        # Preserve ambiguous or incomplete context without calling its setting
        # label a secret. No unfinished scalar text is attached here.
        return {"option_names": keys, "option_values": values}


@dataclass(frozen=True)
class SoapRead:
    response: HttpResponse
    value: Any
    complete: bool
    error: str | None


def first(node: Any, name: str) -> Any:
    values = node.get(name) if isinstance(node, Mapping) else None
    return values[0] if values else None


def read_soap_document(
    pool: HttpSessionPool,
    url: str,
    *,
    method: str,
    body: bytes,
    headers: Mapping[str, str],
    timeout: float,
    deadline: float | None,
) -> SoapRead:
    stack: list[_Node] = []
    root: Any = None
    status = 0
    callback_failure: str | None = None

    def check() -> None:
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("time_budget")

    store = DiskObjectStore(check=check)
    parser = expat.ParserCreate(namespace_separator="|")

    def append(parent: Any, name: str, value: Any) -> None:
        values = parent.get(name)
        if values is None:
            values = store.sequence()
            parent[name] = values
        values.append(value)

    def start(name: str, _attributes: Any) -> None:
        check()
        expected = (_SOAP + "|Envelope", _SOAP + "|Body", _VIM + "|" + method + "Response")
        if len(stack) < 3 and name != expected[len(stack)]:
            raise ValueError("unexpected_soap_envelope")
        if len(stack) in {1, 2} and name.rsplit("|", 1)[-1] in stack[-1].children:
            raise ValueError("duplicate_soap_envelope")
        if len(stack) >= 3 and not name.startswith(_VIM + "|"):
            raise ValueError("unexpected_property_namespace")
        stack.append(_Node(name.rsplit("|", 1)[-1], store.mapping()))

    def end(_name: str) -> None:
        nonlocal root
        check()
        node = stack[-1]
        value = node.finish()
        if len(stack) > 1:
            append(stack[-2].children, node.name, value)
        else:
            root = value
        stack.pop()

    def forbidden(*_args: Any) -> Any:
        raise ValueError("xml_declaration_not_allowed")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = lambda value: stack[-1].text(value) if stack else None
    parser.StartDoctypeDeclHandler = forbidden
    parser.EntityDeclHandler = forbidden
    parser.ExternalEntityRefHandler = forbidden

    def on_response(code: int, _headers: Mapping[str, str]) -> None:
        nonlocal status
        status = code

    def chunk(value: bytes) -> None:
        nonlocal callback_failure
        try:
            check()
            if status == 200:
                parser.Parse(value, False)
        except TimeoutError:
            callback_failure = "time_budget"
            raise
        except OSError:
            callback_failure = "storage_failure"
            raise
        except (ValueError, expat.ExpatError):
            callback_failure = "invalid_or_incomplete_xml"
            raise

    try:
        response = pool.request_stream(
            "POST",
            url,
            body=body,
            headers=headers,
            timeout=timeout,
            deadline=deadline,
            on_response=on_response,
            on_chunk=chunk,
            stream_response_body=True,
            allow_cross_origin_redirects=False,
            preserve_authorization_on_cross_origin=False,
            follow_redirects_enabled=False,
        )
        # Recovery and publication cannot re-enter the expired wire deadline.
        store.detach()
        error = None
        if response.error or response.truncated:
            error = callback_failure or (
                "time_budget" if deadline is not None and time.monotonic() >= deadline else "incomplete_soap_response"
            )
        elif status != 200:
            error = f"http_status_{status}"
        else:
            try:
                parser.Parse(b"", True)
            except (ValueError, expat.ExpatError):
                error = "invalid_or_incomplete_xml"
        if error is not None:
            # Attach only already-closed children. The active scalar is discarded.
            for index in range(len(stack) - 1, 0, -1):
                node = stack[index]
                value = node.recover()
                if value is not None:
                    parent = stack[index - 1].children
                    existing = parent.get(node.name)
                    if existing is None:
                        store.attach_partial(parent, node.name, [value])
                    else:
                        store.attach_partial(existing, len(existing), value)
            if stack:
                root = stack[0].children
        value = first(first(root, "Body"), method + "Response")
        results = value.get("returnval") if isinstance(value, Mapping) else None
        if error is None and not results:
            error = "missing_property_result"
        if results is not None and len(results) > 1:
            return SoapRead(response, results, False, error or "ambiguous_property_result")
        return SoapRead(response, first(value, "returnval"), error is None, error)
    finally:
        for node in stack:
            if node.disk is not None:
                try:
                    node.disk.close()
                except OSError:
                    pass
        store.detach()
        parser.StartElementHandler = None
        parser.EndElementHandler = None
        parser.CharacterDataHandler = None
