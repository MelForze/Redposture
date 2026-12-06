"""Conservative evidence from original wire frames, never exception strings."""

from __future__ import annotations

import http.client
import re
import ssl
from typing import Any

_RESP_UNKNOWN = re.compile(rb"-ERR unknown command(?: [\x20-\x7e]*)?\r\n\Z")
_RESP_ARITY = re.compile(rb"-ERR wrong number of arguments for '[A-Za-z][A-Za-z0-9_|-]*' command\r\n\Z")
FOREIGN_RESP_PROTOCOLS = frozenset({"resp_unknown_command", "resp_wrong_arity"})


def completed_foreign_protocol(response: Any) -> str | None:
    protocol = getattr(response, "foreign_protocol", None)
    if (
        protocol in FOREIGN_RESP_PROTOCOLS
        and getattr(response, "status", 0) == 0
        and not getattr(response, "body", b"")
        and not getattr(response, "truncated", False)
        and not getattr(response, "redirected", False)
    ):
        return str(protocol)
    return None


def tls_resp_echo(line: bytes, hello_prefix: bytes) -> bool:
    """Bind a completed RESP error to the actual shaped TLS record command.

    Control bytes are allowed only at the exact echoed four-byte prefix; they
    never relax the generic RESP status parser. Authentication gates and SSL
    error text are not protocol evidence.
    """
    return (
        len(hello_prefix) == 4
        and hello_prefix[:2] == b"\x16\x03"
        and hello_prefix[2] in {1, 2, 3}
        and hello_prefix[3] == 1
        and line == b"-ERR unknown command '" + hello_prefix + b"', with args beginning with: \r\n"
    )


class TargetTlsForeignResponse(ssl.SSLError):
    """Complete request-bound plaintext reply inside target TLS, never proxy TLS."""

    def __init__(self, line: bytes, hello_prefix: bytes) -> None:
        if not tls_resp_echo(line, hello_prefix):
            raise ValueError("unverified TLS foreign response")
        super().__init__(
            ssl.SSL_ERROR_SSL, "foreign protocol response during target TLS handshake: resp_unknown_command"
        )
        self.protocol = "resp_unknown_command"


def foreign_resp_line(line: bytes | str | None) -> str | None:
    if isinstance(line, str):
        try:
            line = line.encode("latin1")
        except UnicodeError:
            return None
    if isinstance(line, bytes) and len(line) <= 4096:
        if _RESP_UNKNOWN.fullmatch(line):
            return "resp_unknown_command"
        if _RESP_ARITY.fullmatch(line):
            return "resp_wrong_arity"
    return None


class ForeignProtocolResponse(ValueError):
    def __init__(self, line: bytes) -> None:
        super().__init__(line.decode("latin1").rstrip("\r\n"))
        self.protocol = foreign_resp_line(line)


def exception_protocol_evidence(error: BaseException) -> str | None:
    pending: list[Any] = [error]
    seen: set[int] = set()
    while pending and len(seen) < 32:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, (ForeignProtocolResponse, TargetTlsForeignResponse)):
            return item.protocol
        if isinstance(item, http.client.BadStatusLine):
            proof = foreign_resp_line(getattr(item, "line", None))
            if proof:
                return proof
        if isinstance(item, BaseException):
            pending.extend([item.__cause__, item.__context__, *item.args])
        elif isinstance(item, (tuple, list)):
            pending.extend(item[:8])
    return None
