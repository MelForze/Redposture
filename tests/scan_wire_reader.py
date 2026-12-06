"""Bounded buffered socket reads for QA HTTP fixtures, never production I/O."""

from __future__ import annotations

from typing import Any


class BufferedWireReader:
    def __init__(self, sock: Any, initial: bytes = b"", *, chunk_size: int = 4096):
        if not 1 <= chunk_size <= 65536 or len(initial) > 65536:
            raise ValueError("invalid bounded fixture buffer")
        self.sock, self.chunk_size = sock, chunk_size
        self._pending = bytearray(initial)

    @property
    def buffered_bytes(self) -> int:
        return len(self._pending)

    def recv(self, size: int) -> bytes:
        if size <= 0:
            return b""
        if not self._pending:
            self._pending.extend(self.sock.recv(self.chunk_size))
        size = min(size, len(self._pending))
        result = bytes(self._pending[:size])
        del self._pending[:size]
        return result

    def read_until(self, delimiter: bytes, *, maximum: int) -> bytes:
        if not delimiter or maximum < len(delimiter) or maximum > 65536:
            raise ValueError("invalid fixture delimiter bound")
        while True:
            position = self._pending.find(delimiter)
            if position >= 0:
                end = position + len(delimiter)
                if end > maximum:
                    raise ValueError("out-of-corpus HTTP line/header")
                result = bytes(self._pending[:end])
                del self._pending[:end]
                return result
            if len(self._pending) >= maximum:
                raise ValueError("out-of-corpus HTTP line/header")
            value = self.sock.recv(min(self.chunk_size, maximum - len(self._pending)))
            if not value:
                raise EOFError("incomplete fixture line/header")
            self._pending.extend(value)

    def read_headers(self) -> bytes:
        return self.read_until(b"\r\n\r\n", maximum=65536)[:-4]

    def read_line(self) -> bytes:
        return self.read_until(b"\r\n", maximum=8192)[:-2]
