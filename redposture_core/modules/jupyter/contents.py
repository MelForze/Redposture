"""Read selected Contents API files without holding their bodies or tree in RAM."""

from __future__ import annotations

import json
import tempfile
from collections import deque
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from ...discovery_base64 import decoded_base64_file
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_json import DiskJSONDocument
from ...discovery_values import DiskBackedText
from ...storage_discovery import DiscoveryCollector
from ..token_api import ReadBudget


class ContentsFrontier:
    """Deduplicate paths on disk during discover; keep ordinary listings bounded."""

    def __init__(self, path: str, *, disk: bool) -> None:
        self._disk = DiscoveryFrontier() if disk else None
        self._memory: deque[tuple[str, str | None]] = deque()
        self._seen: set[str] = set()
        self._count = 0
        self.kind: str | None = None
        try:
            self.append(path)
        except BaseException:
            self.close()
            raise

    def append(self, path: str, kind: str | None = None) -> None:
        if self._disk is not None:
            if not self._disk.claim("path:" + path):
                return
            self._disk.enqueue(json.dumps((path, kind), ensure_ascii=False))
        else:
            if path in self._seen:
                return
            self._seen.add(path)
            self._memory.append((path, kind))
        self._count += 1

    def popleft(self) -> str:
        if self._disk is not None:
            item = self._disk.pop()
            if item is None:
                raise IndexError("empty Contents API frontier")
            path, self.kind = json.loads(item)
        else:
            path, self.kind = self._memory.popleft()
        self._count -= 1
        return str(path)

    def __bool__(self) -> bool:
        return self._count > 0

    def close(self) -> None:
        if self._disk is not None:
            self._disk.close()
        self._memory.clear()
        self._seen.clear()

    def __enter__(self) -> ContentsFrontier:
        return self

    def __exit__(self, *_exception: object) -> None:
        self.close()


def scan_file_model(
    collector: DiscoveryCollector,
    path: str,
    model: Any,
    *,
    status: int,
    complete: bool = True,
) -> bool:
    """Only an exact file model proves access; never scan the base64 carrier."""
    source = "jupyter/file/" + path
    with collector.source_attempt("jupyter.file_contents", scope="selected_Contents_API_file_bodies") as evidence:
        evidence.status = status
        if status != 200:
            collector.partial(source, "access_denied" if status in {401, 403} else f"HTTP {status}")
            return False
        if (
            not isinstance(model, Mapping)
            or model.get("type") != "file"
            or model.get("path") != path
            or not isinstance(model.get("name"), str)
            or not isinstance(model.get("format"), str)
            or model["format"] not in {"text", "base64"}
            or not isinstance(model.get("content"), (str, DiskBackedText))
        ):
            collector.partial(source, "invalid_file_model")
            return False
        value = model["content"]
        before = collector.partial_events

        def check() -> None:
            if not collector.allowed():
                raise TimeoutError("discover_time")

        try:
            if model["format"] == "base64":
                # FileContentsManager uses encodebytes, including MIME newlines.
                # Strip only CR/LF declared by this wire schema; the common
                # strict decoder must still reject other characters/padding.
                chunks = (
                    value.iter_text_chunks()
                    if isinstance(value, DiskBackedText)
                    else (value[offset : offset + 65536] for offset in range(0, len(value), 65536))
                )
                with DiskBackedText() as normalized:
                    for chunk in chunks:
                        check()
                        normalized.append_text(chunk.replace("\r", "").replace("\n", ""))
                    normalized.finish()
                    with decoded_base64_file(normalized, check) as (stream, _size):
                        collector._scan_retained_payload(source, stream, key=path)
            else:
                chunks = (
                    value.iter_text_chunks()
                    if isinstance(value, DiskBackedText)
                    else (value[offset : offset + 65536] for offset in range(0, len(value), 65536))
                )
                with tempfile.SpooledTemporaryFile(max_size=65536) as stream:
                    for chunk in chunks:
                        check()
                        stream.write(chunk.encode("utf-8"))
                    stream.seek(0)
                    collector._scan_retained_payload(source, stream, key=path)
            evidence.accept()
        except (ValueError, UnicodeError):
            collector.partial(source, "invalid_base64_value" if model["format"] == "base64" else "invalid_file_text")
        except TimeoutError:
            collector.partial(source, "discover_time")
        except OSError:
            collector.partial(source, "storage_failure")
        evidence.complete &= complete and collector.partial_events == before
        return evidence.complete


def stream_file_model(
    ctx: Any,
    base: str,
    path: str,
    token: str | None,
    budget: ReadBudget,
    collector: DiscoveryCollector,
) -> bool:
    """Retain only closed JSON scalars on an incomplete large file response."""
    document = DiskJSONDocument(deadline=collector.deadline)
    source = "jupyter/file/" + path
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "token " + token
    status = 0
    complete = False
    error: str | None = None

    def on_response(code: int, response_headers: Mapping[str, str]) -> None:
        nonlocal status
        status = code
        media_type = next((v for k, v in response_headers.items() if k.lower() == "content-type"), "")
        if code != 200 or "json" not in media_type.lower():
            raise ValueError("unexpected Contents API file response")

    def on_chunk(chunk: bytes) -> None:
        if not collector.charge(len(chunk)):
            raise TimeoutError("discover_time")
        document.feed(chunk)

    try:
        try:
            response = ctx.lifecycle_state.http.request_stream(
                "GET",
                base + "/api/contents/" + quote(path, safe="/") + "?content=1",
                on_chunk=on_chunk,
                on_response=on_response,
                chunk_size=65536,
                headers=headers,
                timeout=budget.timeout(),
                deadline=collector.deadline,
                allow_cross_origin_redirects=False,
                preserve_authorization_on_cross_origin=False,
            )
            status = response.status
            error = response.error or ("incomplete_file_response" if response.truncated else None)
            if status == 200 and error is None:
                model = document.finish()
                complete = True
            else:
                model = document.partial_value()
        except (ValueError, UnicodeError) as exc:
            error = "invalid_file_response:" + str(exc)
            model = document.partial_value()
        except TimeoutError:
            error = "discover_time"
            model = document.partial_value()
        except OSError as exc:
            error = "file_read_error:" + str(exc)
            model = document.partial_value()
        if error is not None:
            collector.partial(source, error)
        return scan_file_model(collector, path, model, status=status, complete=complete)
    finally:
        document.close()
