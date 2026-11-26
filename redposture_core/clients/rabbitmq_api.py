"""Bounded, read-only RabbitMQ Management HTTP API client."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from ..detection_io import DetectCall, HttpRead, run_sync
from .http_session import HttpSessionPool

RESPONSE_CAP = 2 * 1024 * 1024


@dataclass(frozen=True)
class RabbitMQResponse:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    data: Any = None
    error: str | None = None
    truncated: bool = False
    request_url: str | None = None
    final_url: str | None = None
    redirect_history: tuple[str, ...] = ()

    @property
    def outcome(self) -> str:
        if self.error:
            return "transport_error"
        if self.truncated:
            return "response_limit"
        if self.status in {401, 403}:
            return "denied"
        if self.status == 404:
            return "unavailable"
        if self.status == 200 and self.data is not None:
            return "ok"
        return "unexpected_response"


@dataclass(frozen=True)
class RabbitMQCollection:
    items: list[dict[str, Any]]
    status: str
    truncated: bool = False
    http_status: int = 200
    error_detail: str | None = None


def response_detail(response: RabbitMQResponse) -> str:
    return "; ".join(
        str(value)
        for value in (
            f"HTTP {response.status}",
            response.error,
            "response truncated" if response.truncated else None,
            response.body.decode("utf-8", "replace")
            or (json.dumps(response.data, ensure_ascii=False) if response.data is not None else None),
        )
        if value
    )


def _valid_collection_row(path: str, row: Any) -> bool:
    if not isinstance(row, dict):
        return False
    resource = path.removeprefix("/api/").split("/", 1)[0]
    if resource in {"vhosts", "users", "nodes", "queues", "exchanges"} and not path.endswith(
        ("/permissions", "/topic-permissions")
    ):
        name = row.get("name")
        return (
            isinstance(name, str)
            and (bool(name) or resource == "exchanges")
            and (resource not in {"queues", "exchanges"} or "vhost" not in row or isinstance(row["vhost"], str))
        )
    if resource == "bindings":
        return (
            all(isinstance(row.get(key), str) for key in ("vhost", "source", "destination", "routing_key"))
            and bool(row["vhost"])
            and isinstance(row.get("destination_type"), str)
            and row["destination_type"] in {"queue", "exchange"}
        )
    if path.endswith(("/permissions", "/topic-permissions")):
        return (
            isinstance(row.get("vhost"), str)
            and bool(row["vhost"])
            and all(isinstance(row.get(key), str) for key in ("read", "write"))
        )
    return True


def _collection_row_key(path: str, row: dict[str, Any]) -> tuple[Any, ...] | None:
    resource = path.removeprefix("/api/").split("/", 1)[0]
    if path.endswith(("/permissions", "/topic-permissions")):
        return None
    if resource in {"vhosts", "users", "nodes", "queues", "exchanges"}:
        return (row.get("vhost") if resource in {"queues", "exchanges"} else None, row["name"])
    # A projected binding lacks arguments/properties_key and need not be unique.
    return None


class RabbitMQClient:
    def __init__(
        self,
        pool: HttpSessionPool,
        *,
        host: str,
        port: int,
        scheme: str,
        base_path: str = "",
        username: str | None = None,
        password: str | None = None,
    ) -> None:
        self.pool = pool
        authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
        self.base_url = f"{scheme}://{authority}:{port}{base_path.rstrip('/')}"
        self.username = username
        self.password = password

    def get(
        self, path: str, params: dict[str, str | int] | None = None, *, accept: str = "application/json"
    ) -> RabbitMQResponse:
        return run_sync(RabbitMQClient._detect_get_steps(self, path, params, accept=accept))

    def _detect_get_steps(
        self, path: str, params: dict[str, str | int] | None = None, *, accept: str = "application/json"
    ) -> Any:
        url = self.base_url + path
        if params:
            url += "?" + urlencode(params)
        headers = {"Accept": accept}
        if self.username is not None and self.password is not None:
            encoded = base64.b64encode(f"{self.username}:{self.password}".encode()).decode("ascii")
            headers["Authorization"] = f"Basic {encoded}"
        try:
            response = yield HttpRead(
                self.pool,
                "GET",
                url,
                {"headers": headers, "response_size_cap": RESPONSE_CAP, "allow_cross_origin_redirects": True},
            )
        except Exception as exc:  # noqa: BLE001 - normalize per-target transport failures
            return RabbitMQResponse(0, error=str(exc))
        body = response.body or b""
        data = None
        if not response.error and not response.truncated:
            try:
                data = json.loads(body)
            except (ValueError, UnicodeError):
                pass
        return RabbitMQResponse(
            status=response.status,
            headers=dict(response.headers or {}),
            body=body,
            data=data,
            error=response.error,
            truncated=response.truncated,
            request_url=getattr(response, "request_url", None),
            final_url=getattr(response, "final_url", None),
            redirect_history=tuple(getattr(response, "redirect_history", ()) or ()),
        )

    def collection(
        self, path: str, *, limit: int, page_size: int = 100, columns: str = "", paginated: bool = True
    ) -> RabbitMQCollection:
        return run_sync(
            RabbitMQClient._detect_collection_steps(
                self, path, limit=limit, page_size=page_size, columns=columns, paginated=paginated
            )
        )

    def _detect_collection_steps(
        self, path: str, *, limit: int, page_size: int = 100, columns: str = "", paginated: bool = True
    ) -> Any:
        """Accept paginated responses and older endpoints returning plain lists.

        The item limit also bounds the number of requests, even if a broken
        server keeps advertising more pages. Truncated bodies are never parsed.
        """
        items: list[dict[str, Any]] = []
        seen: set[tuple[Any, ...]] = set()
        issues: list[str] = []
        fetched = 0
        page = 1
        size = min(page_size, limit, 500)
        while fetched < limit:
            params: dict[str, str | int] = {"pagination": "true", "page": page, "page_size": size} if paginated else {}
            if columns:
                params["columns"] = columns
            response = yield DetectCall(self.get, (path, params), {})
            if response.outcome != "ok":
                return RabbitMQCollection(
                    items,
                    response.outcome,
                    bool(items) or response.truncated,
                    response.status,
                    "; ".join([*issues, response_detail(response)]),
                )
            data = response.data
            rows = data if isinstance(data, list) else data.get("items") if isinstance(data, dict) else None
            if not isinstance(rows, list):
                return RabbitMQCollection(
                    items, "unexpected_response", bool(items), response.status, "expected collection array"
                )
            remaining = limit - fetched
            repeated = 0
            for row in rows[:remaining]:
                fetched += 1
                if not _valid_collection_row(path, row):
                    if "invalid collection row" not in issues:
                        issues.append("invalid collection row")
                    continue
                key = _collection_row_key(path, row)
                if key is not None:
                    if key in seen:
                        repeated += 1
                        if "repeated collection object" not in issues:
                            issues.append("repeated collection object")
                        continue
                    seen.add(key)
                items.append(row)
            status = "unexpected_response" if issues else "ok"
            detail = "; ".join(issues) or None
            if isinstance(data, list):
                return RabbitMQCollection(
                    items, status, bool(issues and items) or len(rows) > remaining, response.status, detail
                )
            if "page" in data and (type(data["page"]) is not int or data["page"] != page):
                return RabbitMQCollection(
                    items, "unexpected_response", True, response.status, "unexpected or repeated page cursor"
                )
            pages = data.get("page_count")
            if type(pages) is not int or pages < page:
                # RabbitMQ may return zero pages for an empty collection.
                if not rows and page == 1 and type(pages) is int and pages == 0:
                    return RabbitMQCollection(items, status, bool(issues), response.status, detail)
                return RabbitMQCollection(items, "unexpected_response", True, response.status, "invalid page_count")
            more = page < pages or len(rows) > remaining
            if repeated and repeated == len(rows[:remaining]):
                return RabbitMQCollection(items, "unexpected_response", True, response.status, detail)
            if not more:
                return RabbitMQCollection(items, status, bool(issues and items), response.status, detail)
            if not rows or fetched >= limit:
                return RabbitMQCollection(
                    items,
                    status if rows else "unexpected_response",
                    True,
                    response.status,
                    detail if rows else "empty page before advertised end",
                )
            page += 1
        return RabbitMQCollection(
            items, "unexpected_response" if issues else "ok", True, error_detail="; ".join(issues) or None
        )
