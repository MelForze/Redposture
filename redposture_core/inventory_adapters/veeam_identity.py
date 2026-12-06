"""Read only vendor-declared Swagger metadata; never execute its JavaScript."""

from __future__ import annotations

import ast
import html
import http.client
import json
import posixpath
import re
from collections.abc import Mapping
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

from ..clients.http_session import HttpSessionPool
from .common import clean_auth_response

_REVISION = "1.3-rev2"
_TITLE = "Veeam Backup & Replication REST API"
_CONFIG_CAP = 256 * 1024
_SPEC_CAP = 8 * 1024 * 1024
_LITERAL = r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"""
_JSON_PARSE = re.compile(r"\bJSON\.parse\s*\(\s*(" + _LITERAL + r")\s*\)")
_CONFIG_URL = re.compile(r"""(?<![\w$])["']?(url|configUrl)["']?\s*:\s*(""" + _LITERAL + r")\s*(?=[,}\]])")
_INIT_NAMES = {"swagger-initializer.js", "swagger-ui-init.js", "swagger-config.js"}
_OPERATIONS = (
    ("/api/v1/serverInfo", "get", "GetServerInfo", {"vbrId": "string", "buildVersion": "string", "platform": None}),
    ("/api/v1/serverTime", "get", "GetServerTime", {"serverTime": "string", "timeZone": "string"}),
    (
        "/api/oauth2/token",
        "post",
        "CreateToken",
        {"access_token": "string", "token_type": "string", "expires_in": "integer", "refresh_token": "string"},
    ),
    ("/api/v1/backups", "get", "GetAllBackups", {"data": "array", "pagination": None}),
)


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.inline: list[str] = []
        self.sources: list[str] = []
        self._active = False
        self.has_base = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "base":
            self.has_base = True
        if tag.lower() != "script":
            return
        source = dict(attrs).get("src")
        if source:
            self.sources.append(source)
        self._active = source is None

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self._active = False

    def handle_data(self, data: str) -> None:
        if self._active:
            self.inline.append(data)


def _scope_url(base: str, reference: str, declared: str) -> str | None:
    if not declared or len(declared) > 4096 or any(ord(c) <= 32 or ord(c) == 127 for c in declared) or "\\" in declared:
        return None
    try:
        origin = urlsplit(base)
        target_url = urljoin(reference, html.unescape(declared))
        target = urlsplit(target_url)
        if (
            origin.scheme != "https"
            or target.scheme != origin.scheme
            or (target.hostname or "").casefold() != (origin.hostname or "").casefold()
            or (target.port or 443) != (origin.port or 443)
            or target.username is not None
            or target.password is not None
            or target.fragment
        ):
            return None
        mount = origin.path.rstrip("/")
        decoded = target.path
        for _ in range(3):
            newer = unquote(decoded)
            if newer == decoded:
                break
            decoded = newer
        if (
            "\\" in decoded
            or any(ord(c) <= 32 for c in decoded)
            or unquote(decoded) != decoded
            or posixpath.normpath(decoded) != decoded.rstrip("/")
            or (mount and not decoded.startswith(mount + "/"))
        ):
            return None
        return target_url
    except (ValueError, UnicodeError):
        return None


def _links(config: Any) -> list[tuple[str, str]]:
    if not isinstance(config, Mapping):
        return []
    result: list[tuple[str, str]] = []
    for key in ("url", "configUrl"):
        if isinstance(config.get(key), str):
            result.append((key, config[key]))
    urls = config.get("urls")
    if isinstance(urls, list):
        # Display names are not an API contract. Prefer the selected revision
        # when advertised, then let the typed document itself establish it.
        candidates = [row for row in urls[:32] if isinstance(row, Mapping)]
        candidates.sort(key=lambda row: _REVISION not in str(row.get("name") or ""))
        for row in candidates:
            if isinstance(row.get("url"), str):
                result.append(("url", row["url"]))
    return result


def _declared_links(script: str) -> list[tuple[str, str]]:
    try:
        direct = json.loads(script)
    except (ValueError, RecursionError):
        direct = None
    result = _links(direct)
    for match in _JSON_PARSE.finditer(script):
        try:
            literal = ast.literal_eval(match[1])
            config = json.loads(literal) if isinstance(literal, str) else None
        except (ValueError, SyntaxError, RecursionError, MemoryError):
            continue
        result.extend(_links(config))
    if "SwaggerUIBundle" in script or "SwaggerUI(" in script:
        for match in _CONFIG_URL.finditer(script):
            try:
                value = ast.literal_eval(match[2])
            except (ValueError, SyntaxError, RecursionError, MemoryError):
                continue
            if isinstance(value, str):
                result.append((match[1], value))
    return result[:32]


def _model(document: Mapping[str, Any], value: Any) -> Mapping[str, Any]:
    for _ in range(4):
        if not isinstance(value, Mapping):
            return {}
        reference = value.get("$ref")
        if reference is None:
            return value
        if not isinstance(reference, str) or not reference.startswith("#/components/schemas/"):
            return {}
        name = reference.removeprefix("#/components/schemas/")
        if "/" in name or "~" in name:
            return {}
        value = document.get("components", {}).get("schemas", {}).get(name)
    return {}


def _matches(document: Any) -> bool:
    try:
        if not isinstance(document, Mapping) or not re.fullmatch(r"3\.0\.\d+", str(document.get("openapi"))):
            return False
        if document.get("info", {}).get("title") != _TITLE or document["info"].get("version") != _REVISION:
            return False
        bearer = document.get("components", {}).get("securitySchemes", {}).get("Bearer", {})
        if bearer.get("type") != "http" or bearer.get("scheme") != "bearer":
            return False
        for path, method, operation_id, required in _OPERATIONS:
            operation = document.get("paths", {}).get(path, {}).get(method, {})
            schema = (
                operation.get("responses", {})
                .get("200", {})
                .get("content", {})
                .get("application/json", {})
                .get("schema")
            )
            model = _model(document, schema)
            properties = model.get("properties")
            if (
                operation.get("operationId") != operation_id
                or model.get("type") != "object"
                or not isinstance(properties, Mapping)
                or not required.keys() <= properties.keys()
                or not all(isinstance(properties[key], Mapping) for key in required)
                or any(properties[key].get("type") != kind for key, kind in required.items() if kind is not None)
            ):
                return False
        return True
    except (AttributeError, KeyError, TypeError, RecursionError):
        return False


def read_swagger_identity(base: str, pool: HttpSessionPool) -> dict[str, str] | None:
    """Return API identity only, with no product build or credential inference."""
    ui = base.rstrip("/") + "/swagger/index.html"
    visited: set[str] = set()

    def read(url: str, cap: int) -> str | None:
        if url in visited or len(visited) >= 8:
            return None
        visited.add(url)
        try:
            response = pool.request_once(
                "GET", url, headers={"Accept": "application/json,text/html,text/javascript"}, response_size_cap=cap
            )
            if not clean_auth_response(response) or response.status != 200 or len(response.body) > cap:
                return None
            return response.body.decode("utf-8-sig")
        except (OSError, http.client.HTTPException, RuntimeError, ValueError, UnicodeError):
            return None

    text = read(ui, _CONFIG_CAP)
    if text is None:
        return None
    parser = _Scripts()
    try:
        parser.feed(text)
    except (ValueError, RecursionError):
        return None
    if parser.has_base:
        return None
    pending = [(ui, body) for body in parser.inline]
    for source in parser.sources[:16]:
        url = _scope_url(base, ui, source)
        if url is not None and posixpath.basename(urlsplit(url).path) in _INIT_NAMES:
            body = read(url, _CONFIG_CAP)
            if body is not None:
                pending.append((url, body))
    for reference, script in pending:
        for kind, declared in _declared_links(script):
            url = _scope_url(base, reference, declared)
            if url is None:
                continue
            body = read(url, _CONFIG_CAP if kind == "configUrl" else _SPEC_CAP)
            if body is None:
                continue
            if kind == "configUrl":
                pending.append((url, body))
                continue
            try:
                document = json.loads(body)
            except (ValueError, RecursionError):
                continue
            if _matches(document):
                return {"api_revision": _REVISION, "source": url}
    return None
