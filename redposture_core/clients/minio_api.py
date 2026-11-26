"""Thin S3 / MinIO Admin API client over the shared HttpSessionPool.

Read-only by default (GET/HEAD). `put_object`/`delete_object` exist ONLY for the
opt-in `--probe-write` capability check (a canary PUT immediately rolled back with
DELETE); no other code path mutates a target. Parses S3 error XML into a typed
(code, message). No third-party SDK; requests are SigV4-signed with
clients.s3_sigv4 when credentials are present.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlencode, urlsplit
from xml.etree import ElementTree

from ..detection_io import DetectCall, HttpRead, run_sync
from ..http_headers import http_auth_header_context, merge_custom_http_headers
from . import s3_sigv4

if TYPE_CHECKING:
    from .http_session import HttpSessionPool

_RESPONSE_CAP = 5 * 1024 * 1024


@dataclass(frozen=True)
class S3Error:
    http_status: int
    code: str
    message: str


@dataclass(frozen=True)
class MinioResponse:
    http_status: int
    headers: dict[str, str]
    body: bytes
    error: S3Error | None = None
    transport_error: str | None = None
    request_url: str | None = None
    final_url: str | None = None
    redirect_history: tuple[str, ...] = ()
    truncated: bool = False


def _parse_s3_error(status: int, body: bytes) -> S3Error | None:
    if status < 400 or not body:
        return None
    # MinIO's S3 endpoints return XML errors, while its Admin API returns the
    # same Code/Message envelope as JSON.  Normalise both so credential
    # verification does not lose InvalidAccessKeyId after an Admin fallback.
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        parsed = None
    if isinstance(parsed, dict):
        # Kubernetes Status and generic HTTP APIs also have `code`/`message`.
        # Their numeric status is not an S3 error identifier.
        raw_code = parsed.get("Code", parsed.get("code"))
        if "kind" in parsed or "apiVersion" in parsed or not isinstance(raw_code, str):
            return None
        code = raw_code.strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9:._-]*", code):
            return None
        raw_message = parsed.get("Message", parsed.get("message", ""))
        if not isinstance(raw_message, str):
            return None
        message = raw_message.strip()
        return S3Error(http_status=status, code=code, message=message)
    try:
        root = ElementTree.fromstring(body)
    except (ElementTree.ParseError, ValueError, LookupError):
        return S3Error(http_status=status, code="", message="")
    if root.tag not in {"Error", "{http://s3.amazonaws.com/doc/2006-03-01/}Error"}:
        return None
    code = ""
    message = ""
    for child in root:
        tag = child.tag.split("}")[-1]
        if tag == "Code":
            code = (child.text or "").strip()
        elif tag == "Message":
            message = (child.text or "").strip()
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9:._-]*", code):
        return None
    return S3Error(http_status=status, code=code, message=message)


class MinioClient:
    def __init__(
        self,
        pool: HttpSessionPool,
        *,
        scheme: str,
        host: str,
        port: int,
        access_key: str | None = None,
        secret_key: str | None = None,
        session_token: str | None = None,
        base_path: str = "",
    ) -> None:
        self._pool = pool
        self.scheme = scheme
        self.host = host
        self.port = int(port)
        self.access_key = access_key
        self.secret_key = secret_key
        self.session_token = session_token
        self.base_path = "/" + str(base_path or "").strip("/") if str(base_path or "").strip("/") else ""

    @property
    def base_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return f"{self.scheme}://{host}:{self.port}{self.base_path}"

    @property
    def _host_header(self) -> str:
        if (self.scheme == "http" and self.port == 80) or (self.scheme == "https" and self.port == 443):
            return self.host
        return f"{self.host}:{self.port}"

    def _request(
        self,
        method: str,
        path: str,
        query: str,
        *,
        signed: bool,
        extra_headers: dict[str, str] | None = None,
        response_cap: int | None = None,
        body: bytes | None = None,
    ) -> MinioResponse:
        return run_sync(
            MinioClient._detect_request_steps(
                self,
                method,
                path,
                query,
                signed=signed,
                extra_headers=extra_headers,
                response_cap=response_cap,
                body=body,
            )
        )

    def _detect_request_steps(
        self,
        method: str,
        path: str,
        query: str,
        *,
        signed: bool,
        extra_headers: dict[str, str] | None = None,
        response_cap: int | None = None,
        body: bytes | None = None,
    ) -> Any:
        endpoint = path if path.startswith("/") else "/" + path
        url = f"{self.base_url}{endpoint}"
        if query:
            url = f"{url}?{query}"
        headers: dict[str, str] = dict(extra_headers or {})

        def prepare(method: str, url: str, headers: dict[str, str], body: bytes | None) -> dict[str, str]:
            parsed = urlsplit(url)
            hostname = str(parsed.hostname or "")
            authority = f"[{hostname}]" if ":" in hostname else hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if port != (443 if parsed.scheme == "https" else 80):
                authority += f":{port}"
            unsigned = {
                k: v
                for k, v in headers.items()
                if k.lower()
                not in {
                    "authorization",
                    "host",
                    "x-amz-date",
                    "x-amz-content-sha256",
                    "x-amz-security-token",
                }
            }
            return {
                **unsigned,
                "Host": authority,
                **s3_sigv4.sign_request(
                    method=method,
                    host=authority,
                    path=parsed.path or "/",
                    query=parsed.query,
                    headers=unsigned,
                    payload_hash=hashlib.sha256(body or b"").hexdigest(),
                    access_key=str(self.access_key),
                    secret_key=str(self.secret_key),
                    session_token=self.session_token,
                ),
            }

        signing = bool(signed and self.access_key and self.secret_key)
        if signing:
            headers = prepare(method, url, headers, body)
        cap = _RESPONSE_CAP if response_cap is None else max(1, int(response_cap))
        try:
            resp = yield HttpRead(
                self._pool,
                method,
                url,
                {
                    "headers": headers,
                    "body": body,
                    "response_size_cap": cap,
                    "prepare_request": prepare if signing else None,
                },
            )
        except Exception as exc:  # noqa: BLE001 - transport errors normalized for callers
            return MinioResponse(http_status=0, headers={}, body=b"", transport_error=str(exc))
        if getattr(resp, "error", None):
            return MinioResponse(
                http_status=0,
                headers={},
                body=b"",
                transport_error=str(resp.error),
                request_url=getattr(resp, "request_url", None),
                final_url=getattr(resp, "final_url", None),
                redirect_history=tuple(getattr(resp, "redirect_history", ()) or ()),
            )
        status = int(resp.status)
        body = resp.body or b""
        return MinioResponse(
            http_status=status,
            headers=dict(resp.headers or {}),
            body=body,
            error=_parse_s3_error(status, body),
            request_url=getattr(resp, "request_url", None),
            final_url=getattr(resp, "final_url", None),
            redirect_history=tuple(getattr(resp, "redirect_history", ()) or ()),
            truncated=bool(getattr(resp, "truncated", False)),
        )

    def get_service_root(self, *, signed: bool) -> MinioResponse:
        return run_sync(MinioClient._detect_get_service_root_steps(self, signed=signed))

    def _detect_get_service_root_steps(self, *, signed: bool) -> Any:
        return (yield DetectCall(self._request, ("GET", "/", ""), {"signed": signed}))

    def head_bucket(self, bucket: str, *, signed: bool) -> MinioResponse:
        return self._request("HEAD", f"/{quote(bucket)}", "", signed=signed)

    def bucket_location(self, bucket: str, *, signed: bool = True) -> MinioResponse:
        # GET location returns a typed XML envelope; a HEAD 200/403 alone cannot
        # distinguish a verified S3 signature from a generic gateway response.
        return self._request("GET", f"/{quote(bucket, safe='')}", "location=", signed=signed)

    def invalid_signature_client(self) -> MinioClient:
        """Share the transport, but sign a read-only control with a wrong secret.

        Keep the access key and STS token unchanged: the control distinguishes
        signature verification from a public/cached response for this identity.
        The caller owns the shared pool; this clone must not close it.
        """
        return MinioClient(
            self._pool,
            scheme=self.scheme,
            host=self.host,
            port=self.port,
            access_key=self.access_key,
            secret_key=f"{self.secret_key}-redposture-invalid-signature",
            session_token=self.session_token,
            base_path=self.base_path,
        )

    def list_objects_v2(
        self, bucket: str, *, max_keys: int = 1, prefix: str = "", continuation_token: str | None = None, signed: bool
    ) -> MinioResponse:
        return run_sync(
            MinioClient._detect_list_objects_v2_steps(
                self, bucket, max_keys=max_keys, prefix=prefix, continuation_token=continuation_token, signed=signed
            )
        )

    def _detect_list_objects_v2_steps(
        self, bucket: str, *, max_keys: int = 1, prefix: str = "", continuation_token: str | None = None, signed: bool
    ) -> Any:
        params = {"list-type": "2", "max-keys": str(max(1, int(max_keys)))}
        if prefix:
            params["prefix"] = prefix
        if continuation_token:
            params["continuation-token"] = continuation_token
        return (
            yield DetectCall(
                self._request, ("GET", f"/{quote(bucket)}", urlencode(params, quote_via=quote)), {"signed": signed}
            )
        )

    def head_object(self, bucket: str, key: str, *, signed: bool) -> MinioResponse:
        path = f"/{quote(bucket)}/{quote(key, safe='/')}"
        return self._request("HEAD", path, "", signed=signed)

    def get_object_range(self, bucket: str, key: str, *, start: int = 0, length: int, signed: bool) -> MinioResponse:
        # Percent-encode the object key in the path BEFORE signing so the signed
        # canonical path matches the wire path (SigV4 correctness for arbitrary keys).
        path = f"/{quote(bucket)}/{quote(key, safe='/')}"
        end = max(int(start), int(start) + int(length) - 1)
        headers = {"Range": f"bytes={int(start)}-{end}"}
        return self._request("GET", path, "", signed=signed, extra_headers=headers, response_cap=length)

    def put_object(self, bucket: str, key: str, body: bytes, *, signed: bool = True) -> MinioResponse:
        # Write path — used only by the opt-in write-probe (canary object).
        path = f"/{quote(bucket)}/{quote(key, safe='/')}"
        return self._request("PUT", path, "", signed=signed, body=body)

    def delete_object(self, bucket: str, key: str, *, signed: bool = True) -> MinioResponse:
        # Rollback path for the write-probe canary.
        path = f"/{quote(bucket)}/{quote(key, safe='/')}"
        return self._request("DELETE", path, "", signed=signed)

    def get_object(self, bucket: str, key: str, *, max_bytes: int, signed: bool = True) -> MinioResponse:
        # Full object GET for --dump/--download, bounded by `max_bytes` (the pool
        # caps the response body) so a huge object can never exhaust memory.
        path = f"/{quote(bucket)}/{quote(key, safe='/')}"
        return self._request("GET", path, "", signed=signed, response_cap=max(1, int(max_bytes)))

    def health(self, kind: str) -> MinioResponse:
        return run_sync(MinioClient._detect_health_steps(self, kind))

    def _detect_health_steps(self, kind: str) -> Any:
        return (yield DetectCall(self._request, ("GET", f"/minio/health/{kind}", ""), {"signed": False}))

    def admin_info(self, *, signed: bool = True) -> MinioResponse:
        return run_sync(MinioClient._detect_admin_info_steps(self, signed=signed))

    def admin_config_stream(
        self,
        *,
        on_chunk: Callable[[bytes], Any],
        on_response: Callable[[int, Mapping[str, str]], Any],
        timeout: float | None = None,
        deadline: float | None = None,
    ) -> MinioResponse:
        """Read one authorized v3 export with this exact signing secret/origin."""
        if not isinstance(self.access_key, str) or not isinstance(self.secret_key, str):
            return MinioResponse(0, {}, b"", transport_error="selected_secret_unavailable")
        # A fixed authentication header is a distinct actor. Export decryption
        # must never guess that the selected SigV4 secret belongs to that actor.
        if http_auth_header_context().custom_header_names or any(
            key.lower()
            in {"authorization", "cookie", "host", "x-amz-date", "x-amz-security-token", "x-amz-content-sha256"}
            for key in merge_custom_http_headers({})
        ):
            return MinioResponse(0, {}, b"", transport_error="selected_actor_unavailable")
        url = self.base_url + "/minio/admin/v3/config"
        parsed = urlsplit(url)
        host = str(parsed.hostname or "")
        authority = f"[{host}]" if ":" in host else host
        if self.port != (443 if self.scheme == "https" else 80):
            authority += f":{self.port}"
        headers = merge_custom_http_headers({"Accept": "application/json", "Accept-Encoding": "identity"})
        headers = {
            key: value
            for key, value in headers.items()
            if key.lower()
            not in {"authorization", "host", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token"}
        }
        headers.update(
            {
                "Host": authority,
                **s3_sigv4.sign_request(
                    method="GET",
                    host=authority,
                    path=parsed.path,
                    query="",
                    headers=headers,
                    payload_hash=s3_sigv4.EMPTY_PAYLOAD_HASH,
                    access_key=self.access_key,
                    secret_key=self.secret_key,
                    session_token=self.session_token,
                ),
            }
        )
        response = self._pool.request_stream(
            "GET",
            url,
            headers=headers,
            on_chunk=on_chunk,
            on_response=on_response,
            timeout=timeout,
            deadline=deadline,
            chunk_size=65536,
            allow_cross_origin_redirects=False,
            preserve_authorization_on_cross_origin=False,
            follow_redirects_enabled=False,
            stream_response_body=True,
        )
        return MinioResponse(
            http_status=int(response.status),
            headers=dict(response.headers or {}),
            body=b"",
            transport_error=response.error,
            request_url=response.request_url,
            final_url=response.final_url,
            redirect_history=tuple(response.redirect_history or ()),
            truncated=bool(response.truncated),
        )

    def _detect_admin_info_steps(self, *, signed: bool = True) -> Any:
        return (yield DetectCall(self._request, ("GET", "/minio/admin/v3/info", ""), {"signed": signed}))

    def account_info(self, *, signed: bool = True) -> MinioResponse:
        return self._request("GET", "/minio/admin/v3/accountinfo", "", signed=signed)

    def list_users(self, *, signed: bool = True) -> MinioResponse:
        return self._request("GET", "/minio/admin/v3/list-users", "", signed=signed)

    def list_canned_policies(self, *, signed: bool = True) -> MinioResponse:
        return self._request("GET", "/minio/admin/v3/list-canned-policies", "", signed=signed)


__all__ = ["MinioClient", "MinioResponse", "S3Error"]
