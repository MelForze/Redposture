"""Read only reviewed, returned built-in configuration; never follow its URLs.

Handler provenance: Vault v1.21.0 PKI pathReadURL/pathReadCluster and
vault-plugin-secrets-openldap v0.17.0 configReadOperation/PasswordlessMap.
Database connection reads are deliberately excluded: they may initialize a
database plugin even though their HTTP method is GET.
"""

from __future__ import annotations

import codecs
import zlib
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import quote

from ...discovery_json import DiskJSONDocument
from ...discovery_values import DiskBackedText
from ...json_stream import JSONPath
from ...scheduler import NestedSchedulerCancelled
from .policy import safe_vault_path

SOURCES = ("static_pki_urls", "static_pki_cluster", "static_ldap_configuration")
ENGINES = frozenset({"pki", "ldap", "openldap"})
_VERSIONS = {
    "pki": "v1.21.0+builtin.vault",
    # Alias ldap does not match the external module's openldap suffix, so
    # GetBuiltinVersion falls back to Vault's builtin version for this alias.
    "ldap": "v1.21.0+builtin.vault",
    "openldap": "v0.17.0+builtin",
}
_URL_ARRAYS = frozenset(
    {"issuing_certificates", "crl_distribution_points", "delta_crl_distribution_points", "ocsp_servers"}
)
_LDAP_TEXT = frozenset(
    {
        "url",
        "userdn",
        "groupdn",
        "groupfilter",
        "groupattr",
        "userfilter",
        "upndomain",
        "userattr",
        "certificate",
        "binddn",
        "tls_min_version",
        "tls_max_version",
        "dereference_aliases",
        "password_policy",
        "last_bind_password_rotation",
        "schema",
        "credential_type",
        "rotation_schedule",
    }
)
_LDAP_BOOL = frozenset(
    {
        "insecure_tls",
        "starttls",
        "deny_null_bind",
        "discoverdn",
        "use_token_groups",
        "anonymous_group_search",
        "username_as_alias",
        "enable_samaccountname_login",
        "case_sensitive_names",
        "use_pre111_group_cn_behavior",
        "skip_static_role_import_rotation",
        "disable_automated_rotation",
    }
)
_LDAP_INT = frozenset(
    {"request_timeout", "connection_timeout", "max_page_size", "length", "rotation_window", "rotation_period"}
)


def reviewed_mount(mount: Mapping[str, Any]) -> bool:
    """Reserved +builtin version plus no external checksum binds the contract."""
    engine = mount.get("type")
    return bool(
        isinstance(engine, str)
        and engine in _VERSIONS
        and mount.get("running_plugin_version") == _VERSIONS[engine]
        and mount.get("running_sha256") == ""
    )


def _text(value: Any) -> bool:
    return isinstance(value, (str, DiskBackedText))


def _model(value: Any, source: str, check: Callable[[], None]) -> bool:
    if not isinstance(value, Mapping):
        return False
    if source == "static_pki_urls":
        if len(value) != 5 or type(value.get("enable_templating")) is not bool:
            return False
        for field in _URL_ARRAYS:
            check()
            array = value.get(field)
            if not isinstance(array, list):
                return False
            for item in array:
                check()
                if not _text(item):
                    return False
        return True
    if source == "static_pki_cluster":
        return len(value) == 2 and _text(value.get("path")) and _text(value.get("aia_path"))
    if not all(field in value for field in ("url", "binddn", "certificate", "starttls", "insecure_tls")):
        return False
    for field, item in value.items():
        check()
        if field in _LDAP_TEXT and _text(item):
            continue
        if field in _LDAP_BOOL and type(item) is bool:
            continue
        if field in _LDAP_INT and type(item) is int and item >= 0:
            continue
        return False
    return True


class _ConfigurationDocument(DiskJSONDocument):
    """Only an actual closed data model may acknowledge a returned object."""

    def __init__(self, *, deadline: float, accept: Callable[[Any], None]) -> None:
        self.accept = accept
        self.root_object = False
        self.data_objects = 0
        self.data_closed = False
        self.invalid = False
        super().__init__(deadline=deadline)

    def _start(self, path: JSONPath, kind: str) -> None:
        if not path:
            self.root_object = kind == "object"
        elif path == ("data",):
            self.data_objects += int(kind == "object")
            self.invalid |= kind != "object" or self.data_objects != 1
        elif path == ("errors",):
            self.invalid = True
        super()._start(path, kind)

    def _put(self, path: JSONPath, value: Any) -> None:
        if path:
            parent = self._containers.get(path[:-1])
            if isinstance(parent, Mapping) and path[-1] in parent:
                self.invalid = True
            if path == ("errors",) or (path == ("data",) and not isinstance(value, Mapping)):
                self.invalid = True
        super()._put(path, value)

    def _end(self, path: JSONPath, kind: str) -> None:
        value = self._containers[path]
        super()._end(path, kind)
        if path == ("data",):
            self.data_closed = kind == "object"
            if self.root_object and self.data_objects == 1 and not self.invalid:
                self.accept(value)


class _StrictFeed:
    def __init__(self, document: DiskJSONDocument) -> None:
        self.document = document
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")

    def feed(self, chunk: bytes) -> None:
        try:
            text = self.decoder.decode(chunk)
        except UnicodeDecodeError as exc:
            # Deliver a fully closed model before a later corrupt byte in the
            # same network portion; never emit an open string prefix.
            if exc.start:
                self.document.feed(exc.object[: exc.start])
            raise
        if text:
            self.document.feed(text.encode("utf-8"))

    def finish(self) -> None:
        self.decoder.decode(b"", final=True)
        self.document.finish()


class _UnacknowledgedContext:
    """Leave new findings pending when a caller cannot acknowledge output.

    A legacy callback may consume or discard the lines and returns no write
    acknowledgement. It cannot justify suppressing the saved final finding.
    """

    live_emit = None
    live_discovery_value = None

    def __init__(self, ctx: Any) -> None:
        self._ctx = ctx

    def __getattr__(self, name: str) -> Any:
        return getattr(self._ctx, name)


def _read(
    client: Any, base: str, mount: str, route: str, source: str, token: str | None, budget: Any, collector: Any
) -> None:
    path = "/v1/" + quote(mount, safe="/") + route
    family = "vault." + source
    status = 0
    parse_error: str | None = None
    cancelled: NestedSchedulerCancelled | None = None
    gzip_decoder: Any = None
    gzip_tail = b""
    deadline = min(budget.deadline, collector.deadline)

    def check() -> None:
        nonlocal cancelled
        try:
            if not collector.allowed() or not budget.allowed():
                raise TimeoutError("discover_time")
        except NestedSchedulerCancelled as exc:
            cancelled = exc
            raise

    with collector.source_attempt(family, scope="selected_mount_returned_configuration_objects") as evidence:

        def accept(value: Any) -> None:
            check()
            if not _model(value, source, check):
                collector.partial(path, "invalid_configuration_model")
                return
            evidence.accept()
            checkpoint = getattr(collector, "checkpoint_configuration", None)
            if callable(checkpoint):
                checkpoint()
            original_ctx = collector.ctx
            if not callable(getattr(original_ctx, "live_emit_ack", None)):
                collector.ctx = _UnacknowledgedContext(original_ctx)
            try:
                if not collector.add(
                    path + ".data",
                    value,
                    charge=False,
                    location={"source_kind": source, "object": path, "mount": mount},
                ):
                    raise TimeoutError("discover_time")
            finally:
                collector.ctx = original_ctx
            check()

        document = _ConfigurationDocument(deadline=deadline, accept=accept)
        feed = _StrictFeed(document)

        def on_response(code: int, headers: Mapping[str, str]) -> None:
            nonlocal status, gzip_decoder, parse_error
            status = code
            evidence.status = code
            check()
            encoding = next((str(v).strip().lower() for k, v in headers.items() if k.lower() == "content-encoding"), "")
            if code == 200 and encoding == "gzip":
                gzip_decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif code == 200 and encoding not in {"", "identity"}:
                parse_error = "unsupported_content_encoding:" + encoding
                raise ValueError(parse_error)

        def decompress(data: bytes) -> None:
            while data:
                check()
                decoded = gzip_decoder.decompress(data, 65536)
                data = gzip_decoder.unconsumed_tail
                if decoded:
                    feed.feed(decoded)
                if gzip_decoder.unused_data:
                    raise ValueError("unexpected_gzip_trailing_data")

        def on_chunk(data: bytes) -> None:
            nonlocal gzip_tail, parse_error
            check()
            if not collector.charge(len(data)):
                raise TimeoutError("discover_time")
            if status != 200 or parse_error is not None:
                return
            try:
                if gzip_decoder is None:
                    feed.feed(data)
                else:
                    combined = gzip_tail + data
                    gzip_tail = combined[-8:]
                    if len(combined) > 8:
                        decompress(combined[:-8])
            except (OSError, ValueError, UnicodeError, zlib.error) as exc:
                parse_error = str(exc) or type(exc).__name__
                raise
            check()

        try:
            check()
            budget.calls += 1
            response = client.pool.request_stream(
                "GET",
                base + path,
                on_response=on_response,
                on_chunk=on_chunk,
                headers={
                    "Accept": "application/json",
                    "Accept-Encoding": "identity",
                    **({"X-Vault-Token": token} if token else {}),
                },
                timeout=budget.timeout(),
                deadline=deadline,
                chunk_size=65536,
                follow_redirects_enabled=False,
                allow_cross_origin_redirects=False,
                preserve_authorization_on_cross_origin=False,
                stream_response_body=True,
            )
            if cancelled is not None:
                raise cancelled
            check()
            if status == 200 and parse_error is None and gzip_decoder is not None:
                decompress(gzip_tail)
            if status != 200:
                collector.partial(path, "access_denied" if status in {401, 403} else f"HTTP {status}")
            elif parse_error is not None or response.error or response.truncated:
                collector.partial(path, parse_error or response.error or "truncated_response")
            else:
                if gzip_decoder is not None and not gzip_decoder.eof:
                    raise ValueError("incomplete_gzip_stream")
                feed.finish()
                check()
                if document.invalid or not document.data_closed or evidence.count != 1:
                    collector.partial(path, "invalid_configuration_model")
                else:
                    evidence.complete = True
        except NestedSchedulerCancelled:
            raise
        except (OSError, ValueError, UnicodeError, zlib.error) as exc:
            collector.partial(path, str(exc) or type(exc).__name__)
        finally:
            document.close()


def discover_static_mount(
    client: Any, base: str, mount: Mapping[str, Any], token: str | None, budget: Any, collector: Any
) -> None:
    """One direct GET per reviewed source, within the existing selected actor."""
    name = mount.get("path")
    if not isinstance(name, str) or not name.endswith("/") or name.startswith("/") or not safe_vault_path(name):
        collector.partial("vault/static_configuration", "invalid_mount_path")
        return
    if not reviewed_mount(mount):
        assert collector.source_manifest is not None
        collector.source_manifest.request("vault.unsupported_engines", implemented=False)
        collector.source_manifest.finish("vault.unsupported_engines", complete=False, unsupported=True)
        collector.partial("vault/" + name, "unreviewed_builtin_configuration_contract")
        return
    routes = (
        (("config/urls", "static_pki_urls"), ("config/cluster", "static_pki_cluster"))
        if mount["type"] == "pki"
        else (("config", "static_ldap_configuration"),)
    )
    for route, source in routes:
        if not collector.allowed() or not budget.allowed():
            return
        _read(client, base, name, route, source, token, budget, collector)
