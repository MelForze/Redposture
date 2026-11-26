"""Owned cancellation frontier over a frozen ClickHouse discovery store."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from ...audit_models import AuditRecord
from ...discovery_rendering import iter_disk_discovery_finding_line_chunks
from ...discovery_values import DiskBackedText, iter_json_chunks
from ...http_headers import merge_custom_http_headers
from ...secret_detection import fingerprint
from .discover.catalog import CatalogTree
from .discover.findings import FindingStore

_ACTOR_FIELDS = (
    "module",
    "service",
    "host",
    "port",
    "status",
    "protocol",
    "effective_username",
    "effective_password",
    "effective_database",
    "provided_username",
    "provided_password",
    "provided_credentials_ok",
    "credentials_source",
    "_clickhouse_checkpoint_actor",
)


def _actor(record: Mapping[str, Any]) -> tuple[Any, ...]:
    return tuple(record.get(key) for key in _ACTOR_FIELDS)


def actor_descriptor_digest(ctx: Any, payload: Mapping[str, Any], session: Any, tls: Any, proxy: Any) -> str:
    """Check scalar actor binding without replaying credential history or capabilities."""
    supplied_pair = (ctx.credential.username or "default", ctx.credential.password or "")
    selected_pair = (session.username, session.password)
    if payload.get("provided_credentials_ok") is True:
        provided_pair = (payload.get("provided_username") or "default", payload.get("provided_password") or "")
        if supplied_pair != selected_pair or provided_pair != selected_pair:
            raise ValueError("ClickHouse discovery checkpoint supplied actor mismatch")
    descriptor = {
        "target": [str(ctx.host), int(ctx.port)],
        "session": [session.protocol, session.username, session.password, session.database, id(session.client)],
        "supplied": [ctx.credential.username, ctx.credential.password, ctx.credential.source],
        "tls": [
            getattr(tls, name, None)
            for name in (
                "enabled",
                "verify",
                "ca_file",
                "cert_file",
                "key_file",
                "server_name",
                "proxy_path",
            )
        ],
        "proxy": proxy if isinstance(proxy, str) else getattr(proxy, "raw_url", None),
        "headers": dict(sorted(merge_custom_http_headers({}).items())),
    }
    digest = hashlib.sha256()
    for chunk in iter_json_chunks(descriptor):
        digest.update(chunk.encode("utf-8"))
    return digest.hexdigest()


def actor_proof(ctx: Any, payload: Mapping[str, Any], session: Any, tls: Any, proxy: Any) -> dict[str, Any]:
    """Bind a selected session; project its existing credential evidence only once."""
    actor_digest = actor_descriptor_digest(ctx, payload, session, tls, proxy)
    selected_pair = (session.username, session.password)
    proof = {key: payload.get(key) for key in _ACTOR_FIELDS}
    # Preserve bounded, already-confirmed auth facts, never catalogues/data.
    for key in (
        "auth_status",
        "provided_credentials",
        "default_credentials",
        "defcreds_enabled",
        "anonymous_access",
        "read_capability",
        "execute_capability",
        "admin_capability",
        "database_count",
    ):
        if key in payload:
            proof[key] = payload[key]
    if isinstance(payload.get("credential_capabilities"), Mapping):
        proof["credential_capabilities"] = {
            key: payload["credential_capabilities"][key]
            for key in ("read_capability", "execute_capability", "admin_capability", "database_count")
            if key in payload["credential_capabilities"]
        }
    proof.update(
        module="clickhouse",
        service="clickhouse",
        host=str(ctx.host),
        port=int(ctx.port),
        is_clickhouse=payload.get("is_clickhouse") is True,
        auth_required=payload.get("auth_required"),
        protocol=session.protocol,
        effective_username=session.username,
        effective_password=session.password,
        effective_database=session.database,
        credentials_source=payload.get("credentials_source"),
        _clickhouse_checkpoint_actor=actor_digest,
        discover_requested=True,
    )
    selected_history = []
    for attempt in payload.get("credential_attempts") or ():
        if not isinstance(attempt, Mapping):
            continue
        pair = (attempt.get("username") or "default", attempt.get("password") or "")
        if pair == selected_pair and attempt.get("ok") is True:
            selected_history.append(dict(attempt))
            break  # This frontier belongs to one verified selected identity.
    if selected_history:
        proof["credential_attempts"] = selected_history
    elif payload.get("provided_credentials_ok") is True:
        # Exact supplied/selected/payload equality was checked above. Preserve
        # capability evidence instead of inventing evidence from the flag alone.
        proof["credential_attempts"] = [
            {
                "username": ctx.credential.username,
                "password": ctx.credential.password,
                "source": ctx.credential.source,
                "ok": True,
                **(
                    {"credential_capabilities": payload["credential_capabilities"]}
                    if "credential_capabilities" in payload
                    else {}
                ),
            }
        ]
    return proof


class DiscoveryCheckpoint:
    """A single selected actor; only acknowledged metadata is copied per event."""

    def __init__(
        self,
        actor: Mapping[str, Any],
        *,
        cancelled: Callable[[], bool],
        verify_actor: Callable[[], str] | None = None,
    ) -> None:
        self._actor = _actor(actor)
        self._verify_actor = verify_actor
        self._actor_digest = actor.get("_clickhouse_checkpoint_actor")
        self._cancelled = cancelled
        self._lock = threading.RLock()
        self._emission_lock = threading.RLock()
        self._sealed = False
        self._closed = False
        self._store: FindingStore | None = None
        self._tree = CatalogTree()
        self._coverage = self._tree.mapping()
        self._emitted = self._tree.mapping()
        self._sources: list[dict[str, Any]] = []
        self._metadata: dict[str, Any] = {}
        self._content_complete: bool | None = None
        self._legacy_live = False

    def _admit(self) -> bool:
        if self._closed or self._sealed or self._cancelled():
            return False
        if self._verify_actor is not None and self._verify_actor() != self._actor_digest:
            raise ValueError("ClickHouse discovery checkpoint actor changed")
        return True

    def bind_store(self, store: FindingStore) -> bool:
        with self._lock:
            if not self._admit():
                return False
            if self._store is not None and self._store is not store:
                raise ValueError("ClickHouse checkpoint store already bound")
            store.bind_checkpoint_admission(self._writer_admitted)
            self._store = store
            return True

    def _writer_admitted(self) -> bool:
        # Called under the store admission lock. Never acquire capsule/ledger/
        # emission locks here: cancellation seals in the opposite lock order.
        return not (self._closed or self._sealed or self._cancelled()) and (
            self._verify_actor is None or self._verify_actor() == self._actor_digest
        )

    def coverage_row(self, key: str, value: Mapping[str, Any]) -> None:
        with self._lock:
            if self._admit():
                self._coverage[key] = dict(value.items())

    def source_snapshot(self, sources: list[dict[str, Any]]) -> None:
        with self._lock:
            if not self._admit():
                return
            self._sources = []
            for raw in sources:
                row = dict(raw)
                if row.get("requested", 0) > row.get("read", 0):
                    row["complete"] = False
                if row.get("id") == "clickhouse.table_chunks" and self._content_complete is False:
                    row["complete"] = False
                self._sources.append(row)

    def counts(self, **values: Any) -> None:
        with self._lock:
            if not self._admit():
                return
            if "content_complete" in values:
                self._content_complete = bool(values.pop("content_complete"))
            for key in ("partial_reasons", "configuration_diagnostics"):
                if key in values:
                    values[key] = list(dict.fromkeys([*(self._metadata.get(key) or ()), *(values[key] or ())]))
            self._metadata.update(values)

    def legacy_live(self, enabled: bool) -> None:
        with self._lock:
            if self._admit():
                self._legacy_live = bool(enabled)

    def emit(self, key: str, accepted: Callable[[], bool]) -> bool:
        # Separate from capsule/store locks: the coordinator can only seal
        # between complete atomic sink units and their acknowledgement.
        with self._emission_lock:
            with self._lock:
                if not self._admit():
                    return False
            written = accepted()  # I/O errors propagate; never turn them into False.
            if written is not True and written is not False:
                raise TypeError("invalid ClickHouse live output acknowledgement")
            if written is True:
                with self._lock:
                    self._emitted[key] = True
            return written is True

    def materialize(self, record: AuditRecord, output_format: str) -> AuditRecord:
        payload = record.to_dict()
        if _actor(payload) != self._actor:
            raise ValueError("ClickHouse completed discovery actor mismatch")
        with self._emission_lock:
            with self._lock:
                if self._closed:
                    raise ValueError("ClickHouse completed discovery checkpoint closed")
                self._sealed = True
                store = self._store
                if store is not None:
                    store.seal_for_checkpoint()
                metadata = dict(self._metadata)
                sources = [dict(row) for row in self._sources]
                coverage = self._coverage
                legacy_live = self._legacy_live
        # No capsule/ledger/store admission lock held across disk serialization.
        rows = store.sorted_values() if store is not None else []
        partial_reasons = list(
            dict.fromkeys(
                [
                    *(metadata.get("partial_reasons") or ()),
                    *(metadata.get("configuration_diagnostics") or ()),
                    "cancelled",
                ]
            )
        )
        report = {
            **metadata,
            "sources": sources,
            "coverage": coverage,
            "status": "partial",
            "findings": rows,
            "finding_count": len(rows),
            "occurrence_count": store.occurrence_count() if store is not None else 0,
            "partial_reasons": partial_reasons,
            "redacted": False,
        }
        payload.update(discover_requested=True, discover_report=report, partial=True, cancelled=True)
        if output_format == "txt":
            payload["_discover_findings_streamed"] = True
            payload["_clickhouse_disk_live_emitted"] = True
            if not legacy_live:
                from .actions import _clickhouse_discovery_place, _format_discover_finding_line

                writer = NamedTemporaryFile(mode="w", encoding="utf-8", prefix="redposture-ch-prefix-", delete=False)
                try:
                    for finding in rows:
                        key = "value:" + fingerprint(finding["value"])
                        if self._emitted.get(key):
                            continue
                        value = finding.get("value")
                        if isinstance(value, DiskBackedText):
                            for part in iter_disk_discovery_finding_line_chunks(
                                "CLICKHOUSE",
                                record.host,
                                record.port,
                                finding_type=finding.get("type"),
                                value=value,
                                place=_clickhouse_discovery_place(finding),
                            ):
                                writer.write(part)
                        else:
                            writer.write(_format_discover_finding_line(payload, finding))
                        writer.write("\n")
                    writer.close()
                except BaseException:
                    writer.close()
                    Path(writer.name).unlink(missing_ok=True)
                    raise
                payload["_stream_lines_file"] = writer.name
        return AuditRecord.from_mapping(payload, module="clickhouse", service="clickhouse")

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._store = None
            self._verify_actor = None


def materialize_checkpoint(resource: Any, record: AuditRecord, output_format: str) -> AuditRecord:
    if not isinstance(resource, DiscoveryCheckpoint):
        raise TypeError("invalid ClickHouse discovery checkpoint")
    return resource.materialize(record, output_format)


def close_checkpoint(resource: Any) -> None:
    if isinstance(resource, DiscoveryCheckpoint):
        resource.close()
