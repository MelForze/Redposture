"""PVE-local ownership of completed findings across coordinator cancellation."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from ...audit_models import AuditRecord
from ...discovery_paths import concat_discovery_text
from ...discovery_rendering import iter_disk_discovery_finding_line_chunks
from ...discovery_values import DiskBackedText, iter_json_chunks
from ...http_headers import merge_custom_http_headers
from ...scheduler import NestedSchedulerCancelled
from ...secret_detection import fingerprint
from ...stage_runtime import _copy_completed_frontier_metadata
from .discovery import ProxmoxFindings, finding_type, write_proxmox_views

PRIVATE_CONTEXT = "_proxmox_completed_discovery_context"
_PROOF = ("host", "port", "module", "service", "status", "is_proxmox", "auth_required", "auth_method", "auth_username")
_METADATA = frozenset(
    (
        *_PROOF,
        "version",
        "auth_password",
        "auth_attempts",
        "credentials_source",
        "provided_credentials_ok",
        "cap_adduser",
        "cap_read",
        "cap_modify",
        "cap_backup",
        "use_https",
        "permissions_error",
        "permissions_scope",
        "add_user",
        "added_user",
        "added_password",
        "add_user_error",
        "grant_role",
        "grant_path",
        "grant_propagate",
        "add_user_privileges_granted",
        "add_user_privileges_role",
        "add_user_privileges_error",
    )
)


def actor_digest(ctx: Any, state: Any) -> str:
    resolved = state.resolved_auth
    if resolved is None:
        raise ValueError("Proxmox checkpoint needs resolved authentication")
    headers, method, username, password, _attempts = resolved
    credential = ctx.credential
    if method == "pveapitoken" and credential.token is not None:
        from .actions import _auth_header_value

        supplied = _auth_header_value(credential.token)
        if headers.get("Authorization") != supplied:
            raise ValueError("Proxmox checkpoint token context mismatch")
        if username is not None and supplied.partition("=")[2].partition("!")[0] != username:
            raise ValueError("Proxmox checkpoint token identity mismatch")
    if method == "password" and credential.username is not None:
        if credential.username != username or credential.password != password:
            raise ValueError("Proxmox checkpoint password context mismatch")
    proxy = getattr(ctx.args, "_proxy_config", getattr(ctx.args, "proxy", None))
    descriptor = {
        "target": [str(ctx.host), int(ctx.port)],
        "origin": [state.scheme, state.host, state.port, id(state.http)],
        "resolved": [dict(headers), method, username, password],
        "supplied": [credential.username, credential.password, credential.token, credential.source],
        "headers": dict(sorted(merge_custom_http_headers({}).items())),
        "proxy": proxy if isinstance(proxy, str) else getattr(proxy, "raw_url", None),
    }
    digest = hashlib.sha256()
    for fragment in iter_json_chunks(descriptor):
        digest.update(fragment.encode())
    return digest.hexdigest()


class _Findings(ProxmoxFindings):
    def __init__(self, capsule: Capsule) -> None:
        self.capsule = capsule
        super().__init__()

    def add(self, finding: Mapping[str, Any], **kwargs: Any) -> bool:
        with self.capsule.admission:
            self.capsule.check_writer()
            return super().add(finding, **kwargs)

    def finish(self) -> None:
        with self.capsule.admission:
            super().finish()


class Capsule:
    def __init__(
        self, proof: Mapping[str, Any], digest: str, verify: Callable[[], str], stopped: Callable[[], bool]
    ) -> None:
        self.proof = {key: proof.get(key) for key in _PROOF}
        self.context = proof[PRIVATE_CONTEXT]
        self.digest = digest
        self.verify = verify
        self.stopped = stopped
        self.admission = threading.RLock()
        self.emission = threading.Lock()
        self.sealed = False
        self.closed = False
        self.error: str | None = None
        self.written_supplement: str | None = None
        self.sources: tuple[dict[str, Any], ...] = ()
        self.metadata = _copy_completed_frontier_metadata(
            {key: value for key, value in proof.items() if key in _METADATA}
        )
        self.findings = _Findings(self)

    def check_writer(self) -> None:
        if self.sealed or self.closed or self.stopped():
            raise NestedSchedulerCancelled("Proxmox discovery checkpoint sealed")
        self.check_actor()

    def check_actor(self) -> None:
        try:
            if self.verify() != self.digest:
                raise ValueError("Proxmox discovery actor changed before commit")
        except ValueError as exc:
            self.error = str(exc)
            raise

    def source_snapshot(self, rows: list[dict[str, Any]]) -> None:
        with self.admission:
            if not self.sealed and not self.closed and not self.stopped():
                self.check_actor()
                self.sources = tuple(dict(row) for row in rows)

    def metadata_snapshot(self, payload: Mapping[str, Any]) -> None:
        with self.admission:
            if not self.sealed and not self.closed and not self.stopped():
                self.check_actor()
                self.metadata.update(
                    _copy_completed_frontier_metadata(
                        {key: value for key, value in payload.items() if key in _METADATA and key not in _PROOF}
                    )
                )

    def emit(self, value: Any, writer: Callable[[], bool]) -> bool:
        identity = fingerprint(value)
        with self.emission:
            with self.admission:
                if self.sealed or self.closed or self.stopped() or self.error is not None:
                    return False
                self.check_actor()
            written = writer()
            if type(written) is not bool:
                raise TypeError("Proxmox output acknowledgement must be Boolean")
            if written:
                with self.admission:
                    try:
                        self.findings.mark_emitted("value", identity)
                    except (OSError, RuntimeError, sqlite3.Error) as exc:
                        self.written_supplement = identity
                        self.error = str(exc) or type(exc).__name__
            return written

    def seal(self) -> None:
        with self.emission:
            with self.admission:
                if self.sealed:
                    return
                self.sealed = True
                self.findings.finish()
                # Result-owned values must not retain the request context or
                # an already closed HTTP client through these callbacks.
                self.verify = lambda: self.digest
                self.stopped = lambda: True

    def close(self) -> None:
        self.seal()
        with self.admission:
            self.closed = True
        # The output record and detached worker may still own value leases.
        # Finish transfers read ownership; it must not unlink their registry.


def open_checkpoint(ctx: Any, record: AuditRecord, state: Any) -> Capsule | None:
    publisher = getattr(ctx, "publish_completed_frontier", None)
    opener = getattr(ctx, "open_completed_data_checkpoint", None)
    if not callable(publisher) or not callable(opener):
        return None
    if getattr(ctx.args, "output_format", "txt") == "txt" and not callable(getattr(ctx, "live_emit_ack", None)):
        return None
    payload = {key: value for key, value in record.to_dict().items() if key in _METADATA}
    payload.update(
        host=ctx.host, port=ctx.port, module="proxmox", service="proxmox", **{PRIVATE_CONTEXT: uuid.uuid4().hex}
    )
    if payload.get("is_proxmox") is not True:
        return None
    digest = actor_digest(ctx, state)
    if not publisher(payload):
        return None
    resource = opener(payload, lambda stopped: Capsule(payload, digest, lambda: actor_digest(ctx, state), stopped))
    return resource if isinstance(resource, Capsule) else None


def materialize_checkpoint(resource: Any, record: AuditRecord, output_format: str) -> AuditRecord:
    if not isinstance(resource, Capsule) or record.extra.get(PRIVATE_CONTEXT) != resource.context:
        raise ValueError("Proxmox checkpoint invocation context mismatch")
    payload = record.to_dict()
    if any(
        type(payload.get(key)) is not type(value) or payload.get(key) != value for key, value in resource.proof.items()
    ):
        raise ValueError("Proxmox checkpoint target/access proof mismatch")
    resource.seal()
    payload.update(resource.metadata)
    payload.update(
        findings=resource.findings,
        discover_creds=True,
        partial=True,
        cancelled=True,
        partial_error="cancelled",
        discover_sources=list(resource.sources),
        credential_hits=len(resource.findings),
    )
    if resource.error is not None:
        payload["data_checkpoint_error"] = resource.error
    if output_format == "txt":
        from . import actions

        payload["_discover_findings_streamed"] = True
        path = write_proxmox_views(payload)
        try:
            with Path(path).open("a", encoding="utf-8") as writer:
                for finding, written in resource.findings.iter_with_emission():
                    value = finding["sample"]
                    if written or fingerprint(value) == resource.written_supplement:
                        continue
                    if isinstance(value, DiskBackedText):
                        for fragment in iter_disk_discovery_finding_line_chunks(
                            "PROXMOX",
                            record.host,
                            record.port,
                            finding_type=finding_type(str(finding.get("reason") or "")),
                            value=value,
                            place=concat_discovery_text(str(finding.get("endpoint") or ""), finding.get("path") or ""),
                        ):
                            writer.write(fragment)
                        writer.write("\n")
                    else:
                        writer.write(actions._format_single_finding_detail_line(payload, finding) + "\n")
            payload.update(_stream_lines_file=path, _proxmox_views_streamed=True)
        except BaseException:
            Path(path).unlink(missing_ok=True)
            raise
    return AuditRecord.from_mapping(payload, module="proxmox", service=record.service)


def close_checkpoint(resource: Any) -> None:
    if isinstance(resource, Capsule):
        resource.close()
