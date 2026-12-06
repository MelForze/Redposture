"""Compose read-only CVE readers without replacing access proofs or prior facts."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from .audit_models import AuditRecord
from .scheduler import NestedSchedulerCancelled

CveCollector = Callable[[Any, AuditRecord], Mapping[str, Any]]


def _fields(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(k, str) or not k.startswith("cve_") for k in value):
        raise ValueError("CVE readers may only add cve_* evidence")
    return dict(value)


@dataclass(frozen=True)
class CveCollectorChain:
    primary: CveCollector | None
    additional: CveCollector

    def __call__(self, ctx: Any, record: AuditRecord) -> dict[str, Any]:
        if not bool(getattr(ctx.args, "enum_cve", False)):
            return {}
        observations: dict[str, Any] = {}
        conflicts: set[str] = set()
        diagnostics: list[dict[str, str]] = []

        def merge_observations(raw: Any) -> None:
            if not isinstance(raw, Mapping):
                diagnostics.append({"status": "unavailable", "reason": "malformed_condition_observations"})
                return
            for key, value in raw.items():
                if not isinstance(key, str) or key in conflicts:
                    continue
                if key in observations and observations[key] != value:
                    # An update may concern a different object or actor. Do
                    # not select a convenient truth value or combine scopes.
                    observations.pop(key)
                    conflicts.add(key)
                    continue
                observations[key] = value

        merge_observations(record.extra.get("cve_condition_observations", {}))
        fields: dict[str, Any] = {}
        for name, reader in (("primary", self.primary), ("additional", self.additional)):
            if reader is None:
                continue
            prior_extra = {**record.extra, **fields}
            if observations or "cve_condition_observations" in prior_extra:
                prior_extra["cve_condition_observations"] = dict(observations)
            prior = replace(record, extra=prior_extra)
            try:
                current = _fields(reader(ctx, prior))
            except NestedSchedulerCancelled:
                raise
            except Exception as exc:  # noqa: BLE001 - optional evidence must not erase an access proof
                diagnostics.append({"collector": name, "status": "unavailable", "reason": type(exc).__name__})
                continue
            merge_observations(current.pop("cve_condition_observations", {}))
            for key, value in current.items():
                if name == "additional" and key in fields and fields[key] != value:
                    diagnostics.append({"collector": name, "status": "conflict", "field": key})
                else:
                    fields[key] = value
        if observations or conflicts:
            fields["cve_condition_observations"] = observations
        if conflicts:
            fields["cve_enrichment_conflicts"] = sorted(conflicts)
        if diagnostics:
            fields["cve_enrichment_diagnostics"] = diagnostics
        return fields
