"""Read returned, selected Nexus repository configuration without API writes."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from ...scheduler import NestedSchedulerCancelled
from .discover_transport import RepositoryResponse as RepositoryResponse
from .discover_transport import read_repository_json as read_repository_json

SOURCE = "nexus.repository_configuration"
_FORMAT = re.compile(r"[a-z0-9][a-z0-9_-]*\Z", re.ASCII)
_TYPES = frozenset({"proxy", "hosted", "group"})


def configuration_requested(ctx: Any) -> bool:
    """An explicit content selector does not request repository-wide settings."""
    return not any(getattr(ctx.args, name, None) for name in ("asset", "image", "tag"))


def repository_route(item: Mapping[str, Any]) -> str | None:
    name, format_name, repository_type = (item.get(key) for key in ("name", "format", "type"))
    if not isinstance(name, str) or not name or name in {".", ".."}:
        return None
    if any(ord(char) < 32 or char in "/\\" for char in name):
        return None
    if not isinstance(format_name, str) or _FORMAT.fullmatch(format_name) is None:
        return None
    if not isinstance(repository_type, str) or repository_type not in _TYPES:
        return None
    route_format = "maven" if format_name == "maven2" else format_name
    return f"/service/rest/v1/repositories/{route_format}/{repository_type}/{quote(name, safe='')}"


def discover_repository_configuration(
    collector: Any,
    getter: Any,
    ctx: Any,
    item: Mapping[str, Any],
    *,
    headers: Mapping[str, str] | None = None,
) -> bool:
    """Return False only when the added phase must stop all later data calls."""
    collector.declare_sources("repository_configuration")
    state = getattr(ctx, "lifecycle_state", None)
    if getattr(state, "closed", False) is True:
        collector.partial("nexus/repository/configuration", "lifecycle_closed")
        return False
    if not configuration_requested(ctx):
        return True
    name = item.get("name")
    path = repository_route(item)
    if path is None:
        collector.partial("nexus/repository/configuration", "repository_route_unavailable")
        assert collector.source_manifest is not None
        collector.source_manifest.finish(SOURCE, complete=False, unsupported=True)
        return True
    source = f"nexus/repository/{name}/configuration"
    try:
        if not collector.allowed():
            return False
        with collector.source_attempt(SOURCE, scope="selected_repository_returned_configuration") as evidence:
            response = read_repository_json(collector, getter, ctx, path, source, headers=headers, identity=item)
            evidence.status = response.final_status if response.final_status is not None else response.status
            evidence.unsupported = response.unsupported
            value = response.value
            if value is None and not response.complete:
                return getattr(state, "closed", False) is not True
            if not isinstance(value, Mapping) or any(
                not isinstance(value.get(key), str) or value[key] != item[key] for key in ("name", "format", "type")
            ):
                collector.partial(source, "repository_identity_mismatch")
                return True
            # The complete returned object was read even if its scan is stopped.
            # This is source accounting, never proof of another API permission.
            if response.complete:
                evidence.accept()
            collector.add(source, value, charge=False)
        return getattr(state, "closed", False) is not True and collector.allowed()
    except NestedSchedulerCancelled:
        collector.partial(source, "cancelled")
        return False
