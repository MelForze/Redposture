"""Harbor returned integration configuration, selected actor/project only."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from ...discovery_frontier import DiscoveryFrontier
from ...discovery_values import DiskBackedText
from ...secret_fields import _is_secret_sentinel
from .discover_transport import read_configuration

SOURCES = ("webhook_catalog", "webhook_policies", "remote_registry_catalog", "remote_registry_config")


def _positive(value: Any) -> bool:
    return type(value) is int and value > 0


def _name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value not in {".", ".."}
        and not any(ord(c) < 32 or c in "/\\" for c in value)
    )


def _text(value: Any) -> bool:
    return isinstance(value, (str, DiskBackedText))


def _masked(value: Any) -> bool:
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return False
        if _is_secret_sentinel(text):
            return True
        prefix, sep, tail = text.partition(" ")
        return bool(
            sep and prefix.lower() in {"basic", "bearer"} and tail.strip() and _is_secret_sentinel(tail.strip())
        )
    if isinstance(value, DiskBackedText):
        if value.obvious_placeholder:
            return True
        parts = iter(value.iter_text_chunks(max_chars=1024))
        prefix = next(parts, "")
        kind, separator, tail = prefix.partition(" ")
        if not separator or kind.lower() not in {"basic", "bearer"}:
            return False
        compact = tail.strip()
        if compact and all(c == "*" for c in compact):
            return all(all(c == "*" for c in chunk) for chunk in parts)
    return False


class _Visibility:
    def __init__(self) -> None:
        self.paths: list[str] = []
        self.extra = 0

    def masked(self, path: str) -> None:
        if len(self.paths) < 64:
            self.paths.append(path)
        else:
            self.extra += 1

    def report(self, collector: Any) -> None:
        # Called after the returned-object traversal guard: a hidden stored
        # value is not a failed walk, denial, or invalid actor credential.
        for path in self.paths:
            collector.partial(path, "server_redacted")
        if self.extra:
            collector.partial("harbor/configuration", f"server_redacted additional_fields={self.extra}")


def _field(
    collector: Any,
    path: str,
    value: Any,
    location: Mapping[str, Any],
    *,
    secret: bool = False,
    visibility: _Visibility,
    field_name: str | None = None,
) -> bool:
    if not _text(value):
        collector.partial(path, "invalid_configuration_field")
        return False
    if secret and _masked(value):
        visibility.masked(path)
        return True
    return collector.add(
        path,
        value,
        charge=False,
        prefer_specific=True,
        location=location,
        field_name="secret" if secret else field_name or path.rsplit(".", 1)[-1],
    )


def _policy(
    collector: Any, row: Mapping[str, Any], project: Mapping[str, Any], route: str, visibility: _Visibility
) -> bool:
    pid, policy_id = project["project_id"], row["id"]
    origin = f"harbor/project/{project['name']}/webhook/{policy_id}"
    location = {"source_kind": "harbor_webhook_policy", "object": route, "project_id": pid, "policy_id": policy_id}
    good = True
    for key in ("name", "description"):
        if key in row:
            good = _field(collector, origin + "." + key, row[key], location, visibility=visibility) and good
    targets = row.get("targets")
    if not isinstance(targets, list):
        collector.partial(origin, "targets_visibility_or_model_unavailable")
        return False
    # The read unit is one complete returned policy model, not a finding.
    valid = type(row.get("enabled")) is bool
    if not valid:
        collector.partial(origin, "enabled_model_unavailable")
    for index, target in enumerate(targets):
        if (
            not isinstance(target, Mapping)
            or not isinstance(target.get("type"), str)
            or not _text(target.get("address"))
        ):
            valid = False
            collector.partial(origin, f"invalid_target index={index}")
            continue
        target_location = {**location, "target_index": index}
        valid = (
            _field(
                collector,
                f"{origin}.targets[{index}].address",
                target["address"],
                target_location,
                visibility=visibility,
            )
            and valid
        )
        if "auth_header" in target:
            valid = (
                _field(
                    collector,
                    f"{origin}.targets[{index}].auth_header",
                    target["auth_header"],
                    target_location,
                    secret=True,
                    visibility=visibility,
                )
                and valid
            )
    if valid:
        collector.source_manifest.read("harbor.webhook_policies")
        collector.mark_accessible_source()
    return good and valid


def _registry(collector: Any, row: Mapping[str, Any], route: str, visibility: _Visibility) -> bool:
    origin = f"harbor/remote_registry/{row['id']}"
    location = {
        "source_kind": "harbor_remote_registry_configuration",
        "object": route,
        "registry_id": row["id"],
        "scope": "system_global",
    }
    if not all(
        (isinstance(value, str) and bool(value)) or (isinstance(value, DiskBackedText) and value.byte_length > 0)
        for value in (row.get(key) for key in ("name", "url", "type"))
    ):
        collector.partial(origin, "remote_registry_model_unavailable")
        return False
    good = True
    for key in ("name", "description", "url"):
        if key in row:
            good = _field(collector, origin + "." + key, row[key], location, visibility=visibility) and good
    credential = row.get("credential")
    if credential is not None:
        if not isinstance(credential, Mapping):
            collector.partial(origin, "invalid_credential_metadata")
            return False
        if "access_key" in credential:
            # Pinned Basic access_key is a public username. Keep actual token
            # grammars available, but do not promote that schema name to secret.
            good = (
                _field(
                    collector,
                    origin + ".credential.access_key",
                    credential["access_key"],
                    location,
                    visibility=visibility,
                    field_name="username" if credential.get("type") == "basic" else "access_key",
                )
                and good
            )
        if "access_secret" in credential:
            good = (
                _field(
                    collector,
                    origin + ".credential.access_secret",
                    credential["access_secret"],
                    location,
                    secret=True,
                    visibility=visibility,
                )
                and good
            )
    if good:
        collector.source_manifest.read("harbor.remote_registry_config")
        collector.mark_accessible_source()
    return good


def _walk(
    collector: Any, ctx: Any, base: str, *, headers: Mapping[str, str], project: Mapping[str, Any] | None = None
) -> bool:
    manifest = collector.source_manifest
    catalog = "harbor.webhook_catalog" if project is not None else "harbor.remote_registry_catalog"
    config = "harbor.webhook_policies" if project is not None else "harbor.remote_registry_config"
    scope = (
        "selected_project_returned_webhook_configuration"
        if project is not None
        else "system_global_returned_remote_registry_configuration"
    )
    source = f"harbor/project/{project['name']}/webhooks" if project is not None else "harbor/remote_registries"
    visibility = _Visibility()
    complete = False
    try:
        with DiscoveryFrontier() as seen:
            page = 1
            while collector.allowed():
                page_good = True
                new_rows = 0
                manifest.request(catalog, scope=scope)

                def row_received(row: Any) -> None:
                    nonlocal page_good, new_rows
                    if (
                        not isinstance(row, Mapping)
                        or not _positive(row.get("id"))
                        or (
                            project is not None
                            and (type(row.get("project_id")) is not int or row["project_id"] != project["project_id"])
                        )
                    ):
                        collector.partial(source, "invalid_or_foreign_configuration_identity")
                        page_good = False
                        manifest.finish(config, complete=False)
                        return
                    if not seen.claim(str(row["id"])):
                        return
                    new_rows += 1
                    manifest.read(catalog)
                    manifest.request(config, scope=scope)
                    before = collector.partial_events
                    valid = (
                        _policy(collector, row, project, base, visibility)
                        if project is not None
                        else _registry(collector, row, base, visibility)
                    )
                    if not valid or collector.partial_events != before:
                        page_good = False
                        manifest.finish(config, complete=False)

                with collector.source_guard(manifest, catalog):
                    response = read_configuration(
                        collector,
                        ctx,
                        f"{base}?page_size=100&page={page}",
                        source,
                        headers=headers,
                        catalogue=True,
                        on_row=row_received,
                    )
                if response.stopped:
                    return False
                if response.status != 200 or not isinstance(response.value, list):
                    if response.status == 200:
                        collector.partial(source, "invalid_configuration_catalog")
                    manifest.finish(
                        catalog,
                        complete=False,
                        denied=response.status in {401, 403},
                        unsupported=response.status in {404, 405, 501},
                    )
                    return True
                if not response.complete or not page_good:
                    manifest.finish(catalog, complete=False)
                    manifest.finish(config, complete=False)
                if len(response.value) < 100:
                    complete = response.complete and page_good
                    if complete:
                        collector.mark_accessible_source()
                    return True
                if not new_rows:
                    collector.partial(source, "repeated_configuration_page")
                    return True
                if not response.complete:
                    return True
                page += 1
        return False
    finally:
        manifest.finish(catalog, complete=complete)
        if not complete:
            manifest.finish(config, complete=False)
        visibility.report(collector)


def declare_sources(collector: Any) -> None:
    collector.declare_sources(*SOURCES)


def discover_project(collector: Any, ctx: Any, project: Mapping[str, Any], *, headers: Mapping[str, str]) -> bool:
    declare_sources(collector)
    if not _positive(project.get("project_id")) or not _name(project.get("name")):
        collector.partial("harbor/webhooks", "project_identity_unavailable")
        collector.source_manifest.finish("harbor.webhook_catalog", complete=False)
        return True
    name = project["name"]
    own_headers = {**dict(headers), "X-Is-Resource-Name": "true"}
    return _walk(
        collector,
        ctx,
        f"/api/v2.0/projects/{quote(name, safe='')}/webhook/policies",
        headers=own_headers,
        project=project,
    )


def discover_selected_project(collector: Any, ctx: Any, repository: str, *, headers: Mapping[str, str]) -> bool:
    declare_sources(collector)
    name = repository.partition("/")[0]
    if "/" not in repository or not _name(name):
        collector.partial("harbor/webhooks", "selected_project_name_unavailable")
        collector.source_manifest.finish("harbor.webhook_catalog", complete=False)
        return True
    own_headers = {**dict(headers), "X-Is-Resource-Name": "true"}
    response = read_configuration(
        collector, ctx, f"/api/v2.0/projects/{quote(name, safe='')}", f"harbor/project/{name}", headers=own_headers
    )
    if response.stopped:
        return False
    if (
        not response.complete
        or not isinstance(response.value, Mapping)
        or response.value.get("name") != name
        or not _positive(response.value.get("project_id"))
    ):
        collector.partial(f"harbor/project/{name}", "selected_project_identity_unavailable")
        collector.source_manifest.finish("harbor.webhook_catalog", complete=False)
        return True
    return discover_project(collector, ctx, response.value, headers=headers)


def discover_global(collector: Any, ctx: Any, *, headers: Mapping[str, str]) -> bool:
    declare_sources(collector)
    if any(getattr(ctx.args, key, None) for key in ("image", "repository", "tag")):
        return True
    return _walk(collector, ctx, "/api/v2.0/registries", headers=headers)
