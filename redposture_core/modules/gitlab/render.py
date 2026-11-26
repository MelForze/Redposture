"""TXT/JSON rendering and terminal colors for GitLab's web and OCI surfaces."""

from __future__ import annotations

from typing import Any

from ...auth_detection import auth_required_text
from ...console import Console
from ...discovery_rendering import discovery_color_spans
from ...rendering import (
    BooleanColorRule,
    CountColorRule,
    collect_boolean_spans,
    format_count_value,
    render_colored_marker_line,
    render_tagged_detail_line,
)
from ..registry import product_render as oci_render
from .actions import _clip, _format_gitlab_text, _project_summary_line, _token_access_summary_line
from .actions import _format_detail_records as _format_web_details
from .actions import _format_record as _format_web_record


def _nxc_prefix(record: dict[str, Any]) -> str:
    return f"GITLAB\t{record.get('host') or '?'}\t{record.get('port') or 0}\t"


def _registry_payload(record: dict[str, Any]) -> dict[str, Any] | None:
    nested = record.get("container_registry")
    if not isinstance(nested, dict):
        return None
    return {**nested, "module": "gitlab", "service": "gitlab"}


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    if output_format != "txt":
        return ""
    surface = str(record.get("gitlab_surface") or "web")
    if surface == "container_registry":
        nested = _registry_payload(record)
        return oci_render._format_detect_record(nested, output_format) if nested is not None else ""
    auth = auth_required_text(record.get("auth_required"), record.get("auth_method"))
    line = f"{_nxc_prefix(record)} [*] GitLab (auth required:{auth})"
    if auth == "sso" and record.get("sso_provider"):
        line += f" (provider:{record['sso_provider']})"
    line += f" (version:{record.get('version') or 'unknown'})"
    return line


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format != "txt":
        return _format_web_record(record, output_format)
    if str(record.get("status") or "") in {"fail", "not_gitlab"}:
        return _format_web_record(record, output_format)
    verified = record.get("provided_credentials_ok")
    if not isinstance(verified, bool):
        if record.get("http_auth_context") and (
            record.get("token_provided") or record.get("provided_username") is not None
        ):
            if record.get("provided_username") is not None:
                password = record.get("provided_password")
                pair = f"{record['provided_username']}:{'<empty>' if password == '' else str(password or '')}"
                return f"{_nxc_prefix(record)} [*] {pair} (unverified:custom HTTP authentication headers)"
            label = "token auth" if record.get("token_provided") else "authentication"
            return f"{_nxc_prefix(record)} [*] {label} unverified (reason:custom HTTP authentication headers)"
        return ""
    username = record.get("provided_username")
    if username is not None:
        password = record.get("provided_password")
        pair = f"{username}:{'<empty>' if password == '' else str(password or '')}"
        return f"{_nxc_prefix(record)} {'[+]' if verified else '[-]'} {pair}"
    if record.get("token_valid") is True or (_registry_payload(record) or {}).get("token_provided"):
        return f"{_nxc_prefix(record)} {'[+]' if verified else '[-]'} token auth"
    return ""


def _format_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format == "json":
        return []
    surface = str(record.get("gitlab_surface") or "web")
    prefix = _nxc_prefix(record)
    lines: list[str] = []
    if surface in {"web", "web_and_registry"}:
        header_endpoints = record.get("custom_header_endpoints")
        if isinstance(header_endpoints, list) and header_endpoints:
            lines.append(f"{prefix} [*] HTTP Header Endpoints (endpoints:{len(header_endpoints)})")
            for endpoint in header_endpoints:
                if isinstance(endpoint, dict):
                    lines.append(f"{prefix} {endpoint.get('path') or '-'} status={endpoint.get('status')}")
        display_record = dict(record)
        stages = record.get("stages")
        data_ran = isinstance(stages, list) and any(
            isinstance(stage, dict) and stage.get("stage_name") == "data" for stage in stages
        )
        if not data_ran and not display_record.get("public_projects"):
            display_record["public_projects"] = None
        if not data_ran and not display_record.get("token_access"):
            display_record["token_access"] = None
        for old_line in _format_web_details(display_record, output_format):
            parts = old_line.split("\t", 3)
            if len(parts) != 4:
                continue
            payload = parts[3]
            public_partial = str(record.get("public_projects_error") or "").startswith("partial:")
            token_partial = str(record.get("token_projects_error") or "").startswith("partial:")
            if public_partial and "public access (projects:" in payload:
                projects = record.get("public_projects")
                displayed_count = len(projects) if isinstance(projects, list) else 0
                payload = payload.replace(f"(projects:{displayed_count}", f"(projects:{displayed_count}+", 1)
            if payload == " [*] Public Projects":
                projects = record.get("public_projects")
                displayed_count = len(projects) if isinstance(projects, list) else 0
                payload += (
                    f" (projects:{format_count_value(displayed_count, state='partial' if public_partial else None)})"
                )
            elif payload == " [*] Open Endpoints":
                endpoints = record.get("open_endpoints")
                payload += f" (endpoints:{len(endpoints) if isinstance(endpoints, list) else 0})"
            elif payload == " [*] Token Project Access":
                access = record.get("token_access")
                displayed_count = len(access) if isinstance(access, list) else 0
                payload += (
                    f" (projects:{format_count_value(displayed_count, state='partial' if token_partial else None)})"
                )
            lines.append(f"{prefix}{payload}")
        for scope, heading in (
            ("public", "Public Projects"),
            ("token", "Token Projects"),
            ("custom_header", "HTTP Header Projects"),
        ):
            if scope == "public" and record.get("public_projects_source") == "custom_headers":
                heading += " (context:custom HTTP headers)"
            count_field = f"{scope}_projects_count"
            if scope == "token" and record.get("token_valid") is not True:
                continue
            error = record.get(f"{scope}_projects_error")
            if count_field not in record and not (error and record.get(f"{scope}_projects") is None):
                if error and isinstance(record.get(f"{scope}_projects"), list):
                    lines.append(f"{prefix} [!] {heading}: {_clip(str(error), 96)}")
                continue
            count = record.get(count_field)
            partial = isinstance(error, str) and error.startswith("partial:")
            text = format_count_value(count, state="partial" if partial else None)
            lines.append(f"{prefix} [*] {heading} (projects:{text})")
            if error:
                lines.append(f"{prefix} [!] {heading} count: {_clip(str(error), 96)}")
        header_projects = record.get("custom_header_projects")
        header_partial = str(record.get("custom_header_projects_error") or "").startswith("partial:")
        if isinstance(header_projects, list):
            count_text = format_count_value(len(header_projects), state="partial" if header_partial else None)
            lines.append(f"{prefix} [*] HTTP Header Projects (projects:{count_text})")
            if record.get("custom_header_projects_error"):
                lines.append(
                    f"{prefix} [!] HTTP Header Projects: {_clip(str(record['custom_header_projects_error']), 96)}"
                )
            for project in sorted(
                (p for p in header_projects if isinstance(p, dict)),
                key=lambda p: str(p.get("path_with_namespace") or ""),
            ):
                lines.append(f"{prefix} {_project_summary_line(project)}")
        header_access = record.get("custom_header_access")
        if isinstance(header_access, list) and header_access:
            lines.append(f"{prefix} [*] HTTP Header Project Access (projects:{len(header_access)})")
            for item in header_access:
                if isinstance(item, dict):
                    lines.append(f"{prefix} {_token_access_summary_line(item)}")
    nested = _registry_payload(record)
    if nested is not None:
        if surface == "web_and_registry":
            auth = auth_required_text(nested.get("auth_required"), nested.get("auth_method"))
            lines.append(f"{prefix} [*] Container Registry (auth required:{auth})")
        lines.extend(oci_render._format_detail_records(nested, output_format))
    return lines


def _render_colored_gitlab_line(console: Console, line: str) -> bool:
    if not line.startswith("GITLAB"):
        return False
    if render_colored_marker_line(
        console,
        line,
        tag="GITLAB",
        include_auth_required=False,
        booleans=(
            BooleanColorRule(
                "auth required", true_color="bright_green", false_color="true_red", unknown_color="orange"
            ),
            *(
                BooleanColorRule(field, true_color="true_red", false_color="bright_green", unknown_color="orange")
                for field in ("repo", "issues", "members", "mr", "wiki", "snippets", "archived")
            ),
        ),
        regexes=(
            (r"\(projects:0\+(?:,filtered:True)?\)", "orange"),
            (r"(?:token auth|authentication) unverified.*", "orange"),
            (r".*\(unverified:custom HTTP authentication headers\)", "orange"),
        ),
        counts=tuple(
            CountColorRule(name, "true_red", unknown_color="orange", zero_color="bright_green")
            for name in ("images", "projects", "endpoints", "repositories", "tags")
        ),
        extra_spans=lambda marker, payload: (
            ([(0, len(payload), "orange")] if marker == "[!]" else [])
            + discovery_color_spans(marker, payload)
            + oci_render._registry_marker_value_spans(marker, payload)
        ),
    ):
        return True
    if "\t" in line:
        return render_tagged_detail_line(
            console,
            line,
            tag="GITLAB",
            spans=collect_boolean_spans(
                line.rsplit("\t", 1)[-1],
                (
                    BooleanColorRule(field, true_color="true_red", false_color="bright_green", unknown_color="orange")
                    for field in ("repo", "issues", "members", "mr", "wiki", "snippets", "archived")
                ),
            ),
            default_color="orange",
            resource_counts=("images", "projects", "endpoints", "repositories", "tags"),
        )
    return False


__all__ = [
    "_nxc_prefix",
    "_format_gitlab_text",
    "_format_detect_record",
    "_format_record",
    "_format_detail_records",
    "_render_colored_gitlab_line",
]
