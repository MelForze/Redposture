"""Supplemental, bounded read-only CVE evidence for GitLab and Nexus."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

from .clients.http_api import build_http_target_url, http_target_context
from .clients.http_session import HttpSessionPool


def _observation(module: str, ctx: Any, condition: str, value: bool, source: str, scope: str) -> dict[str, Any]:
    return {
        "value": value,
        "source": source,
        "module": module,
        "host": str(ctx.host),
        "port": int(ctx.port),
        "scope": scope,
    }


def _upload_head_proves_file(response: Any, filename: str) -> bool:
    """Reject SPA/login catch-alls; require typed file metadata for this name."""
    headers = {
        str(key).casefold(): str(value)
        for key, value in (response.headers.items() if isinstance(response.headers, dict) else ())
    }
    disposition = headers.get("content-disposition", "")
    filename_match = re.search(r"(?:^|;)\s*filename\*?=(?:UTF-8''|\")?([^;\"]+)", disposition, re.IGNORECASE)
    if filename_match is None or filename_match.group(1).strip(' "') != filename:
        return False
    content_type = headers.get("content-type", "").split(";", 1)[0].strip().casefold()
    if not content_type or content_type in {"text/html", "application/xhtml+xml"}:
        return False
    try:
        content_length = int(headers.get("content-length", ""))
    except ValueError:
        return False
    return content_length > 0


def _signin_provider_controls(html: str) -> list[str]:
    """Return href/action values from live anchor/form start tags only."""

    class _Controls(HTMLParser):
        def __init__(self) -> None:
            super().__init__(convert_charrefs=True)
            self.values: list[str] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            fields = {name.casefold(): value for name, value in attrs}
            key = "href" if tag.casefold() == "a" else "action" if tag.casefold() == "form" else None
            value = fields.get(key) if key else None
            if isinstance(value, str):
                self.values.append(value)

        def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            self.handle_starttag(tag, attrs)

    parser = _Controls()
    try:
        parser.feed(html)
        parser.close()
    except (ValueError, AssertionError):
        return []
    return parser.values


def collect_gitlab_additional_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Check selected GitLab project integrations only; never enumerate targets."""
    from .modules.gitlab import actions

    payload = record.to_dict()
    if (
        payload.get("is_gitlab") is not True
        or payload.get("gitlab_surface") not in {"web", "web_and_registry"}
        or str(payload.get("host") or "").casefold() != str(ctx.host).casefold()
        or int(payload.get("port") or 0) != int(ctx.port)
        or not bool(getattr(ctx.args, "enum_cve", False))
        or not (payload.get("_cve_credentials_verified") is True or payload.get("provided_credentials_ok") is True)
    ):
        return {}
    credential = getattr(ctx, "credential", None)
    token = getattr(credential, "token", None)
    if not isinstance(token, str) or not token.strip():
        return {}
    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.GitLabLifecycleState) or not isinstance(state.http, HttpSessionPool):
        return {}
    if actions._gitlab_custom_auth_context(token) is not None:
        return {}

    # Match the same explicit selector used by the normal GitLab stage. A
    # missing selector must not expand the reader to the user's whole account.
    selectors = getattr(ctx.args, "project", None)
    if selectors is None:
        selectors = getattr(ctx.args, "project_filters", None)
    if isinstance(selectors, (list, tuple)) and selectors:
        selectors = actions._normalize_project_filters(list(selectors))
    else:
        selectors = []
    # The evaluator stores one value per condition ID. Do not fold values
    # across different project scopes in a single invocation.
    if len(selectors) != 1:
        selectors = []

    scheme = str(state.scheme or "").lower()
    if scheme not in {"http", "https"}:
        scheme = "https" if int(ctx.port) in {443, 8443} else "http"
    observations: dict[str, Any] = {}
    path_slugs = {
        "github": "gitlab.github_integration_configured",
        "jira": "gitlab.jira_integration_configured",
        "kubernetes": "gitlab.kubernetes_integration_configured",
    }
    with http_target_context(ctx.target, route_state=state, api_prefixes=("/api/v4", "/users/sign_in", "/-")):
        previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
        actions._activate_gitlab_transport(state)
        try:
            # GitLab's documented sign-in page renders the configured and
            # enabled OmniAuth provider choices. Query it anonymously and keep
            # only positively matched provider route IDs; a missing button is
            # not evidence that a provider is unconfigured.
            login_path = "/users/sign_in"
            login_url = build_http_target_url(
                state.host or str(ctx.host),
                state.port or int(ctx.port),
                login_path,
                default_scheme=scheme,
                override_bound_scheme=True,
            )
            try:
                login_response = state.http.request_once(
                    "GET",
                    login_url,
                    headers={"Accept": "text/html"},
                    timeout=max(0.05, float(getattr(ctx.args, "timeout", 5.0))),
                    response_size_cap=256 * 1024,
                )
                if (
                    not login_response.error
                    and login_response.status == 200
                    and not login_response.truncated
                    and not login_response.redirected
                    and login_response.final_url in {None, login_response.request_url}
                ):
                    html = login_response.text
                    if re.search(r"name=[\"']user\[login\][\"']", html, re.IGNORECASE) and re.search(
                        r"name=[\"']user\[password\][\"']", html, re.IGNORECASE
                    ):
                        base_path = urlsplit(login_response.request_url or login_url).path.rsplit("/users/sign_in", 1)[
                            0
                        ]
                        expected_origin = urlsplit(login_url)
                        for provider, condition in (
                            ("auth0", "gitlab.auth0_integration_configured"),
                            ("bitbucket", "gitlab.bitbucket_oauth_configured"),
                        ):
                            valid_route = False
                            for control_value in _signin_provider_controls(html):
                                resolved = urlsplit(urljoin(login_url, control_value))
                                if (
                                    resolved.scheme.casefold() == expected_origin.scheme.casefold()
                                    and resolved.netloc.casefold() == expected_origin.netloc.casefold()
                                    and resolved.path.rstrip("/") == f"{base_path}/users/auth/{provider}"
                                ):
                                    valid_route = True
                                    break
                            if valid_route:
                                observations.setdefault(
                                    condition,
                                    _observation(
                                        "gitlab",
                                        ctx,
                                        condition,
                                        True,
                                        f"anonymous GET /users/sign_in rendered {provider} OmniAuth route",
                                        "selected_gitlab_instance_signin",
                                    ),
                                )
            except (OSError, ValueError, TypeError):
                pass

            for selector in selectors:
                project_id = quote(selector, safe="")
                try:
                    path = f"/api/v4/projects/{project_id}/integrations"
                    url = build_http_target_url(
                        state.host or str(ctx.host),
                        state.port or int(ctx.port),
                        path,
                        default_scheme=scheme,
                        override_bound_scheme=True,
                    )
                    response = state.http.request_once(
                        "GET",
                        url,
                        headers=actions._gitlab_api_headers(token),
                        timeout=max(0.05, float(getattr(ctx.args, "timeout", 5.0))),
                        response_size_cap=128 * 1024,
                    )
                    if (
                        response.error
                        or response.status != 200
                        or response.truncated
                        or response.redirected
                        or response.final_url not in {None, response.request_url}
                    ):
                        rows = None
                    else:
                        try:
                            rows = response.json()
                        except (TypeError, ValueError, UnicodeError):
                            rows = None
                    for row in rows if isinstance(rows, list) else ():
                        if not isinstance(row, dict) or row.get("active") is not True:
                            continue
                        slug = row.get("slug")
                        if isinstance(slug, str) and slug.casefold() in path_slugs:
                            key = path_slugs[slug.casefold()]
                            observations.setdefault(
                                key,
                                _observation(
                                    "gitlab",
                                    ctx,
                                    key,
                                    True,
                                    "GET /api/v4/projects/:id/integrations",
                                    "selected_project",
                                ),
                            )

                    # These typed project fields establish only this selected
                    # project's repository/package feature state. They say
                    # nothing about another project or the whole instance.
                    path = f"/api/v4/projects/{project_id}"
                    url = build_http_target_url(
                        state.host or str(ctx.host),
                        state.port or int(ctx.port),
                        path,
                        default_scheme=scheme,
                        override_bound_scheme=True,
                    )
                    project_response = state.http.request_once(
                        "GET",
                        url,
                        headers=actions._gitlab_api_headers(token),
                        timeout=max(0.05, float(getattr(ctx.args, "timeout", 5.0))),
                        response_size_cap=128 * 1024,
                    )
                    if (
                        project_response.error
                        or project_response.status != 200
                        or project_response.truncated
                        or project_response.redirected
                        or project_response.final_url not in {None, project_response.request_url}
                    ):
                        continue
                    project = project_response.json()
                    if not isinstance(project, dict):
                        continue
                    package_access = project.get("package_registry_access_level")
                    if package_access is None and type(project.get("packages_enabled")) is bool:
                        packages_enabled = project["packages_enabled"]
                    elif isinstance(package_access, str) and package_access in {
                        "disabled",
                        "private",
                        "enabled",
                        "public",
                    }:
                        packages_enabled = package_access != "disabled"
                    else:
                        packages_enabled = None
                    if packages_enabled is False:
                        for key in ("gitlab.maven_registry_enabled", "gitlab.npm_registry_enabled"):
                            observations.setdefault(
                                key,
                                _observation(
                                    "gitlab",
                                    ctx,
                                    key,
                                    False,
                                    "GET /api/v4/projects/:id.package_registry_access_level",
                                    "selected_project",
                                ),
                            )
                    repository_access = project.get("repository_access_level")
                    if isinstance(repository_access, str) and repository_access in {"disabled", "private", "enabled"}:
                        key = "gitlab.repository_download_feature_available"
                        observations.setdefault(
                            key,
                            _observation(
                                "gitlab",
                                ctx,
                                key,
                                repository_access != "disabled",
                                "GET /api/v4/projects/:id.repository_access_level",
                                "selected_project",
                            ),
                        )

                    namespace = project.get("namespace")
                    namespace_path = namespace.get("full_path") if isinstance(namespace, dict) else None
                    if (
                        project.get("visibility") == "public"
                        and isinstance(namespace_path, str)
                        and len([part for part in namespace_path.split("/") if part]) >= 5
                    ):
                        issues_path = f"/api/v4/projects/{project_id}/issues?state=all&per_page=100&page=1"
                        issues_url = build_http_target_url(
                            state.host or str(ctx.host),
                            state.port or int(ctx.port),
                            issues_path,
                            default_scheme=scheme,
                            override_bound_scheme=True,
                        )
                        issues_response = state.http.request_once(
                            "GET",
                            issues_url,
                            headers=actions._gitlab_api_headers(token),
                            timeout=max(0.05, float(getattr(ctx.args, "timeout", 5.0))),
                            response_size_cap=512 * 1024,
                        )
                        if (
                            not issues_response.error
                            and issues_response.status == 200
                            and not issues_response.truncated
                            and not issues_response.redirected
                            and issues_response.final_url in {None, issues_response.request_url}
                        ):
                            issues = issues_response.json()
                            upload_ref = None
                            if isinstance(issues, list):
                                for issue in issues:
                                    description = issue.get("description") if isinstance(issue, dict) else None
                                    if not isinstance(description, str):
                                        continue
                                    match = re.search(r"/uploads/([0-9a-fA-F]{32})/([^\s\]\[()<>\"']+)", description)
                                    if (
                                        match
                                        and "/" not in match.group(2)
                                        and "?" not in match.group(2)
                                        and "#" not in match.group(2)
                                    ):
                                        filename = match.group(2).rstrip(".,;")
                                        if filename:
                                            upload_ref = (match.group(1), filename)
                                            break
                            project_id_value = project.get("id")
                            if upload_ref and isinstance(project_id_value, int) and project_id_value > 0:
                                secret, filename = upload_ref
                                version = str(payload.get("version") or "").strip().lstrip("v")
                                path_with_namespace = project.get("path_with_namespace")
                                canonical_path = (
                                    f"/-/project/{project_id_value}/uploads/{secret}/{quote(filename, safe='')}"
                                )
                                # GitLab 16.0.0 (the sole affected release for
                                # CVE-2023-2825) uses the longstanding project
                                # path route; the ID-based rendered URL was
                                # introduced later. Keep the path tied to the
                                # API's exact selected project.
                                legacy_path = None
                                if isinstance(path_with_namespace, str) and path_with_namespace.strip():
                                    parts = path_with_namespace.strip("/").split("/")
                                    if all(part not in {"", ".", ".."} for part in parts):
                                        legacy_path = (
                                            f"/{quote(path_with_namespace.strip('/'), safe='/')}/uploads/"
                                            f"{secret}/{quote(filename, safe='')}"
                                        )
                                candidate_paths = (
                                    [legacy_path] if version == "16.0.0" and legacy_path else [canonical_path]
                                )
                                if version != "16.0.0" and legacy_path:
                                    candidate_paths.append(legacy_path)
                                for upload_path in candidate_paths:
                                    upload_url = build_http_target_url(
                                        state.host or str(ctx.host),
                                        state.port or int(ctx.port),
                                        upload_path,
                                        default_scheme=scheme,
                                        override_bound_scheme=True,
                                    )
                                    upload_response = state.http.request_once(
                                        "HEAD",
                                        upload_url,
                                        headers={"Accept": "*/*"},
                                        timeout=max(0.05, float(getattr(ctx.args, "timeout", 5.0))),
                                        response_size_cap=1024,
                                    )
                                    if (
                                        upload_response.status == 404
                                        and not upload_response.error
                                        and not upload_response.redirected
                                    ):
                                        continue
                                    if (
                                        not upload_response.error
                                        and upload_response.status == 200
                                        and not upload_response.truncated
                                        and not upload_response.redirected
                                        and upload_response.final_url in {None, upload_response.request_url}
                                        and _upload_head_proves_file(upload_response, filename)
                                    ):
                                        break
                                    upload_ref = None
                                    break
                                if (
                                    upload_ref
                                    and upload_response.status == 200
                                    and _upload_head_proves_file(upload_response, filename)
                                ):
                                    key = "gitlab.public_nested_attachment_present"
                                    observations.setdefault(
                                        key,
                                        _observation(
                                            "gitlab",
                                            ctx,
                                            key,
                                            True,
                                            "anonymous HEAD project upload returned typed file metadata",
                                            "selected_public_project_nested_five_groups",
                                        ),
                                    )
                except (OSError, ValueError, TypeError):
                    continue
        finally:
            if previous is None:
                try:
                    del actions._THREAD_LOCAL_HTTP.state
                except AttributeError:
                    pass
            else:
                actions._THREAD_LOCAL_HTTP.state = previous
    return {"cve_condition_observations": observations} if observations else {}


def collect_nexus_additional_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read active Nexus realms, retaining only the CVE-specific typed result."""
    from .http_headers import http_auth_header_context
    from .modules.registry import actions

    payload = record.to_dict()
    credential = getattr(ctx, "credential", None)
    username = getattr(credential, "username", None)
    password = getattr(credential, "password", None)
    token = getattr(credential, "token", None)
    explicit = any(value is not None for value in (username, password, token))
    verified = payload.get("_cve_credentials_verified") is True or payload.get("provided_credentials_ok") is True
    anonymous = payload.get("auth_required") is False and not explicit
    if (
        payload.get("is_nexus") is not True
        or payload.get("is_registry") is not True
        or str(payload.get("host") or "").casefold() != str(ctx.host).casefold()
        or int(payload.get("port") or 0) != int(ctx.port)
        or not bool(getattr(ctx.args, "enum_cve", False))
        or not ((verified and explicit) or anonymous)
    ):
        return {}
    headers = actions._auth_headers(username, password, token)
    if http_auth_header_context(headers).custom_header_names:
        return {}
    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, actions.RegistryLifecycleState) or not isinstance(state.http, HttpSessionPool):
        return {}
    pool = state.http
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    actions._activate_registry_transport(state)
    realms_response = None
    try:
        with http_target_context(ctx.target, route_state=state, api_prefixes=("/service/rest", "/v2", "/jwt/auth")):
            scheme = state.scheme or ("https" if int(ctx.port) in {443, 5001} else "http")
            timeout = max(0.05, float(getattr(ctx.args, "timeout", 5.0)))

            def get(path: str, cap: int) -> Any:
                url = build_http_target_url(
                    state.host or str(ctx.host),
                    state.port or int(ctx.port),
                    path,
                    default_scheme=scheme,
                    override_bound_scheme=True,
                )
                return pool.request_once("GET", url, headers=headers, timeout=timeout, response_size_cap=cap)

            realms_response = get("/service/rest/v1/security/realms/active", 64 * 1024)
    finally:
        if previous is None:
            try:
                del actions._THREAD_LOCAL_HTTP.state
            except AttributeError:
                pass
        else:
            actions._THREAD_LOCAL_HTTP.state = previous
    observations: dict[str, Any] = {}
    if (
        realms_response is not None
        and not realms_response.error
        and realms_response.status == 200
        and not realms_response.truncated
        and not realms_response.redirected
        and realms_response.final_url in {None, realms_response.request_url}
    ):
        try:
            realms = realms_response.json()
        except (TypeError, ValueError, UnicodeError):
            realms = None
        if isinstance(realms, list) and all(isinstance(realm, str) and realm for realm in realms):
            enabled = any(realm in {"NuGetApiKey", "DockerToken", "NpmToken"} for realm in realms)
            key = "nexus.format_api_key_realm_enabled"
            observations[key] = _observation(
                "nexus",
                ctx,
                key,
                enabled,
                "GET /service/rest/v1/security/realms/active",
                "selected_nexus_instance_active_realms",
            )

    return {"cve_condition_observations": observations} if observations else {}
