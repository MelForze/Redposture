"""Additional bounded, read-only CVE facts for platform services.

The adapters in this module intentionally stay separate from the primary CVE
collectors so module-specific lifecycle readers can be wired independently.
They emit only typed facts tied to the selected endpoint and product scope.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlsplit


def _bounded_budget(args: Any) -> Any:
    """Use the caller's tighter discovery limits with a 20 second ceiling."""
    from .modules.token_api import ReadBudget

    now = time.monotonic()
    budget = ReadBudget(args, started_at=now)
    budget.deadline = min(budget.deadline, now + min(float(getattr(args, "timeout", 5) or 5), 20.0))
    budget.remaining = min(budget.remaining, 16 * 1024)
    return budget


def collect_nomad_additional_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Use ACL-off config only when the selected agent reports itself leader.

    `/v1/agent/self` may report a server follower whose requests are forwarded
    to a leader with different settings. Require typed server/leader/raft
    status together with explicit local server and ACL settings. ACL enabled
    alone does not show a job-bound policy lookup.
    """
    from .clients.http_api import http_target_context, infer_http_base_path
    from .http_headers import http_auth_header_context
    from .modules.nomad import actions

    payload = record.to_dict()
    if (
        not bool(getattr(getattr(ctx, "args", None), "enum_cve", False))
        or payload.get("is_nomad") is not True
        or payload.get("detection_status") != "confirmed"
        or payload.get("host") != str(ctx.host)
        or type(payload.get("port")) is not int
        or payload.get("port") != int(ctx.port)
        or payload.get("anonymous_access") is not True
        or getattr(getattr(ctx, "credential", None), "source", "anonymous") != "anonymous"
    ):
        return {}
    state = getattr(ctx, "lifecycle_state", None)
    if getattr(state, "http", None) is None or http_auth_header_context().custom_header_names:
        return {}
    endpoint = payload.get("api_endpoint")
    target = getattr(ctx, "target", None)
    target_path = str(getattr(target, "path", "") or "")
    expected_base_path = infer_http_base_path(target_path, api_prefixes=("/v1",))
    try:
        parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
        endpoint_port = parsed.port if parsed else None
        endpoint_port = endpoint_port or (443 if parsed and parsed.scheme == "https" else 80)
    except ValueError:
        return {}
    if (
        parsed is None
        or parsed.scheme not in {"http", "https"}
        or parsed.hostname is None
        or parsed.hostname.casefold() != str(ctx.host).casefold()
        or endpoint_port != int(ctx.port)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path.rstrip("/") != expected_base_path.rstrip("/")
        or parsed.query
        or parsed.fragment
    ):
        return {}
    budget = _bounded_budget(ctx.args)
    try:
        with http_target_context(ctx.target, route_state=state, api_prefixes=("/v1",)):
            response = actions._get(ctx, endpoint.rstrip("/"), "/v1/agent/self", budget=budget)
        if (
            not budget.consume(response)
            or response.status != 200
            or response.error
            or response.truncated
            or response.redirected
        ):
            return {}
        data = response.json()
    except (OSError, ValueError, TypeError, TimeoutError):
        return {}
    config = data.get("config") if isinstance(data, dict) else None
    server = config.get("Server") if isinstance(config, dict) else None
    acl = config.get("ACL") if isinstance(config, dict) else None
    stats = data.get("stats") if isinstance(data, dict) else None
    nomad_stats = stats.get("nomad") if isinstance(stats, dict) else None
    raft_stats = stats.get("raft") if isinstance(stats, dict) else None
    if not isinstance(server, dict) or server.get("Enabled") is not True:
        return {}
    if not isinstance(acl, dict) or acl.get("Enabled") is not False:
        return {}
    if (
        not isinstance(nomad_stats, dict)
        or nomad_stats.get("server") != "true"
        or nomad_stats.get("leader") != "true"
        or not isinstance(raft_stats, dict)
        or raft_stats.get("state") != "Leader"
    ):
        return {}
    return {
        "cve_condition_observations": {
            "nomad.acl_policy_lookup_in_use": {
                "value": False,
                "source": "GET /v1/agent/self leader stats plus config.Server.Enabled=true and config.ACL.Enabled=false",
                "module": "nomad",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "selected_nomad_leader_agent_configuration",
            }
        }
    }


def collect_yarn_additional_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Read only the named effective scheduler store property from Hadoop ConfServlet."""
    from .clients.http_api import http_target_context, infer_http_base_path
    from .http_headers import http_auth_header_context
    from .modules.yarn import actions

    payload = record.to_dict()
    credential = getattr(ctx, "credential", None)
    endpoint = payload.get("api_endpoint")
    target = getattr(ctx, "target", None)
    target_path = str(getattr(target, "path", "") or "")
    expected_base_path = infer_http_base_path(target_path, api_prefixes=("/ws/v1/cluster", "/conf"))
    try:
        parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
        endpoint_port = parsed.port if parsed else None
        endpoint_port = endpoint_port or (443 if parsed and parsed.scheme == "https" else 80)
    except ValueError:
        return {}
    if (
        not bool(getattr(getattr(ctx, "args", None), "enum_cve", False))
        or payload.get("is_yarn") is not True
        or payload.get("detection_status") != "confirmed"
        or payload.get("host") != str(ctx.host)
        or type(payload.get("port")) is not int
        or payload.get("port") != int(ctx.port)
        # `anonymous_access` is the public discovery field produced by the
        # YARN actions module. `anonymous_apps_access` is an internal alias
        # emitted by some versions, but must not be required here.
        or payload.get("anonymous_access") is not True
        or getattr(credential, "source", "anonymous") != "anonymous"
        or parsed is None
        or parsed.scheme not in {"http", "https"}
        or parsed.hostname is None
        or parsed.hostname.casefold() != str(ctx.host).casefold()
        or endpoint_port != int(ctx.port)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path.rstrip("/") != expected_base_path.rstrip("/")
        or parsed.query
        or parsed.fragment
    ):
        return {}

    state = getattr(ctx, "lifecycle_state", None)
    pool = getattr(state, "http", None)
    if pool is None or http_auth_header_context().custom_header_names:
        return {}

    budget = _bounded_budget(ctx.args)
    path = "/conf?name=yarn.scheduler.configuration.store.class"
    try:
        with http_target_context(ctx.target, route_state=state, api_prefixes=("/conf",)):
            response = actions._get(ctx, endpoint.rstrip("/"), path, budget=budget)
        complete = budget.consume(response)
        if not complete or response.status != 200 or response.error or response.truncated or response.redirected:
            return {}
        data = response.json()
    except (OSError, ValueError, TypeError, TimeoutError):
        return {}

    rows = data.get("properties") if isinstance(data, dict) else None
    if not isinstance(rows, list) or len(rows) != 1:
        return {}
    row = rows[0]
    key = "yarn.scheduler.configuration.store.class"
    if not isinstance(row, dict) or row.get("key") != key or not isinstance(row.get("value"), str):
        return {}
    value = row["value"].strip()
    if not value or len(value) > 512 or any(ord(char) < 32 for char in value):
        return {}
    zk_store = "org.apache.hadoop.yarn.server.resourcemanager.scheduler.capacity.conf.ZKConfigurationStore"
    known_other_stores = {
        "file",
        "memory",
        "leveldb",
        "org.apache.hadoop.yarn.server.resourcemanager.scheduler.capacity.conf.FileConfigurationStore",
        "org.apache.hadoop.yarn.server.resourcemanager.scheduler.capacity.conf.MemoryConfigurationStore",
        "org.apache.hadoop.yarn.server.resourcemanager.scheduler.capacity.conf.LeveldbConfigurationStore",
    }
    observed = True if value in {"zk", zk_store} else False if value in known_other_stores else None
    if observed is None:
        return {}
    return {
        "cve_condition_observations": {
            "yarn.zk_configuration_store_used": {
                "value": observed,
                "source": "GET /conf?name=yarn.scheduler.configuration.store.class (anonymous, exact property)",
                "module": "yarn",
                "host": str(ctx.host),
                "port": int(ctx.port),
                "scope": "selected_yarn_resource_manager",
            }
        }
    }


__all__ = [
    "collect_nomad_additional_cves",
    "collect_yarn_additional_cves",
]
