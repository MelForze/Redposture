"""Read-only KSC policy sections and task settings, with owned cursor cleanup."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any, TypeGuard

from ..discovery_spool import SpoolingRecords
from ..inventory_discovery import new_collector, read_source
from .common import record_auth_required
from .ksc import _void_success

_PREFIX = "/api/v1.0/"


def _params(value: Any) -> Mapping[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    if value.get("type") == "params":
        content = value.get("value")
        return content if isinstance(content, Mapping) else {} if content is None else None
    return value


def _handle(value: Any) -> TypeGuard[str]:
    return isinstance(value, str) and 0 < len(value) <= 16384 and all(0x21 <= ord(char) <= 0x7E for char in value)


class _Reader:
    def __init__(
        self, base: str, pool: Any, row: dict[str, Any], token: str | None, seconds: float, scan: bool
    ) -> None:
        self.base, self.pool, self.row, self.scan = base, pool, row, scan
        self.headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if token:
            self.headers["X-KSC-Session"] = token
        self.collector = new_collector("ksc", base, row, seconds)
        self.active_source: str | None = None
        self.seen = sqlite3.connect("")
        try:
            self.seen.execute("CREATE TABLE ids (scope TEXT, value TEXT, PRIMARY KEY(scope,value)) WITHOUT ROWID")
        except sqlite3.Error:
            self.seen.close()
            raise

    def unique(self, scope: str, value: str) -> bool:
        try:
            self.seen.execute("INSERT INTO ids VALUES (?,?)", (scope, value))
        except sqlite3.IntegrityError:
            self.collector.partial(scope, "repeated_object")
            source = {"policy": "policies", "policy_section": "policy_sections", "task": "tasks"}[scope]
            if self.collector.source_manifest is not None:
                self.collector.source_manifest.finish("ksc." + source, complete=False)
            return False
        return True

    def rpc(self, method: str, params: dict[str, Any], source: str, *, location: str | None = None) -> Any:
        self.active_source = source
        return read_source(
            self.collector,
            self.pool,
            self.base,
            _PREFIX + method,
            source_class=source,
            headers=self.headers,
            timeout=float(self.collector.ctx.args.discover_time),
            method="POST",
            body=json.dumps(params, separators=(",", ":")).encode(),
            scan=False,
            validate=lambda doc: isinstance(doc, Mapping) and "PxgError" not in doc,
            source_locator=location or _PREFIX + method,
        )

    def invalid(self, source: str) -> None:
        self.collector.partial(source, "invalid_source_schema")
        if self.collector.source_manifest is not None:
            self.collector.source_manifest.finish("ksc." + source, complete=False)

    def scan_value(self, source: str, location: str, value: Any) -> None:
        if self.scan and not self.collector.add(location, value, charge=False):
            self.invalid(source)

    def release(self, method: str, params: dict[str, Any], source: str) -> None:
        try:
            response = self.pool.request_once(
                "POST",
                self.base + _PREFIX + method,
                headers=self.headers,
                body=json.dumps(params, separators=(",", ":")).encode(),
                response_size_cap=65536,
            )
            valid = _void_success(response)
        except (OSError, TimeoutError, RuntimeError):
            valid = False
        if not valid:
            self.collector.partial(source, "cursor_cleanup_unconfirmed")

    def names(self, handle: str, product: str, version: str) -> Sequence[Any] | None:
        doc = self.rpc(
            "SsContents.SS_GetNames",
            {"wstrID": handle, "wstrProduct": product, "wstrVersion": version},
            "policy_sections",
        )
        values = doc.get("PxgRetVal") if isinstance(doc, Mapping) else None
        if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
            if doc is not None:
                self.invalid("policy_sections")
            return None
        return values

    def policy(self, policy: int) -> None:
        doc = self.rpc(
            "Policy.GetPolicyContents",
            {"nPolicy": policy, "nRevisionId": 0, "nLifeTime": 0, "bUseApplyAsync": False},
            "policy_sections",
        )
        handle = doc.get("PxgRetVal") if isinstance(doc, Mapping) else None
        if not _handle(handle):
            if doc is not None:
                self.invalid("policy_sections")
            return
        try:
            for product in self.names(handle, "", "") or ():
                if not isinstance(product, str) or not product or len(product) > 31:
                    self.invalid("policy_sections")
                    return
                for version in self.names(handle, product, "") or ():
                    if not isinstance(version, str) or not version or len(version) > 31:
                        self.invalid("policy_sections")
                        return
                    for section in self.names(handle, product, version) or ():
                        if not isinstance(section, str) or not section or len(section) > 128:
                            self.invalid("policy_sections")
                            return
                        if not self.unique("policy_section", json.dumps([policy, product, version, section])):
                            return
                        location = f"{_PREFIX}SsContents.Ss_Read#policy={policy}/product={product}/version={version}/section={section}"
                        data = self.rpc(
                            "SsContents.Ss_Read",
                            {"wstrID": handle, "wstrProduct": product, "wstrVersion": version, "wstrSection": section},
                            "policy_sections",
                            location=location,
                        )
                        values = _params(data.get("PxgRetVal")) if isinstance(data, Mapping) else None
                        if values is not None:
                            self.scan_value("policy_sections", location, values)
                        elif data is not None:
                            self.invalid("policy_sections")
        finally:
            self.release("SsContents.Ss_Release", {"wstrID": handle}, "policy_sections")

    def policies(self, objects: SpoolingRecords | None) -> None:
        doc = self.rpc("Policy.GetPoliciesForGroup", {"nGroupId": -1}, "policies")
        values = doc.get("PxgRetVal") if isinstance(doc, Mapping) else None
        if not isinstance(values, Sequence) or isinstance(values, (str, bytes)):
            if doc is not None:
                self.invalid("policies")
            return
        self.row["inventory"]["policy_count"] = 0
        for value in values:
            data = _params(value)
            policy = data.get("KLPOL_ID") if data is not None else None
            if type(policy) is not int or policy < 0:
                self.invalid("policies")
                return
            assert data is not None
            if not self.unique("policy", str(policy)):
                return
            self.row["inventory"]["policy_count"] += 1
            if objects is not None:
                objects.append({"id": policy, "name": data.get("KLPOL_DN"), "type": "policy"})
            if self.scan:
                self.policy(policy)
        if "X-KSC-Session" not in self.headers:
            record_auth_required(self.row, False, source="POST /api/v1.0/Policy.GetPoliciesForGroup")

    def tasks(self, objects: SpoolingRecords | None) -> None:
        doc = self.rpc(
            "Tasks.ResetTasksIterator",
            {
                "nGroupId": 0,
                "bGroupIdSignificant": False,
                "strProductName": None,
                "strVersion": None,
                "strComponentName": None,
                "strInstanceId": None,
                "strTaskName": None,
                "bIncludeSupergroups": True,
            },
            "tasks",
        )
        handle = doc.get("strTaskIteratorId") if isinstance(doc, Mapping) else None
        if not _handle(handle):
            if doc is not None:
                self.invalid("tasks")
            return
        self.row["inventory"]["task_count"] = 0
        try:
            while self.collector.allowed():
                doc = self.rpc("Tasks.GetNextTask", {"strTaskIteratorId": handle}, "tasks")
                if not isinstance(doc, Mapping) or "pTaskData" not in doc:
                    if doc is not None:
                        self.invalid("tasks")
                    return
                data = _params(doc["pTaskData"])
                if doc["pTaskData"] is None or data == {}:
                    if "X-KSC-Session" not in self.headers:
                        record_auth_required(self.row, False, source="POST /api/v1.0/Tasks.GetNextTask")
                    return
                task = data.get("TASK_UNIQUE_ID") if data is not None else None
                if not isinstance(task, str) or not task or len(task) > 50:
                    self.invalid("tasks")
                    return
                if not self.unique("task", task):
                    return
                self.row["inventory"]["task_count"] += 1
                info = _params(data.get("TASK_INFO_PARAMS")) if data is not None else None
                if objects is not None:
                    objects.append(
                        {"id": task, "name": info.get("DisplayName") if info is not None else None, "type": "task"}
                    )
                if self.scan:
                    # GetNextTask returns the task settings container already.
                    # TASK_UNIQUE_ID can be a GUID; it is not the numeric task
                    # ID required by the separate GetTaskData(strTask) method.
                    location = _PREFIX + "Tasks.GetNextTask#task=" + task
                    self.scan_value("tasks", location, data)
        finally:
            self.release("Tasks.ReleaseTasksIterator", {"strTaskIteratorId": handle}, "tasks")


def inspect_content(
    base: str,
    pool: Any,
    row: dict[str, Any],
    *,
    token: str | None,
    discover: bool,
    discover_time: float,
    show_inventory: bool,
) -> None:
    try:
        reader = _Reader(base, pool, row, token, discover_time, discover)
    except sqlite3.Error:
        collector = new_collector("ksc", base, row, discover_time)
        collector.partial("configuration", "source_storage_failure")
        if discover:
            row["content_discovery"] = collector.result()
        if show_inventory:
            row["object_inventory"] = {"status": "partial", "partial_reasons": collector.partial_reasons}
        return
    if show_inventory:
        row["objects"] = {"policies": SpoolingRecords(), "tasks": SpoolingRecords()}
    try:
        reader.policies(row.get("objects", {}).get("policies"))
        reader.tasks(row.get("objects", {}).get("tasks"))
    except (OSError, TimeoutError, RuntimeError, sqlite3.Error) as error:
        reader.collector.partial(
            "configuration", "source_storage_failure" if isinstance(error, sqlite3.Error) else "source_unavailable"
        )
        if reader.active_source is not None and reader.collector.source_manifest is not None:
            reader.collector.source_manifest.finish("ksc." + reader.active_source, complete=False)
    finally:
        reader.seen.close()
        summary = reader.collector.result()
        for source in summary.get("sources", []):
            name = source["id"].removeprefix("ksc.")
            row["sources"][name] = (
                "allowed" if source["read"] and source["complete"] else "denied" if source["denied"] else "unknown"
            )
        if "X-KSC-Session" not in reader.headers:
            for source in summary.get("sources", []):
                if source["denied"]:
                    record_auth_required(row, True, source="anonymous configuration API: " + source["id"])
                    break
        if discover:
            row["content_discovery"] = summary
        if show_inventory:
            row["object_inventory"] = {
                key: summary[key] for key in ("status", "sources", "partial_reasons") if key in summary
            }
