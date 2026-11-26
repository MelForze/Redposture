"""Read-only getCmdLineOpts discovery uses returned values and selected access."""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from pymongo.errors import OperationFailure

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.mongodb import MongoAuditClient, MongoAuthError
from redposture_core.modules.mongodb import actions
from redposture_core.modules.mongodb.server_options import scan_server_options
from redposture_core.stage_runtime import _record_noise_text
from redposture_core.storage_discovery import DiscoveryCollector


def collector():
    return DiscoveryCollector(
        "mongodb", SimpleNamespace(args=SimpleNamespace(discover_time=30)), {"status": "open_no_auth"}
    )


def test_returned_server_options_are_scanned_without_mask_or_second_identity():
    calls = []

    class Client:
        def run_command(self, database, command):
            calls.append((database, command))
            return {
                "ok": 1,
                "argv": ["mongod", "--servicePassword=returned-argv!42"],
                "parsed": {"servicePassword": "returned-option!42", "maskedPassword": "******"},
            }

    result = collector()
    scan_server_options(result, Client())
    report = result.result()
    assert calls == [("admin", {"getCmdLineOpts": 1})]
    assert {str(row["value"]) for row in report["findings"]} == {"returned-argv!42", "returned-option!42"}
    assert report["findings"][0]["locations"][0]["object"] == "admin.getCmdLineOpts"
    source = next(row for row in report["sources"] if row["id"] == "mongodb.returned_server_options")
    assert source["requested"] == source["read"] == 1 and source["complete"]


def test_denied_server_options_never_scan_error_text():
    class Client:
        def run_command(self, database, command):
            raise OperationFailure("password=denial-body!42", code=13)

    result = collector()
    scan_server_options(result, Client())
    report = result.result()
    assert not report["findings"]
    assert report["status"] == "unavailable"
    assert report["sources"][0]["denied"] == 1


def test_malformed_response_cannot_claim_complete_options_read():
    class Client:
        def run_command(self, database, command):
            return {"ok": 0, "argv": [], "parsed": {"servicePassword": "untrusted-response!42"}}

    result = collector()
    scan_server_options(result, Client())
    report = result.result()
    assert not report["findings"]
    assert report["sources"][0]["complete"] is False


def test_separate_argv_option_value_is_scanned_with_option_name():
    class Client:
        def run_command(self, database, command):
            return {"ok": 1, "parsed": {}, "argv": ["mongod", "--servicePassword", "separate-argv!42"]}

    result = collector()
    scan_server_options(result, Client())
    assert {str(row["value"]) for row in result.result()["findings"]} == {"separate-argv!42"}


def test_expired_budget_does_not_start_server_options_command():
    class Client:
        def run_command(self, *_args):
            pytest.fail("command after discover deadline")

    result = collector()
    result.deadline = time.monotonic() - 1
    assert scan_server_options(result, Client()) is None
    assert result.result()["status"] == "partial"


@pytest.mark.parametrize("code,denied", [(13, True), (18, True), (50, False), (12345, False)])
def test_server_error_code_owns_denial_instead_of_message_footer(code, denied):
    class Client:
        def run_command(self, *_args):
            raise OperationFailure("operation stopped; footer says not authorized", code=code)

    result = collector()
    scan_server_options(result, Client())
    report = result.result()
    assert bool(report["sources"][0]["denied"]) is denied
    assert report["status"] == ("unavailable" if denied else "partial")


@pytest.mark.parametrize("kind", [TimeoutError, ConnectionError, RuntimeError, MongoAuthError])
def test_untyped_error_text_is_not_an_authorization_proof(kind):
    class Client:
        def run_command(self, *_args):
            raise kind("unavailable operation; not authorized appears in footer")

    result = collector()
    scan_server_options(result, Client())
    report = result.result()
    denied = kind is MongoAuthError
    assert bool(report["sources"][0]["denied"]) is denied
    assert report["status"] == ("unavailable" if denied else "partial")
    assert ("access_denied" in " ".join(report["partial_reasons"])) is denied


@pytest.mark.parametrize("debug", [False, True])
def test_full_options_error_is_saved_in_actual_data_record_without_scanning_it(debug):
    detail = "options error " + "full-diagnostic-" * 40 + "FULL-CAUSE-END\x1b[31m"

    class Database:
        def command(self, command):
            assert command == {"getCmdLineOpts": 1}
            raise OperationFailure(detail, code=12345)

    class Raw:
        def __getitem__(self, name):
            assert name == "admin"
            return Database()

    logs = []
    result = collector()
    result.ctx.args.debug = debug
    result.ctx.debug_emit = logs.append
    data = actions._collect_mongodb_data(
        MongoAuditClient(Raw()),
        database_names=[],
        selected_database=None,
        collection_targets=[],
        collection_targets_by_database={},
        show_databases=False,
        show_collections=False,
        show_indexes=False,
        dump_documents=False,
        dump_limit=None,
        query_filter=None,
        projection=None,
        discovery_collector=result,
    )
    assert data["server_options_error_detail"] == detail
    assert data["content_discovery"]["status"] == "partial"
    assert not data["content_discovery"]["findings"]
    public = AuditRecord.from_mapping(
        {"host": "qa", "port": 27017, "status": "open_no_auth", **data}, module="mongodb", service="mongodb"
    ).to_dict()
    encoded = actions._format_record(public, "json")
    assert "FULL-CAUSE-END" in encoded and "\x1b" not in encoded
    assert "FULL-CAUSE-END" not in _record_noise_text(public)
    assert ("FULL-CAUSE-END" in "\n".join(logs)) is debug
    assert "\x1b" not in "\n".join(logs)
