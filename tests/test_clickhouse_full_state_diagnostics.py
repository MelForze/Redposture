"""Persist full SQL/transport reasons while keeping compact presentation helpers."""

import json

import pytest

from redposture_core.modules.clickhouse import actions


@pytest.mark.parametrize("kind", ["RuntimeError", "NetworkError", "SocketTimeoutError", "TimeoutError"])
def test_query_error_keeps_complete_exception_for_json(kind):
    message = "controlled failure " + "x" * 400 + "-full-tail"
    error_class = TimeoutError if kind == "TimeoutError" else type(kind, (RuntimeError,), {})

    class Client:
        def execute(self, *_args, **_kwargs):
            raise error_class(message)

    rows, error = actions._query_rows(actions._ChSession("native", Client(), "qa", "fixture", "default"), "SELECT 1")
    assert rows is None and message in error
    result = json.loads(
        actions._format_record({"host": "qa.invalid", "port": 9000, "status": "fail", "error": error}, "json")
    )
    assert result["error"] == error and message in result["error"]
    assert "\x1b" not in actions._format_record(result, "txt")
