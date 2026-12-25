"""Opt-in offline response-to-report contracts for the generic audit runner."""

from __future__ import annotations

import gzip
import json
import os
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline response-to-report checks", allow_module_level=True)

from redposture_core.audit_models import AuditRecord, CapabilitySet  # noqa: E402
from redposture_core.clients.http_api import HttpResponse, decode_http_content  # noqa: E402
from redposture_core.stage_runtime import (  # noqa: E402
    AuditCommandPlan,
    AuditCommandResult,
    AuditCommandRunner,
    AuditHookContext,
    ModuleAuditSpec,
    command_result_exit_code,
)

_HOST = "qa.invalid"
_PORT = 8088
_NOTE = "neutral status π 東京 😀 with spacing"


def _record_body(host: str, *, marker: bool | int = True) -> bytes:
    return json.dumps(
        {
            "host": host,
            "port": _PORT,
            "service": "fixture",
            "status": "open_no_auth",
            "is_fixture": marker,
            "note": _NOTE,
            "measurements": {"items": [0, 3, None, True, False]},
            "timestamp": "2026-01-02T03:04:05Z",
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _response(body: bytes, *, compressed: bool) -> HttpResponse:
    if compressed:
        body = gzip.compress(
            json.dumps(json.loads(body), ensure_ascii=True, indent=2).encode("utf-8"),
            mtime=0,
        )
        headers = {"Content-Type": "application/json; charset=utf-8", "Content-Encoding": " GZIP "}
    else:
        headers = {"Content-Type": "application/json; charset=utf-8"}
    return HttpResponse(
        status=200,
        body=body,
        headers=headers,
        request_url=f"http://{_HOST}:{_PORT}/synthetic",
        final_url=f"http://{_HOST}:{_PORT}/synthetic",
    )


def _spec(responses: dict[str, HttpResponse]) -> ModuleAuditSpec:
    def detect(ctx: AuditHookContext) -> AuditRecord:
        response = decode_http_content(responses[ctx.host], max_bytes=8 * 1024)
        if response.error or response.truncated:
            raise OSError(response.error or "synthetic response was truncated")
        return AuditRecord.from_mapping(response.json(), module="fixture", service="fixture")

    def render(record: AuditRecord) -> list[str]:
        note = record.extra.get("note", "unknown")
        return [f"FIXTURE\t{record.host}\t{record.port}\t [*] Fixture ({record.status}) ({note})"]

    return ModuleAuditSpec(
        module="fixture",
        label="FIXTURE",
        default_port=_PORT,
        detect=detect,
        render=render,
        # Detection uses the runner's default strict `is_fixture is True` rule.
        deep_gate=lambda _record: (False, "synthetic report only"),
    )


def _run_report(tmp_path: Path, *, compressed: bool, output_format: str) -> tuple[list[str], str, AuditCommandResult]:
    response = _response(_record_body(_HOST), compressed=compressed)
    emitted: list[str] = []
    output = tmp_path / f"{'gzip' if compressed else 'plain'}.{output_format}"
    args = SimpleNamespace(debug=False, enum_cve=False, discover=False, no_color=True)
    result = AuditCommandRunner(args=args, spec=_spec({_HOST: response}), emit_line=emitted.append).run_plan(
        AuditCommandPlan(
            targets_by_port={_PORT: (_HOST,)},
            workers=1,
            output_format=output_format,
            output_path=str(output),
        )
    )
    return emitted, output.read_text(encoding="utf-8"), result


def _without_elapsed_time(record: dict[str, Any]) -> dict[str, Any]:
    return {
        **record,
        "stage_durations_ms": sorted(record["stage_durations_ms"]),
        "stages": [{key: value for key, value in stage.items() if key != "duration_ms"} for stage in record["stages"]],
    }


@pytest.mark.parametrize("output_format", ["json", "txt"])
def test_equivalent_http_wire_forms_persist_the_same_runner_report(tmp_path: Path, output_format: str) -> None:
    plain_lines, plain_saved, plain_result = _run_report(tmp_path, compressed=False, output_format=output_format)
    gzip_lines, gzip_saved, gzip_result = _run_report(tmp_path, compressed=True, output_format=output_format)

    assert plain_result.detected_count == gzip_result.detected_count == 1
    assert plain_saved.splitlines() == plain_lines
    assert gzip_saved.splitlines() == gzip_lines
    assert "\x1b" not in plain_saved and "\x1b" not in gzip_saved
    if output_format == "json":
        (record,) = map(json.loads, plain_lines)
        (compressed_record,) = map(json.loads, gzip_lines)
        assert _without_elapsed_time(record) == _without_elapsed_time(compressed_record)
        assert record["host"] == _HOST
        assert record["port"] == _PORT
        assert record["module"] == record["service"] == "fixture"
        assert record["status"] == "open_no_auth"
        assert record["is_fixture"] is True
        assert record["note"] == _NOTE
        assert record["measurements"] == {"items": [0, 3, None, True, False]}
        assert record["timestamp"] == "2026-01-02T03:04:05Z"
    else:
        assert plain_lines == gzip_lines == [f"FIXTURE\t{_HOST}\t{_PORT}\t [*] Fixture (open_no_auth) ({_NOTE})"]


@pytest.mark.parametrize(
    ("marker", "detected_count", "summary_status", "summary_reason"),
    [
        (True, 1, "partial", "partial_operational_failure"),
        (False, 0, "inconclusive", "operational_failures_before_detection"),
        (1, 0, "inconclusive", "operational_failures_before_detection"),
    ],
    ids=["confirmed", "negative", "non-boolean-marker"],
)
def test_decoded_response_failure_preserves_evidence_and_summary(
    tmp_path: Path, marker: bool | int, detected_count: int, summary_status: str, summary_reason: str
) -> None:
    complete = _response(_record_body(_HOST, marker=marker), compressed=False)
    interrupted_body = gzip.compress(_record_body("broken.invalid"), mtime=0)[:-2]
    interrupted = HttpResponse(
        status=200,
        body=interrupted_body,
        headers={"Content-Type": "application/json", "Content-Encoding": "gzip"},
    )
    emitted: list[str] = []
    output = tmp_path / "partial.json"
    args = SimpleNamespace(debug=False, enum_cve=False, discover=False, no_color=True)
    result = AuditCommandRunner(
        args=args,
        spec=_spec({_HOST: complete, "broken.invalid": interrupted}),
        emit_line=emitted.append,
    ).run_plan(
        AuditCommandPlan(
            targets_by_port={_PORT: (_HOST, "broken.invalid")},
            workers=1,
            output_format="json",
            output_path=str(output),
        )
    )

    saved = output.read_text(encoding="utf-8")
    records = [json.loads(line) for line in saved.splitlines()]
    summaries = [record for record in records if record.get("type") == "summary"]
    assert result.detected_count == detected_count
    assert result.inconclusive is (detected_count == 0)
    assert command_result_exit_code(result) == 1
    assert len(summaries) == 1
    assert summaries[0] == {
        "type": "summary",
        "module": "fixture",
        "service": "fixture",
        "status": summary_status,
        "requested_targets": 2,
        "processed_targets": 2,
        "record_count": 2,
        "detected_count": detected_count,
        "operational_failure_count": 1,
        "conclusive_negative_count": 1 - detected_count,
        "reason": summary_reason,
    }
    confirmed_records = [record for record in records if record.get("is_fixture") is True]
    assert [record["host"] for record in confirmed_records] == [_HOST] * detected_count
    assert "\x1b" not in saved
    assert [json.loads(line) for line in emitted] == records


def test_runner_reuse_after_abort_ignores_late_worker_from_previous_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old_started = threading.Event()
    release_old = threading.Event()
    old_finished = threading.Event()
    emitted: list[str] = []
    callbacks: list[dict[str, Any]] = []
    output = tmp_path / "reused.jsonl"

    def detect(ctx: AuditHookContext) -> AuditRecord:
        if ctx.host == "old-blocked.invalid":
            old_started.set()
            assert release_old.wait(timeout=5)
        elif ctx.host == "old-bad.invalid":
            assert old_started.wait(timeout=5)
            raise TypeError("controlled old-run failure")
        else:
            assert ctx.host == "new.invalid"
            release_old.set()
            assert old_finished.wait(timeout=5)
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module="fixture",
            service="fixture",
            status="open_no_auth",
            extra={"is_fixture": True},
        )

    args = SimpleNamespace(
        debug=False,
        enum_cve=False,
        discover=False,
        no_color=True,
        record_callback=lambda record: callbacks.append(record),
    )
    runner = AuditCommandRunner(
        args=args,
        spec=ModuleAuditSpec(
            module="fixture",
            label="FIXTURE",
            default_port=_PORT,
            detect=detect,
            deep_gate=lambda _record: (False, "synthetic lifecycle fixture"),
        ),
        emit_line=emitted.append,
    )

    execute_pipeline = runner._run_target_pipeline

    def tracked_pipeline(host: str, *args: Any, **kwargs: Any) -> Any:
        try:
            return execute_pipeline(host, *args, **kwargs)
        finally:
            if host == "old-blocked.invalid":
                old_finished.set()

    monkeypatch.setattr(runner, "_run_target_pipeline", tracked_pipeline)
    try:
        with pytest.raises(TypeError, match="controlled old-run failure"):
            runner.run_plan(
                AuditCommandPlan(
                    targets_by_port={_PORT: ("old-blocked.invalid", "old-bad.invalid")},
                    workers=2,
                    output_format="json",
                    output_path=str(output),
                )
            )
        assert emitted == []
        assert callbacks == []
        assert output.read_bytes() == b""
        assert not old_finished.is_set()

        result = runner.run_plan(
            AuditCommandPlan(
                targets_by_port={_PORT: ("new.invalid",)},
                workers=1,
                output_format="json",
                output_path=str(output),
            )
        )
    finally:
        release_old.set()
        if old_started.is_set():
            old_finished.wait(timeout=5)

    assert result.detected_count == 1
    assert result.record_count == 1
    assert result.status_counts == {"open_no_auth": 1}
    saved = output.read_text(encoding="utf-8")
    rows = [json.loads(line) for line in saved.splitlines()]
    assert [row["host"] for row in rows] == ["new.invalid"]
    assert rows == callbacks == result.records
    assert saved.splitlines() == emitted
    assert "\x1b" not in saved


@pytest.mark.parametrize("current", [[], None], ids=["empty", "null"])
def test_current_attempts_take_precedence_over_legacy_attempts(current: object) -> None:
    legacy = {"port": _PORT, "credentials": [{"source": "fixture", "ok": None}]}
    current_record = AuditRecord.from_mapping({**legacy, "credential_attempts": current})
    legacy_record = AuditRecord.from_mapping(legacy)

    assert current_record.credentials == ()
    assert "credential_attempts" not in current_record.to_dict()
    assert "credentials" not in current_record.to_dict()
    (attempt,) = legacy_record.credentials
    assert attempt.source == "fixture"
    assert attempt.ok is None


def test_record_extensions_cannot_replace_or_reintroduce_typed_fields() -> None:
    extra = {
        "status": "complete",
        "port": 99,
        "module": "stale",
        "credentials": [{"source": "stale"}],
        "credential_attempts": [{"source": "stale"}],
        "capabilities": {"read": True},
        "metadata": {"counts": [0, 1]},
    }
    record = AuditRecord(host=_HOST, port=_PORT, service="fixture", status="pending", extra=extra)
    encoded = json.loads(json.dumps(record.to_dict()))

    assert encoded == {
        "host": _HOST,
        "port": _PORT,
        "service": "fixture",
        "status": "pending",
        "auth_required": None,
        "metadata": {"counts": [0, 1]},
    }
    assert AuditRecord.from_mapping(encoded).to_dict() == encoded
    assert extra["status"] == "complete"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (80, 80),
        ("8443", 8443),
        (443.0, 443),
        (True, None),
        (False, None),
        (7000.9, None),
        (float("inf"), None),
        (-1, None),
        (65_536, None),
        ("0.5", None),
    ],
)
def test_record_and_nested_target_reject_invalid_port_without_rounding(raw: object, expected: int | None) -> None:
    record = AuditRecord.from_mapping({"port": raw, "target": {"host": _HOST, "port": raw}}, module="fixture")
    payload = record.to_dict()

    assert payload["port"] == (expected or 0)
    assert payload["target"]["port"] == expected
    assert ("port_missing_marker" in payload) is (expected is None)


def test_capability_values_use_strict_tri_state_and_keep_previous_error() -> None:
    values: dict[str, Any] = {"read": True, "write": False, "list": None, "check": "false", "count": 1}
    previous_error = "fixture operation incomplete"
    direct = CapabilitySet(values, error=previous_error)
    result = AuditRecord.from_mapping({"port": _PORT, "capabilities": {**values, "error": previous_error}})
    encoded = json.loads(json.dumps(result.to_dict()))

    assert direct.values == {"read": True, "write": False, "list": None, "check": None, "count": None}
    assert encoded["capabilities"] == direct.to_dict()
    assert encoded["capabilities"]["error"].startswith(previous_error)
    assert "capabilities.check: unsupported boolean value type=str" in encoded["capabilities"]["error"]
    assert "capabilities.count: unsupported boolean value type=int" in encoded["capabilities"]["error"]
    assert AuditRecord.from_mapping(encoded).to_dict() == encoded
    assert values["check"] == "false" and values["count"] == 1
