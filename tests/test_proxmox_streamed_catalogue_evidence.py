"""Large catalogue fallback must enforce the same state evidence as small JSON."""

import json

import pytest

from redposture_core.modules.proxmox import actions
from tests.test_proxmox_discovery_stream import read


@pytest.mark.parametrize("field,endpoint", [("node", "/nodes"), ("userid", "/access/users")])
@pytest.mark.parametrize(
    "case", ["empty", "one", "null", "object", "bad-row", "missing-id", "mixed", "numeric-id", "nested-row"]
)
def test_streamed_catalogue_does_not_invent_an_empty_or_complete_list(field, endpoint, case):
    values = {
        "empty": [],
        "one": [{field: "qa-entry"}],
        "null": None,
        "object": {},
        "bad-row": ["ordinary"],
        "missing-id": [{"unrelated": "value"}],
        "mixed": [{field: "qa-entry"}, {}],
        "numeric-id": [{field: 123}],
        "nested-row": [[{field: "qa-entry"}]],
    }
    status, payload, headers, error = read(json.dumps({"data": values[case]}).encode(), endpoint)
    assert status == 200 and error is None
    names, reason = actions._read_catalogue_ids(payload, field)
    if case in {"empty", "one"}:
        assert reason is None and list(names) == ([] if case == "empty" else ["qa-entry"])
        assert "x-redposture-discovery-error" not in headers
    else:
        assert reason and "x-redposture-discovery-error" in headers
        assert list(names or ()) == (["qa-entry"] if case == "mixed" else [])


def test_streamed_user_aliases_share_canonical_ids_without_dropping_rows():
    status, payload, _, error = read(b'{"data":[{"userid":"first@pve"},{"user":"second@pve"}]}', "/access/users")
    assert status == 200 and error is None
    names, reason = actions._read_catalogue_ids(payload, "userid")
    assert reason is None and list(names) == ["first@pve", "second@pve"]


def test_streamed_catalogue_keeps_completed_ids_on_json_truncation():
    _, payload, _, _ = read(b'{"data":[{"userid":"first@pve"}', "/access/users")
    names, reason = actions._read_catalogue_ids(payload, "userid")
    assert list(names) == ["first@pve"] and reason


def test_duplicate_identity_fields_do_not_prove_a_complete_catalogue():
    _, payload, headers, _ = read(b'{"data":[{"userid":"first@pve","userid":"second@pve"}]}', "/access/users")
    names, reason = actions._read_catalogue_ids(payload, "userid")
    assert reason and "x-redposture-discovery-error" in headers
    assert names


def test_many_users_keep_late_ids_and_count_duplicate_rows_independently():
    from redposture_core.discovery_spool import SpoolingStrings

    rows = [{"userid": f"operator-{i}@pve"} for i in range(1000)]
    rows.append(rows[500])
    _, payload, _, _ = read(json.dumps({"data": rows}).encode(), "/access/users")
    names, reason = actions._read_catalogue_ids(payload, "userid")
    assert reason is None and isinstance(names, SpoolingStrings)
    assert len(names) == 1000 and names[-1] == "operator-999@pve"


@pytest.mark.parametrize("field", ["nodes", "users"])
def test_disk_view_does_not_print_zero_or_partial_length_as_complete(field):
    from pathlib import Path

    from redposture_core.modules.proxmox.discovery import write_proxmox_views

    record = {
        "host": "qa.invalid",
        "port": 8006,
        "show_" + field: True,
        field: ["completed-entry"],
        field + "_error": "response incomplete",
    }
    path = Path(write_proxmox_views(record))
    try:
        text = path.read_text()
        assert "(Count:unknown)" in text and "response incomplete" in text and "\x1b" not in text
    finally:
        path.unlink()
