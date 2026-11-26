"""Root-scoped mutations distinguish denial from an incomplete protocol result."""

import pytest

from redposture_core.clients.zookeeper import _probe_znode_create_delete, _znode_detail_entry
from redposture_core.console import Console
from redposture_core.modules.zookeeper import actions


class ProbeClient:
    def __init__(self, create, delete=0):
        self.create_reply, self.delete_reply = create, delete
        self.created, self.deleted = [], []

    def create(self, path):
        self.created.append(path)
        if isinstance(self.create_reply, Exception):
            raise self.create_reply
        return self.create_reply

    def delete(self, path, version):
        self.deleted.append((path, version))
        if isinstance(self.delete_reply, Exception):
            raise self.delete_reply
        return self.delete_reply


@pytest.mark.parametrize(
    "create,delete,expected",
    [
        (0, 0, (True, True)),
        (-102, 0, (False, None)),
        (-4, 0, (None, None)),
        (-7, 0, (None, None)),
        (-112, 0, (None, None)),
        (-101, 0, (None, None)),
        (0, -102, (True, False)),
        (0, -4, (True, None)),
        (0, -7, (True, None)),
        (0, -101, (True, None)),
        (0, TimeoutError("fixture interrupted after create"), (True, None)),
        (0, ConnectionError("fixture disconnected after create"), (True, None)),
        (TimeoutError("fixture interrupted before create"), 0, (None, None)),
    ],
)
def test_probe_keeps_completed_create_proof_and_does_not_invent_denial(create, delete, expected):
    client = ProbeClient(create, delete)
    result = _probe_znode_create_delete(client, "qa.invalid", 2181)
    assert result[:2] == expected
    if expected != (True, True):
        assert result[2]
    assert len(client.created) == 1
    assert len(client.deleted) == (1 if type(create) is int and create == 0 else 0)
    if client.deleted:
        assert client.deleted == [(client.created[0], -1)]  # Only our own node is deleted; no replay.


@pytest.mark.parametrize("invalid", [False, True, 0.0, "0", None, [], {}])
@pytest.mark.parametrize("phase", ["create", "delete"])
def test_invalid_codes_cannot_confirm_success_or_denial(invalid, phase):
    client = ProbeClient(invalid, 0) if phase == "create" else ProbeClient(0, invalid)
    created, deleted, error = _probe_znode_create_delete(client, "qa.invalid", 2181)
    assert created is (None if phase == "create" else True)
    assert deleted is None
    assert error


@pytest.mark.parametrize("field", ["children", "bytes"])
@pytest.mark.parametrize("invalid", [True, False, -1, "0", None])
def test_invalid_znode_metadata_is_not_known_empty_or_readable(field, invalid):
    entry = _znode_detail_entry("/fixture", {"children": 0, "bytes": 0, field: invalid})
    assert entry["state"] == "unknown"
    assert entry[field] is None


@pytest.mark.parametrize("module", ["zookeeper", "keeper"])
@pytest.mark.parametrize("view", ["single", "attempts", "unavailable"])
def test_unverified_identity_uses_neutral_marker_and_orange_reason(module, view, capsys):
    record = {
        "module": module,
        "host": "localhost",
        "port": 2181,
        "status": "open_no_auth",
        "provided_credentials": True,
        "provided_username": "fixture",
        "provided_password": "unverified",
        "provided_credentials_ok": None,
        "credential_verdict": "unverified_anonymous",
        "anonymous_auth_probe_results": {"/": "ok", "/protected": "noauth"},
        "credential_auth_probe_results": {"/": "ok", "/protected": "noauth"},
    }
    if view == "attempts":
        attempt = {**record, "username": "fixture", "password": "unverified"}
        line = actions._format_credential_attempts_records({**record, "attempted_credentials": [attempt]}, "txt")[0]
    elif view == "unavailable":
        line = actions._format_credential_verification_records(
            {**record, "credential_verification_status": "unavailable", "credential_verification_requested": True},
            "txt",
        )[0]
    else:
        line = actions._format_record(record, "txt")
    assert " [*] " in line and " [-] " not in line
    assert "\x1b" not in line
    assert actions._render_colored_zookeeper_line(Console(no_color=False), line)
    colored = capsys.readouterr().out
    assert "\x1b[1;97m[*]\x1b[0m" in colored
    assert "\x1b[1;38;5;208m" in colored
    assert "\x1b[1;38;5;196mfixture:unverified" not in colored
    assert actions._render_colored_zookeeper_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
