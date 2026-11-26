"""A completed SASL exchange does not inherit another actor's catalogue."""

from __future__ import annotations

import json
import struct
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients import kafka
from redposture_core.modules.kafka import actions, stage
from redposture_core.stage_runtime import AuditCredentialRun


@pytest.fixture
def metadata_context():
    state = actions.KafkaLifecycleState(
        is_kafka=True,
        auth_required=False,
        transport_mode="plaintext",
        anonymous_metadata={"auth_required": False, "topic_map": {"anonymous-only": 1}},
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9092,
        args=SimpleNamespace(timeout=1, retries=0, debug=False, probe_topic=False),
        lifecycle_state=state,
        credential=AuditCredentialRun(username="restricted", password="correct", source="provided"),
    )
    try:
        yield ctx
    finally:
        state.close()


@pytest.mark.parametrize("failure", ["denied", "timeout", "reset", "malformed"])
@pytest.mark.parametrize("observation", ["catalogue", "diagnostic"])
def test_verified_sasl_preserves_full_metadata_failure_without_anonymous_count(
    monkeypatch, metadata_context, failure, observation
):
    ctx = metadata_context
    reason = f"metadata {failure}: " + "complete-detail-" * 100

    class Session:
        transport_mode = "plaintext"

        def bootstrap(self, **kwargs):
            return True, None

        def fetch_metadata(self, **kwargs):
            if failure == "denied":
                return None, reason
            error_type = {"timeout": TimeoutError, "reset": ConnectionError, "malformed": ValueError}[failure]
            raise error_type(reason)

        def close(self):
            pass

    monkeypatch.setattr(actions.KafkaSession, "open", lambda *args, **kwargs: Session())
    result = actions.authenticate_kafka(
        ctx,
        {
            "host": "qa.invalid",
            "port": 9092,
            "is_kafka": True,
            "status": "open_no_auth",
            "auth_required": False,
            "topic_count": 1,
            "topics": ["anonymous-only"],
        },
        {},
    )
    # Auth and the subsequent catalogue are separate observations.
    assert result["provided_credentials_ok"] is True and result["status"] == "valid_credentials"
    assert result["credential_attempts"][0]["ok"] is True
    if observation == "catalogue":
        assert result["topic_count"] is None and result["topics"] is None
        assert result["credential_capabilities"]["topic_count"] is None
    else:
        assert reason in str(result.get("error"))
        assert reason in str(AuditRecord.from_mapping(result, module="kafka", service="kafka").to_dict().get("error"))


@pytest.mark.parametrize("action", ["show_topics", "dump"])
def test_selected_authenticated_data_never_uses_anonymous_metadata(monkeypatch, metadata_context, action):
    ctx = metadata_context
    ctx.args.show_topics = action == "show_topics"
    ctx.args.dump = action == "dump"
    options = stage._build_kafka_lifecycle_options(ctx.args)
    read_calls = []
    acl_calls = []
    monkeypatch.setattr(
        actions,
        "_read_dump_topics",
        lambda **kwargs: (read_calls.append(kwargs) or {}, {}),
    )
    monkeypatch.setattr(
        actions,
        "_probe_kafka_acl_state",
        lambda **kwargs: (acl_calls.append(kwargs) or {}, {}),
    )
    result = actions.collect_kafka_data(
        ctx,
        {
            "is_kafka": True,
            "status": "valid_credentials",
            "provided_credentials_ok": True,
            "provided_username": "restricted",
            "topic_count": None,
            "topics": None,
            "error": "own metadata unavailable",
        },
        options,
    )
    assert result["provided_credentials_ok"] is True
    assert result["topic_count"] is None and result["topics"] is None
    assert all(call["topic_names"] == [] for call in acl_calls)
    assert all(call["topics"] == [] for call in read_calls)
    assert "own metadata unavailable" in result["error"]
    if action == "dump":
        assert result["dump_error"] == "topic metadata unavailable" and result["dump_partial"] is True


def test_completed_own_empty_metadata_is_exact_zero_not_anonymous_catalogue(monkeypatch, metadata_context):
    ctx = metadata_context
    key = actions._kafka_lifecycle_key(ctx)
    ctx.lifecycle_state.credential_metadata[key] = {"auth_required": False, "topic_map": {}}
    monkeypatch.setattr(actions, "_probe_kafka_acl_state", lambda **kwargs: ({}, {}))
    options = stage._build_kafka_lifecycle_options(ctx.args)
    result = actions.collect_kafka_data(
        ctx,
        {"status": "valid_credentials", "provided_credentials_ok": True, "topic_count": 0, "topics": []},
        options,
    )
    assert result["topic_count"] == 0 and result["topics"] == []


def test_ordinary_anonymous_data_keeps_its_own_catalogue(monkeypatch, metadata_context):
    ctx = metadata_context
    ctx.credential = AuditCredentialRun(source="anonymous")
    monkeypatch.setattr(actions, "_probe_kafka_acl_state", lambda **kwargs: ({}, {}))
    result = actions.collect_kafka_data(
        ctx,
        {"status": "open_no_auth", "provided_credentials_ok": None},
        stage._build_kafka_lifecycle_options(ctx.args),
    )
    assert result["topic_count"] == 1 and result["topics"] == ["anonymous-only"]


def test_later_own_metadata_failure_invalidates_only_matching_catalogue(monkeypatch, metadata_context):
    ctx = metadata_context
    selected_key = actions._kafka_lifecycle_key(ctx)
    other_key = ("another", "another-secret", "provided")
    ctx.lifecycle_state.credential_metadata[selected_key] = {"topic_map": {"old-grant": 1}}
    ctx.lifecycle_state.credential_metadata[other_key] = {"topic_map": {"another-actor": 2}}

    class Session:
        transport_mode = "plaintext"

        def bootstrap(self, **kwargs):
            return True, None

        def fetch_metadata(self, **kwargs):
            return None, "latest own metadata denied"

        def close(self):
            pass

    monkeypatch.setattr(actions.KafkaSession, "open", lambda *args, **kwargs: Session())
    record = actions.authenticate_kafka(
        ctx,
        {"is_kafka": True, "status": "open_no_auth", "topic_count": 1, "topics": ["anonymous-only"]},
        {},
    )
    assert record["provided_credentials_ok"] is True and record["topic_count"] is None
    assert selected_key not in ctx.lifecycle_state.credential_metadata
    assert ctx.lifecycle_state.credential_metadata[other_key] == {"topic_map": {"another-actor": 2}}
    assert ctx.lifecycle_state.anonymous_metadata == {"auth_required": False, "topic_map": {"anonymous-only": 1}}


@pytest.mark.parametrize("topic", ["private", ""])
def test_explicit_metadata_authorization_response_is_not_a_readable_catalogue(monkeypatch, metadata_context, topic):
    ctx = metadata_context
    name = topic.encode()
    frame = struct.pack(">iiihh", 3, 0, 1, 29, len(name)) + name + struct.pack(">i", 0)
    metadata, error = kafka._parse_metadata_response(frame, 3)
    assert error is None and metadata is not None and metadata["auth_required"] is True

    class Session:
        transport_mode = "plaintext"

        def bootstrap(self, **kwargs):
            return True, None

        def fetch_metadata(self, **kwargs):
            return metadata, None

        def close(self):
            pass

    monkeypatch.setattr(actions.KafkaSession, "open", lambda *args, **kwargs: Session())
    result = actions.authenticate_kafka(ctx, {"is_kafka": True, "status": "open_no_auth"}, {})
    assert result["provided_credentials_ok"] is True
    assert result["topic_count"] is None and result["topics"] is None
    assert result["credential_capabilities"]["topic_count"] is None
    assert actions._kafka_lifecycle_key(ctx) not in ctx.lifecycle_state.credential_metadata
    assert "metadata access denied" in result["error"]


def test_successful_sasl_full_metadata_reason_survives_debug_and_json(monkeypatch, metadata_context):
    ctx = metadata_context
    ctx.args.debug = True
    messages = []
    ctx.debug_emit = messages.append
    reason = "metadata unavailable: " + "полная-причина-" * 200 + "END-OF-DETAIL"

    class Session:
        transport_mode = "plaintext"

        def bootstrap(self, **kwargs):
            return True, None

        def fetch_metadata(self, **kwargs):
            return None, reason

        def close(self):
            pass

    monkeypatch.setattr(actions.KafkaSession, "open", lambda *args, **kwargs: Session())
    record = actions.authenticate_kafka(ctx, {"is_kafka": True, "status": "open_no_auth"}, {})
    assert record["provided_credentials_ok"] is True and record["error"] == reason
    assert len(messages) == 1
    assert json.dumps(reason, ensure_ascii=True) in messages[0]
    assert "END-OF-DETAIL" in messages[0] and "\x1b" not in messages[0]
    saved = actions._format_record(record, "json")
    assert json.loads(saved)["error"] == reason and "\x1b" not in saved


@pytest.mark.parametrize("same_actor", [True, False])
def test_new_own_metadata_failure_closes_only_matching_old_authenticated_session(
    monkeypatch, metadata_context, same_actor
):
    ctx = metadata_context

    class Session:
        transport_mode = "plaintext"
        closed = False

        def bootstrap(self, **kwargs):
            return True, None

        def fetch_metadata(self, **kwargs):
            return None, "new metadata unavailable"

        def close(self):
            self.closed = True

    old, candidate = Session(), Session()
    ctx.lifecycle_state.authenticated_session = old
    ctx.lifecycle_state.authenticated_session_key = (
        actions._kafka_lifecycle_key(ctx) if same_actor else ("other", "other-secret", "provided")
    )
    monkeypatch.setattr(actions.KafkaSession, "open", lambda *args, **kwargs: candidate)
    result = actions.authenticate_kafka(ctx, {"is_kafka": True, "status": "open_no_auth"}, {})
    assert result["provided_credentials_ok"] is True and candidate.closed
    assert old.closed is same_actor
    assert ctx.lifecycle_state.authenticated_session is (None if same_actor else old)
