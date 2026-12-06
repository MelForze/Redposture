from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

from redposture_core.inventory_adapters import graylog


class Pool:
    def __init__(
        self,
        status=200,
        body=None,
        anonymous_status=None,
        *,
        user_body=None,
        user_status=200,
        anonymous_user_body=None,
        anonymous_user_status=401,
        source_pages=None,
        **flags,
    ):
        self.response = (status, json.dumps(body).encode() if isinstance(body, (dict, list)) else (body or b""), flags)
        self.anonymous_status = anonymous_status
        self.user_response = (user_status, json.dumps(user_body or {}).encode())
        self.anonymous_user_response = (
            anonymous_user_status,
            json.dumps(anonymous_user_body or {}).encode(),
        )
        self.source_pages = source_pages or {}
        self.calls = []

    def request_once(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if "/api/users/" in url:
            status, body = (
                self.user_response if kwargs.get("headers", {}).get("Authorization") else self.anonymous_user_response
            )
            return SimpleNamespace(status=status, body=body, error=None, truncated=False, redirected=False)
        status, body, flags = self.response
        if len(self.calls) > 1 and self.anonymous_status is not None:
            status, body, flags = self.anonymous_status, b"", {}
        return SimpleNamespace(
            status=status,
            body=body,
            error=flags.get("error"),
            truncated=flags.get("truncated", False),
            redirected=flags.get("redirected", False),
        )

    def request_stream(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        path = urlsplit(url).path
        query = parse_qs(urlsplit(url).query)
        page = int(query.get("page", ["1"])[0])
        pages = self.source_pages.get(path, {})
        status, payload = pages.get(page, (200, {}))
        raw = json.dumps(payload).encode()
        kwargs["on_response"](status, {"content-type": "application/json"})
        kwargs["on_chunk"](raw)
        return SimpleNamespace(status=status, error=None, truncated=False)


def _cluster(version="6.1.2"):
    return {"node-id": {"facility": "graylog-server", "version": version, "node_id": "internal-node-id"}}


def test_identifies_graylog_and_sends_documented_token_auth():
    pool = Pool(body=_cluster(), anonymous_status=401)

    result = graylog.inspect("https://host:9000/reverse/", pool, token="operator-token")

    assert result["product"] == "graylog"
    assert result["product_version"] == "6.1.2"
    assert result["auth"]["status"] == "accepted"
    assert result["inventory"] == {"node_count": 1}
    assert result["sources"] == {
        "cluster": "allowed",
        "system": "unknown",
        "principal": "unknown",
        "streams": "unknown",
        "inputs": "unknown",
        "pipelines": "unknown",
    }
    method, url, kwargs = pool.calls[0]
    assert method == "GET"
    assert url == "https://host:9000/reverse/api/cluster?pretty=false"
    assert kwargs["headers"]["Authorization"].startswith("Basic ")
    assert kwargs["response_size_cap"] <= 256 * 1024
    assert len(pool.calls) == 2
    assert all("/api/streams" not in call_url for _, call_url, _ in pool.calls)


def test_unauthorized_challenge_is_denied_without_identifying_generic_origin():
    result = graylog.inspect("https://host:9000", Pool(status=401), token="bad-token")
    assert result["product"] is None
    assert result["auth"]["status"] == "unknown"
    assert result["evidence"]["denial"] == "unauthorized_challenge"
    assert result["sources"]["cluster"] == "denied"


def test_forbidden_is_permission_denial_not_credential_rejection():
    result = graylog.inspect("https://host:9000", Pool(status=403), token="token")
    assert result["auth"]["status"] == "unknown"
    assert result["evidence"]["denial"] == "forbidden_permission_denied"
    assert result["sources"]["cluster"] == "denied"


def test_generic_200_and_malformed_cluster_do_not_confirm_product_or_auth():
    payloads = ({"version": "6.1.2"}, b"not-json", {"node": {"facility": "some-proxy", "version": "6.1.2"}})
    for body in payloads:
        result = graylog.inspect("https://host:9000", Pool(body=body), token="secret-token")
        assert result["status"] == "unverified"
        assert result["product"] is None
        assert result["auth"]["status"] == "unknown"
        assert "secret-token" not in repr(result)


def test_node_ids_and_payload_details_never_leak_into_output():
    result = graylog.inspect("https://host:9000", Pool(body=_cluster()), token=None)
    assert result["product"] == "graylog"
    assert "internal-node-id" not in repr(result)
    assert "node-id" not in repr(result)
    assert result["sources"]["streams"] == "unknown"


def test_multiple_node_versions_keep_product_identity_but_version_unknown():
    body = _cluster("6.1.2") | {"node-2": {"facility": "graylog-server", "version": "6.1.3"}}
    result = graylog.inspect("https://host:9000", Pool(body=body), token=None)
    assert result["product"] == "graylog"
    assert result["status"] == "identified"
    assert result["product_version"] is None
    assert result["inventory"]["node_count"] == 2


def test_token_is_unknown_when_cluster_metadata_is_publicly_readable():
    result = graylog.inspect("https://host:9000", Pool(body=_cluster()), token="token")
    assert result["product"] == "graylog"
    assert result["auth"]["status"] == "unknown"


def test_redirected_identity_response_is_not_trusted():
    result = graylog.inspect("https://host:9000", Pool(body=_cluster(), redirected=True), token=None)
    assert result["status"] == "unverified"
    assert result["product"] is None


def test_empty_cluster_can_identify_the_local_node_without_inventing_a_cluster_count():
    pool = Mock()
    local_system = {
        "facility": "graylog-server",
        "version": "7.2.2+build",
        "node_id": "private-node",
        "cluster_id": "private-cluster",
    }
    pool.request_once.side_effect = [
        Pool(body={}).request_once("GET", ""),
        Pool(body=local_system).request_once("GET", ""),
        Pool(status=401).request_once("GET", ""),
    ]

    result = graylog.inspect("https://host:9000/reverse/", pool, token="operator-token")

    assert result["product"] == "graylog"
    assert result["product_version"] == "7.2.2+build"
    assert result["auth"] == {"status": "accepted"}
    assert result["inventory"] == {}
    assert result["sources"] == {
        "cluster": "unknown",
        "system": "allowed",
        "principal": "unknown",
        "streams": "unknown",
        "inputs": "unknown",
        "pipelines": "unknown",
    }
    assert result["evidence"]["version_source"] == "GET /api/system: version"
    calls = pool.request_once.call_args_list
    assert [call.args for call in calls] == [
        ("GET", "https://host:9000/reverse/api/cluster?pretty=false"),
        ("GET", "https://host:9000/reverse/api/system?pretty=false"),
        ("GET", "https://host:9000/reverse/api/system?pretty=false"),
    ]
    assert "Authorization" in calls[1].kwargs["headers"] and "Authorization" not in calls[2].kwargs["headers"]
    assert "private-node" not in repr(result) and "private-cluster" not in repr(result)


def test_empty_cluster_with_generic_system_json_stays_unverified():
    pool = Mock()
    pool.request_once.side_effect = [
        Pool(body={}).request_once("GET", ""),
        Pool(body={"version": "7.2.2"}).request_once("GET", ""),
    ]

    result = graylog.inspect("https://host:9000", pool, token="operator-token")

    assert result["status"] == "unverified"
    assert result["sources"]["system"] == "unknown"
    assert result["auth"] == {"status": "unknown"}


def _page(key, page, entries, *, per_page_key="perPage"):
    return {
        key: entries,
        "pagination": {"page": page, per_page_key: 50, "total": 9999},
        "total": 9999,
    }


def test_basic_credentials_require_a_typed_matching_graylog_principal():
    pool = Pool(body=_cluster(), user_body={"username": "operator", "email": "private@example.invalid"})

    result = graylog.inspect("https://host:9000", pool, token=None, username="operator", password="read-only-pass")

    assert result["product"] == "graylog"
    assert result["auth"]["status"] == "accepted"
    assert result["sources"]["principal"] == "allowed"
    assert result["evidence"]["principal_matches_supplied_username"] is True
    assert "read-only-pass" not in repr(result)
    assert "private@example.invalid" not in repr(result)
    assert any("/api/users/operator?" in url for _, url, _ in pool.calls)


def test_basic_matching_graylog_user_profile_does_not_prove_auth_when_public():
    pool = Pool(
        body=_cluster(),
        user_body={"username": "operator"},
        anonymous_user_status=200,
        anonymous_user_body={"username": "operator"},
    )

    result = graylog.inspect("https://host:9000", pool, token=None, username="operator", password="read-only-pass")

    assert result["product"] == "graylog"
    assert result["auth"]["status"] == "unknown"
    assert result["evidence"]["principal_matches_supplied_username"] is True
    assert result["evidence"]["anonymous_principal_denied"] is False


def test_basic_principal_mismatch_is_unknown_without_leaking_server_username():
    result = graylog.inspect(
        "https://host:9000",
        Pool(body=_cluster(), user_body={"username": "different-user"}),
        token=None,
        username="operator",
        password="fixture-pass",
    )

    assert result["product"] == "graylog"
    assert result["auth"]["status"] == "unknown"
    assert result["evidence"]["principal_matches_supplied_username"] is False
    assert "different-user" not in repr(result)
    assert "fixture-pass" not in repr(result)


def test_partial_basic_pair_never_sends_an_anonymous_request():
    for username, password in (("operator", None), (None, "fixture-pass")):
        pool = Pool(body=_cluster())
        result = graylog.inspect("https://host:9000", pool, token=None, username=username, password=password)
        assert result["status"] == "unverified"
        assert result["auth"]["status"] == "unknown"
        assert pool.calls == []


def test_discovery_pages_visible_streams_inputs_and_pipelines_without_using_global_totals():
    streams = {
        1: (200, _page("entities", 1, [{"id": f"stream-{n}"} for n in range(50)])),
        2: (200, _page("entities", 2, [{"id": "stream-last"}])),
    }
    inputs = {1: (200, _page("entities", 1, [{"id": "input-1", "title": "fixture"}]))}
    pipelines = {1: (200, {"pipelines": [{"id": "pipeline-1"}], "page": 1, "per_page": 50, "total": 9999})}
    pool = Pool(
        body=_cluster(),
        source_pages={
            "/api/streams/paginated": streams,
            "/api/system/inputs/paginated": inputs,
            "/api/system/pipelines/pipeline/paginated": pipelines,
        },
    )

    result = graylog.inspect("https://host:9000", pool, token=None, discover=True)

    assert result["inventory"]["visible_streams_count"] == 51
    assert result["inventory"]["visible_inputs_count"] == 1
    assert result["inventory"]["visible_pipelines_count"] == 1
    assert result["sources"]["streams"] == "allowed"
    assert result["sources"]["inputs"] == "allowed"
    assert result["sources"]["pipelines"] == "allowed"
    assert result["content_discovery"]["status"] == "complete"
    stream_calls = [call for call in pool.calls if urlsplit(call[1]).path == "/api/streams/paginated"]
    assert [parse_qs(urlsplit(call[1]).query)["page"] for call in stream_calls] == [["1"], ["2"]]
    assert all(parse_qs(urlsplit(call[1]).query)["sort"] == ["id"] for call in stream_calls)
    input_call = next(call for call in pool.calls if urlsplit(call[1]).path == "/api/system/inputs/paginated")
    pipeline_call = next(
        call for call in pool.calls if urlsplit(call[1]).path == "/api/system/pipelines/pipeline/paginated"
    )
    assert parse_qs(urlsplit(input_call[1]).query)["sort"] == ["title"]
    assert parse_qs(urlsplit(pipeline_call[1]).query)["sort"] == ["id"]
    assert all(
        call[2]["follow_redirects_enabled"] is False
        for call in pool.calls
        if call[0] == "GET" and "paginated" in call[1]
    )
    assert "stream-last" not in repr(result)


def test_graylog_72_elements_pagination_shape_counts_only_reader_visible_records():
    pipeline_title = "api_key=qaSyntheticTokenAbcd1234"
    pipeline_row = {
        "id": "pipeline-qa-id",
        "title": pipeline_title,
        "source": 'pipeline "' + pipeline_title + '" end',
        "stages": [],
    }
    admin_pages = {
        "/api/streams/paginated": {
            1: (
                200,
                {
                    "elements": [{"id": "stream-qa-id", "title": "Synthetic stream"}],
                    "pagination": {"page": 1, "per_page": 50, "count": 1, "total": 4},
                    "total": 4,
                },
            )
        },
        "/api/system/inputs/paginated": {
            1: (
                200,
                {
                    "elements": [{"id": "input-qa-id", "title": "Synthetic input", "type": "syslog_udp"}],
                    "pagination": {"page": 1, "per_page": 50, "count": 1, "total": 1},
                    "total": 1,
                },
            )
        },
        "/api/system/pipelines/pipeline/paginated": {
            1: (200, {"pipelines": [pipeline_row], "page": 1, "per_page": 50, "count": 1, "total": 1})
        },
    }
    reader_pages = {
        **admin_pages,
        "/api/streams/paginated": {
            1: (
                200,
                {
                    "elements": [],
                    "pagination": {"page": 1, "per_page": 50, "count": 0, "total": 4},
                    "total": 4,
                },
            )
        },
    }
    admin = graylog.inspect(
        "https://graylog.local:9000",
        Pool(body=_cluster(), anonymous_status=401, source_pages=admin_pages),
        token="admin-token",
        discover=True,
        show_inventory=True,
    )
    reader = graylog.inspect(
        "https://graylog.local:9000",
        Pool(body=_cluster(), anonymous_status=401, source_pages=reader_pages),
        token="reader-token",
        discover=True,
        show_inventory=True,
    )

    assert admin["sources"]["streams"] == "allowed"
    assert admin["inventory"]["visible_streams_count"] == 1
    assert admin["objects"]["streams"] == [{"id": "stream-qa-id", "name": "Synthetic stream", "type": "stream"}]
    assert reader["sources"]["streams"] == "allowed"
    assert reader["inventory"]["visible_streams_count"] == 0
    assert reader["objects"]["streams"] == []
    assert reader["object_inventory"]["sources"]["streams"] == {"status": "complete", "observed_count": 0}
    for row in (admin, reader):
        assert row["inventory"]["visible_inputs_count"] == 1
        assert row["inventory"]["visible_pipelines_count"] == 1
        finding = row["content_discovery"]["findings"][0]
        assert finding["type"] == "api_key"
        assert finding["value"] == "qaSyntheticTokenAbcd1234"
        assert finding["fingerprint"] == hashlib.sha256(finding["value"].encode()).hexdigest()
        assert finding["object_path"].endswith(".pipelines[0].title")


def test_explicit_discovery_emits_typed_input_finding_with_exact_path_and_fingerprint():
    value = "qa-graylog-fixture-password-93!"
    input_page = _page(
        "entities",
        1,
        [
            {
                "id": "input-safe-id",
                "title": "Synthetic input",
                "type": "gelf",
                "configuration": {"password": value},
            }
        ],
    )
    pool = Pool(
        body=_cluster(),
        source_pages={"/api/system/inputs/paginated": {1: (200, input_page)}},
    )

    result = graylog.inspect("https://host:9000", pool, token=None, discover=True)

    findings = result["content_discovery"]["findings"]
    assert len(findings) == 1
    assert findings[0]["type"] == "password"
    assert findings[0]["value"] == value
    assert findings[0]["fingerprint"] == hashlib.sha256(value.encode()).hexdigest()
    assert findings[0]["object_path"] == (
        "$./api/system/inputs/paginated?page=1&per_page=50&sort=title&order=asc&query=&pretty=false"
        ".entities[0].configuration.password"
    )


def test_discovery_continues_past_legacy_page_limit(monkeypatch):
    monkeypatch.setattr(graylog, "_MAX_PAGES", 1, raising=False)
    streams = {
        1: (200, _page("entities", 1, [{"id": f"stream-{n}"} for n in range(50)])),
        2: (200, _page("entities", 2, [{"id": "stream-last"}])),
    }
    pool = Pool(body=_cluster(), source_pages={"/api/streams/paginated": streams})

    result = graylog.inspect("https://host:9000", pool, token=None, discover=True)

    assert result["inventory"]["visible_streams_count"] == 51
    assert result["sources"]["streams"] == "allowed"
    source = next(row for row in result["content_discovery"]["sources"] if row["id"] == "graylog.streams")
    assert source["complete"] is True


def test_graylog_discovery_progresses_using_lowered_server_page_size():
    first = {
        "entities": [{"id": "stream-a"}, {"id": "stream-b"}],
        "pagination": {"page": 1, "perPage": 2, "total": 3},
        "total": 9999,
    }
    last = {
        "entities": [{"id": "stream-c"}],
        "pagination": {"page": 2, "perPage": 2, "total": 3},
        "total": 9999,
    }
    pool = Pool(
        body=_cluster(),
        source_pages={
            "/api/streams/paginated": {1: (200, first), 2: (200, last)},
            "/api/system/inputs/paginated": {1: (200, _page("entities", 1, []))},
            "/api/system/pipelines/pipeline/paginated": {1: (200, {"pipelines": [], "page": 1, "per_page": 50})},
        },
    )

    result = graylog.inspect("https://host:9000", pool, token=None, show_inventory=True)

    assert result["inventory"]["visible_streams_count"] == 3
    assert len(result["objects"]["streams"]) == 3
    assert result["object_inventory"]["status"] == "complete"
    assert result["object_inventory"]["sources"]["streams"] == {"status": "complete", "observed_count": 3}


def test_partial_stream_page_preserves_observed_objects_and_manifest_state():
    first_page = _page(
        "entities",
        1,
        [{"id": f"stream-{number}", "title": f"Visible {number}", "rule": "private"} for number in range(50)],
    )
    pool = Pool(
        body=_cluster(),
        source_pages={"/api/streams/paginated": {1: (200, first_page), 2: (403, {"entities": [{"id": "denied"}]})}},
    )

    result = graylog.inspect("https://host:9000", pool, token=None, discover=True, show_inventory=True)

    assert result["inventory"]["visible_streams_count"] == 50
    assert len(result["objects"]["streams"]) == 50
    assert result["object_inventory"]["status"] == "partial"
    assert result["object_inventory"]["sources"]["streams"] == {"status": "partial", "observed_count": 50}
    assert result["sources"]["streams"] == "unknown"
    source = next(row for row in result["content_discovery"]["sources"] if row["id"] == "graylog.streams")
    assert source["complete"] is False
    assert all(item.get("id") != "denied" for item in result["objects"]["streams"])


def test_discovery_permission_denial_and_malformed_pages_do_not_count_or_scan():
    denied = Pool(
        body=_cluster(),
        source_pages={"/api/streams/paginated": {1: (403, {"entities": [{"id": "private"}]})}},
    )
    denied_result = graylog.inspect("https://host:9000", denied, token=None, discover=True)
    assert denied_result["sources"]["streams"] == "denied"
    assert "visible_streams_count" not in denied_result["inventory"]

    malformed = Pool(
        body=_cluster(),
        source_pages={"/api/streams/paginated": {1: (200, _page("entities", 2, [{"id": "should-not-scan"}]))}},
    )
    malformed_result = graylog.inspect("https://host:9000", malformed, token=None, discover=True)
    assert malformed_result["sources"]["streams"] == "unknown"
    assert "visible_streams_count" not in malformed_result["inventory"]
    assert "should-not-scan" not in repr(malformed_result)

    duplicate = Pool(
        body=_cluster(),
        source_pages={
            "/api/streams/paginated": {
                1: (200, _page("entities", 1, [{"id": f"stream-{number}"} for number in range(50)])),
                2: (200, _page("entities", 2, [{"id": "stream-0", "title": "duplicate"}])),
            }
        },
    )
    duplicate_result = graylog.inspect("https://host:9000", duplicate, token=None, show_inventory=True)
    assert duplicate_result["sources"]["streams"] == "unknown"
    assert duplicate_result["inventory"]["visible_streams_count"] == 50
    assert len(duplicate_result["objects"]["streams"]) == 50
    assert duplicate_result["object_inventory"]["status"] == "partial"
    assert duplicate_result["object_inventory"]["sources"]["streams"] == {
        "status": "partial",
        "observed_count": 50,
    }


def test_show_inventory_emits_only_safe_metadata_and_not_source_config_fields():
    pool = Pool(
        body=_cluster(),
        source_pages={
            "/api/streams/paginated": {
                1: (
                    200,
                    _page(
                        "entities",
                        1,
                        [{"id": "stream-safe-id", "title": "Synthetic stream", "rule": "private-value"}],
                    ),
                )
            },
            "/api/system/inputs/paginated": {
                1: (
                    200,
                    _page(
                        "entities",
                        1,
                        [
                            {
                                "id": "input-safe-id",
                                "title": "Synthetic input",
                                "type": "gelf",
                                "configuration": {"password": "private-value"},
                            }
                        ],
                    ),
                )
            },
            "/api/system/pipelines/pipeline/paginated": {
                1: (
                    200,
                    {
                        "pipelines": [
                            {"id": "pipeline-safe-id", "title": "Synthetic pipeline", "source": "private-value"}
                        ],
                        "page": 1,
                        "per_page": 50,
                    },
                )
            },
        },
    )

    result = graylog.inspect("https://host:9000", pool, token=None, show_inventory=True)

    assert result["objects"]["streams"][0] == {"id": "stream-safe-id", "name": "Synthetic stream", "type": "stream"}
    assert result["objects"]["inputs"][0] == {"id": "input-safe-id", "name": "Synthetic input", "type": "gelf"}
    assert result["objects"]["pipelines"][0] == {
        "id": "pipeline-safe-id",
        "name": "Synthetic pipeline",
        "type": "pipeline",
    }
    assert "private-value" not in repr(result)
