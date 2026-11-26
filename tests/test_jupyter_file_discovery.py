"""Contents API file bodies must be read inside the selected virtual tree."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.jupyter import actions


@pytest.mark.parametrize("encoding", ["text", "base64"])
@pytest.mark.parametrize("direct", [False, True])
def test_contents_file_body_is_scanned_in_selected_path(encoding, direct):
    secret = "qa-file-password-Wz92!"
    text = 'PASSWORD="' + secret + '"\n'
    content = text if encoding == "text" else base64.b64encode(text.encode()).decode()
    calls = []

    class Pool:
        def request(self, method, url, **kwargs):
            assert method == "GET"
            assert kwargs.get("headers", {}).get("Authorization") == "token own-token"
            path = urlsplit(url).path
            calls.append(path)
            if path == "/api/contents/project":
                model = {
                    "name": "project",
                    "path": "project",
                    "type": "directory",
                    "content": [{"name": ".env", "path": "project/.env", "type": "file"}],
                }
            else:
                assert path == "/api/contents/project/.env"
                model = {"name": ".env", "path": "project/.env", "type": "file", "format": encoding, "content": content}
            return HttpResponse(200, json.dumps(model).encode(), {})

    ctx = SimpleNamespace(
        host="qa",
        port=8888,
        args=SimpleNamespace(discover=True, discover_time=30, path="project/.env" if direct else "project"),
        credential=SimpleNamespace(token="own-token"),
        lifecycle_state=SimpleNamespace(http=Pool()),
    )
    result = actions.data_record(ctx, {"api_endpoint": "http://qa", "status": "auth_valid", "token_valid": True})
    findings = result["content_discovery"]["findings"]
    assert [f["value"] for f in findings] == [secret]
    assert result["token_valid"] is True
    assert result["content_discovery"]["status"] == "complete"
    assert calls == (
        ["/api/contents/project/.env"] if direct else ["/api/contents/project", "/api/contents/project/.env"]
    )
    source = next(r for r in result["content_discovery"]["sources"] if r["id"] == "jupyter.file_contents")
    assert source["requested"] and source["read"] == 1 and source["complete"]


def test_metadata_only_contents_action_does_not_expand_into_files():
    calls = []

    class Pool:
        def request(self, method, url, **_kwargs):
            calls.append((method, url))
            model = {
                "name": "project",
                "path": "project",
                "type": "directory",
                "content": [{"name": ".env", "path": "project/.env", "type": "file"}],
            }
            return HttpResponse(200, json.dumps(model).encode(), {})

    ctx = SimpleNamespace(
        host="qa",
        port=8888,
        args=SimpleNamespace(discover=False, show_contents=True, path="project"),
        credential=None,
        lifecycle_state=SimpleNamespace(http=Pool()),
    )
    result = actions.data_record(ctx, {"api_endpoint": "http://qa", "status": "open_no_auth"})
    assert len(calls) == 1 and calls[0][0] == "GET"
    assert result["contents"][0]["path"] == "project/.env"
    assert "content_discovery" not in result


def _context(pool, *, path="project", **options):
    return SimpleNamespace(
        host="qa",
        port=8888,
        args=SimpleNamespace(discover=True, discover_time=30, path=path, **options),
        credential=None,
        lifecycle_state=SimpleNamespace(http=pool),
    )


def _file(content, *, encoding="text", path="project/settings.env"):
    return {"name": path.rsplit("/", 1)[-1], "path": path, "type": "file", "format": encoding, "content": content}


@pytest.mark.parametrize(
    "change",
    [
        {"format": "json"},
        {"format": []},
        {"format": None},
        {"type": []},
        {"content": None},
        {"content": {}},
        {"path": "outside/settings.env"},
        {"format": "base64", "content": "@@@@"},
    ],
)
def test_invalid_file_body_cannot_be_complete_or_a_finding(change):
    class Pool:
        def request(self, method, url, **_kwargs):
            assert method == "GET"
            return HttpResponse(200, json.dumps({**_file('PASSWORD="never-publish!23"'), **change}).encode(), {})

    result = actions.data_record(
        _context(Pool(), path="project/settings.env"), {"api_endpoint": "http://qa", "status": "open_no_auth"}
    )
    assert result["content_discovery"]["status"] != "complete"
    assert not result["content_discovery"]["findings"]
    assert result["contents_partial"]


@pytest.mark.parametrize("encoding", ["text", "base64"])
def test_empty_readable_file_is_complete_without_a_secret(encoding):
    class Pool:
        def request(self, method, _url, **_kwargs):
            assert method == "GET"
            return HttpResponse(200, json.dumps(_file("", encoding=encoding)).encode(), {})

    result = actions.data_record(
        _context(Pool(), path="project/settings.env"), {"api_endpoint": "http://qa", "status": "open_no_auth"}
    )
    report = result["content_discovery"]
    assert report["status"] == "complete" and not report["findings"]
    source = next(r for r in report["sources"] if r["id"] == "jupyter.file_contents")
    assert source["read"] == 1 and source["complete"]


@pytest.mark.parametrize("denied", [401, 403, 429, 503])
def test_file_denial_does_not_erase_an_earlier_complete_file(denied):
    calls = []

    class Pool:
        def request(self, method, url, **_kwargs):
            assert method == "GET"
            path = urlsplit(url).path
            calls.append(path)
            if path.endswith("project"):
                data = {
                    "name": "project",
                    "path": "project",
                    "type": "directory",
                    "content": [
                        _file(None),
                        _file(None, path="project/denied.env"),
                        _file(None),
                    ],
                }
                return HttpResponse(200, json.dumps(data).encode(), {})
            if path.endswith("denied.env"):
                return HttpResponse(denied, b'{"message":"blocked"}', {})
            return HttpResponse(200, json.dumps(_file('PASSWORD="kept-file-secret!94"')).encode(), {})

    report = actions.data_record(_context(Pool()), {"api_endpoint": "http://qa", "status": "open_no_auth"})[
        "content_discovery"
    ]
    assert [f["value"] for f in report["findings"]] == ["kept-file-secret!94"]
    assert report["status"] == "partial"
    source = next(r for r in report["sources"] if r["id"] == "jupyter.file_contents")
    assert source["read"] == 1 and not source["complete"]
    assert source["denied"] == int(denied in {401, 403})
    assert calls == ["/api/contents/project", "/api/contents/project/settings.env", "/api/contents/project/denied.env"]


@pytest.mark.parametrize("encoding", ["text", "base64"])
@pytest.mark.parametrize("ending", ["complete", "closed-value-error", "open-value-error"])
def test_large_file_fallback_only_scans_completed_matching_body(encoding, ending):
    text = 'PASSWORD="unicode-密码!294"\n'
    content = text if encoding == "text" else base64.b64encode(text.encode()).decode()
    calls = []

    class Pool:
        def request(self, method, url, **_kwargs):
            assert method == "GET"
            calls.append(url)
            if url.endswith("content=0"):
                return HttpResponse(200, json.dumps(_file(None, encoding=encoding)).encode(), {})
            return HttpResponse(200, b"{", {}, truncated=True)

        def request_stream(self, method, url, *, on_chunk, on_response, **_kwargs):
            assert method == "GET"
            calls.append(url)
            on_response(200, {"Content-Type": "application/json"})
            wire = json.dumps(_file(content, encoding=encoding), ensure_ascii=False).encode()
            if ending == "closed-value-error":
                wire = wire[:-1] + b',"trailer":'
            elif ending == "open-value-error":
                wire = wire[: wire.rfind(b'"')]
            for index in range(0, len(wire), 3):
                on_chunk(wire[index : index + 3])
            return HttpResponse(200, b"", {}, error=None if ending == "complete" else "connection reset")

    report = actions.data_record(
        _context(Pool(), path="project/settings.env"), {"api_endpoint": "http://qa", "status": "open_no_auth"}
    )["content_discovery"]
    expected = [] if ending == "open-value-error" else ["unicode-密码!294"]
    assert [f["value"] for f in report["findings"]] == expected
    assert report["status"] == ("complete" if ending == "complete" else "partial")
    assert [url.rsplit("?", 1)[-1] for url in calls] == ["content=1", "content=0", "content=1"]


def test_only_paths_inside_selected_tree_are_requested():
    calls = []

    class Pool:
        def request(self, method, url, **_kwargs):
            assert method == "GET"
            path = urlsplit(url).path
            calls.append(path)
            assert path == "/api/contents/project"
            data = {
                "name": "project",
                "path": "project",
                "type": "directory",
                "content": [
                    _file(None, path="outside/file.env"),
                    _file(None, path="project/../file.env"),
                    _file(None, path="project//file.env"),
                    _file(None, path="project/file.env?download=1"),
                ],
            }
            return HttpResponse(200, json.dumps(data).encode(), {})

    report = actions.data_record(_context(Pool()), {"api_endpoint": "http://qa", "status": "open_no_auth"})[
        "content_discovery"
    ]
    assert calls == ["/api/contents/project"]
    assert report["status"] != "complete" and not report["findings"]


def test_root_catalogue_cannot_enqueue_an_absolute_api_path():
    class Pool:
        def request(self, method, url, **_kwargs):
            assert method == "GET" and urlsplit(url).path == "/api/contents"
            data = {"name": "", "path": "", "type": "directory", "content": [_file(None, path="/outside.env")]}
            return HttpResponse(200, json.dumps(data).encode(), {})

    result = actions.data_record(_context(Pool(), path=""), {"api_endpoint": "http://qa", "status": "open_no_auth"})
    assert result["content_discovery"]["status"] != "complete"


@pytest.mark.parametrize("wrapped", [False, True])
def test_base64_file_dispatches_archive_members_without_reporting_the_carrier(wrapped):
    from io import BytesIO
    from zipfile import ZipFile

    archive = BytesIO()
    with ZipFile(archive, "w") as writer:
        writer.writestr("settings.env", 'PASSWORD="archive-file-secret!32"\n')
    encoded = (base64.encodebytes if wrapped else base64.b64encode)(archive.getvalue()).decode()

    class Pool:
        def request(self, method, _url, **_kwargs):
            assert method == "GET"
            return HttpResponse(
                200, json.dumps(_file(encoded, encoding="base64", path="project/data.zip")).encode(), {}
            )

    report = actions.data_record(
        _context(Pool(), path="project/data.zip"), {"api_endpoint": "http://qa", "status": "open_no_auth"}
    )["content_discovery"]
    assert report["status"] == "complete"
    assert [f["value"] for f in report["findings"]] == ["archive-file-secret!32"]
    assert "settings.env" in str(report["findings"][0]["object_path"])


def test_frontier_deduplicates_on_disk_and_cleans_after_cancellation(monkeypatch):
    from pathlib import Path

    from redposture_core.discovery_frontier import DiscoveryFrontier
    from redposture_core.modules.jupyter import contents
    from redposture_core.scheduler import NestedSchedulerCancelled

    paths = []

    class Tracked(DiscoveryFrontier):
        def __init__(self):
            super().__init__()
            paths.append(Path(self.location).parent)

    monkeypatch.setattr(contents, "DiscoveryFrontier", Tracked)
    calls = []

    class Pool:
        def request(self, method, url, **_kwargs):
            assert method == "GET"
            calls.append(url)
            model = {"name": "project", "path": "project", "type": "directory", "content": [_file(None)] * 2000}
            return HttpResponse(200, json.dumps(model).encode(), {})

    ctx = _context(Pool())
    ctx.cancelled = lambda: bool(calls)
    with pytest.raises(NestedSchedulerCancelled):
        actions.data_record(ctx, {"api_endpoint": "http://qa", "status": "open_no_auth"})
    assert len(calls) == 1 and paths and all(not path.exists() for path in paths)


def test_disk_frontier_never_keeps_an_in_memory_copy_of_discover_paths():
    from redposture_core.modules.jupyter.contents import ContentsFrontier

    with ContentsFrontier("project", disk=True) as pending:
        for ordinal in range(10000):
            pending.append("project/file" + str(ordinal), "file")
            pending.append("project/file" + str(ordinal), "file")
        assert not pending._memory and not pending._seen
        assert pending.popleft() == "project" and pending.kind is None
        for ordinal in range(10000):
            assert pending.popleft() == "project/file" + str(ordinal) and pending.kind == "file"
        assert not pending
