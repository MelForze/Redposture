"""A later direct/streaming request invalidates earlier handoff metadata."""

from __future__ import annotations

from contextlib import closing
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from tests.test_http_detect_handoff import peer
from tests.test_scan_audit_handoff import _endpoint, _owner, _request


@pytest.mark.parametrize("later", ["once", "stream"])
def test_unhooked_io_cannot_publish_older_anonymous_connection_metadata(later):
    def responder(url):
        changed = urlsplit(url).path == "/auth"
        return HttpResponse(200, b'{"ok":true}', {"Set-Cookie": "changed=session"} if changed else {})

    with peer(responder=responder) as (url, _, _), closing(_owner()) as owner:
        with closing(HttpSessionPool(timeout=1)) as pool:
            with owner.scope(_endpoint(url)):
                assert _request(pool, url + "/anonymous").status == 200
                if later == "once":
                    response = pool.request_once("GET", url + "/auth", headers={"Authorization": "Basic changed"})
                else:
                    response = pool.request_stream(
                        "GET", url + "/auth", headers={"Authorization": "Basic changed"}, on_chunk=lambda _: None
                    )
                assert response.status == 200 and not response.error
            assert owner.stats()["offered"] == owner.stats()["idle"] == 0
