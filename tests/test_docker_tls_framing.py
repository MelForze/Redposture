"""Docker-owned HTTPS connections use the bounded shared TLS implementation."""

from __future__ import annotations

from urllib.parse import urlsplit

import pytest

from redposture_core.clients.docker_engine import DockerEngineClient, DockerEngineConnectionError
from redposture_core.clients.foreign_protocol import exception_protocol_evidence
from tests.test_http_tls_shaping import foreign_tls_peer


def test_fresh_docker_https_gets_complete_target_resp_without_a_timeout():
    with foreign_tls_peer() as (url, seen):
        target = urlsplit(url)
        with DockerEngineClient(target.hostname, target.port, transport="tls", timeout=0.15, insecure=True) as client:
            with pytest.raises(DockerEngineConnectionError) as failed:
                client.request("GET", "/_ping")
    assert len(seen) == 1 and int.from_bytes(seen[0][3:5], "big") == 266
    assert exception_protocol_evidence(failed.value) == "resp_unknown_command"


def test_explicit_docker_https_factory_stays_authoritative():
    calls = []

    class Custom:
        def __init__(self, *args, **kwargs):
            calls.append((args, kwargs))

        def close(self):
            pass

    with DockerEngineClient("qa.invalid", 2376, transport="tls", timeout=1, https_connection_cls=Custom) as client:
        assert isinstance(client._connection(), Custom)
    assert len(calls) == 1


def test_explicit_standard_https_factory_is_not_replaced(monkeypatch):
    import http.client

    from redposture_core.clients import docker_engine

    monkeypatch.setattr(docker_engine, "https_connection", lambda *a, **k: pytest.fail("explicit factory replaced"))
    with DockerEngineClient(
        "qa.invalid", 2376, transport="tls", timeout=1, https_connection_cls=http.client.HTTPSConnection
    ) as client:
        assert type(client._connection()) is http.client.HTTPSConnection
