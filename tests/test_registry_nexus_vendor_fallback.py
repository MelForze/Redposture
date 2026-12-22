"""A Nexus OCI connector remains Nexus when a proxy hides its REST API."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from redposture_core.modules.registry import actions
from tests.test_registry_vendor_transport_status import options


@pytest.fixture(autouse=True)
def restore_transport():
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    yield
    actions._THREAD_LOCAL_HTTP.state = previous


def _detect(monkeypatch, product, *, v2_status=401, v2_headers=None, rest_status=404, rest_body=b"", rest_headers=None):
    calls = []

    def request(_host, _port, method, path, _timeout, *, headers=None, **_kw):
        calls.append((method, path, headers))
        if path == "/v2/":
            return v2_status, b"{}", v2_headers or {}, None
        if path == "/service/rest/v1/status":
            return rest_status, rest_body, rest_headers or {}, None
        return 404, b"", {}, None

    monkeypatch.setattr(actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(timeout=1, retries=0),
        lifecycle_state=actions.RegistryLifecycleState(),
        credential=SimpleNamespace(username=None, password=None, token=None),
    )
    return actions.detect_registry(ctx, options(product)), calls


@pytest.mark.parametrize("product", ["nexus", "docker-registry"])
@pytest.mark.parametrize("status", [200, 401, 403, 404])
@pytest.mark.parametrize("rest_status", [401, 403, 404, 503])
def test_nexus_v2_server_banner_is_independent_of_status_route(monkeypatch, product, status, rest_status):
    result, calls = _detect(
        monkeypatch,
        product,
        v2_status=status,
        rest_status=rest_status,
        v2_headers={"server": "Nexus/3.72.0-04 (OSS)", "docker-distribution-api-version": "registry/2.0"},
    )
    assert result["is_nexus"] is True
    assert result["nexus_info"]["version"] == "3.72.0"
    assert result["is_registry"] is (product == "nexus")
    assert all(method == "GET" and not headers for method, _path, headers in calls)


@pytest.mark.parametrize("product", ["nexus", "docker-registry"])
@pytest.mark.parametrize("server", ["NotNexus/3.72.0", "nginx", "docs mention Nexus/3.72.0", ""])
def test_non_nexus_registry_does_not_inherit_a_vendor_from_text(monkeypatch, product, server):
    result, _ = _detect(
        monkeypatch,
        product,
        v2_headers={"server": server, "docker-distribution-api-version": "registry/2.0"},
    )
    assert result.get("is_nexus") is not True
    assert result["is_registry"] is (product == "docker-registry")


@given(st.text(max_size=200))
def test_banner_mentioned_inside_unrelated_server_is_not_vendor_proof(prefix):
    assert actions._nexus_status_info({"server": f"proxy [{prefix}] Nexus/3.72.0"}, {}) is None


_PAGE = (Path(__file__).parent / "fixtures/detection_pages/nexus-3.72.0.html").read_text()


@pytest.mark.parametrize(
    "wrapper",
    [
        "",
        "<!--{}-->",
        "<script>{}</script>",
        "<template>{}</template>",
        "<textarea>{}</textarea>",
        "<noscript>{}</noscript>",
    ],
)
def test_real_nexus_page_must_be_active_application_markup(wrapper):
    body = wrapper.format(_PAGE) if wrapper else _PAGE
    info = actions._nexus_application_info(body.encode())
    if wrapper:
        assert info is None
    else:
        assert info is not None and info["version"] == "3.72.0"


@pytest.mark.parametrize(
    "body",
    [
        "<title>Sonatype Nexus Repository</title>",
        _PAGE.replace("nexus-rapture-prod.js", "ordinary.js").replace("nexus-rapture-bundle.js", "ordinary.js"),
        _PAGE.replace("nexus-rapture-prod.css", "ordinary.css").replace("nexus-rapture-bundle.css", "ordinary.css"),
        _PAGE.replace("<title>Sonatype Nexus Repository</title>", "<title>Nexus documentation</title>"),
    ],
)
def test_title_or_one_asset_does_not_confirm_nexus(body):
    assert actions._nexus_application_info(body.encode()) is None


@pytest.mark.parametrize("product", ["nexus", "docker-registry"])
def test_status_hidden_by_proxy_uses_real_application_without_inventing_auth(monkeypatch, product):
    calls = []

    def request(_host, _port, method, path, _timeout, *, headers=None, **_kw):
        calls.append((method, path, headers))
        return (200, _PAGE.encode(), {"server": "nginx"}, None) if path == "/" else (404, b"", {}, None)

    monkeypatch.setattr(actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(timeout=1, retries=0),
        lifecycle_state=actions.RegistryLifecycleState(),
        credential=SimpleNamespace(username=None, password=None, token=None),
    )
    result = actions.detect_registry(ctx, options(product))
    assert result["is_nexus"] is True
    assert result["nexus_info"]["version"] == "3.72.0"
    assert result["is_registry"] is (product == "nexus")
    assert result["auth_required"] is None
    assert result["status"] == ("unknown_auth" if product == "nexus" else "not_registry")
    assert all(method == "GET" and not headers for method, _path, headers in calls)


@given(st.binary(max_size=4096))
def test_untrusted_markup_never_raises_or_matches_without_application_shape(body):
    assert actions._nexus_application_info(body) is None


@pytest.mark.parametrize("raw", ["3.73.0-01", "nonsense", "3.72", "3.72.0&broken=1"])
def test_ui_version_conflicts_never_choose_a_cve_release(raw):
    # Keep one original version while changing a separate live asset. An
    # invalid _v cannot be repaired by unrelated versions elsewhere in HTML.
    body = _PAGE.replace("nexus-rapture-prod.js?_v=3.72.0-04", "nexus-rapture-prod.js?_v=" + raw)
    info = actions._nexus_application_info(body.encode())
    assert info is not None
    if raw != "3.72.0&broken=1":
        assert "version" not in info
    else:
        assert info["version"] == "3.72.0"


@pytest.mark.parametrize("target", ["https://service.test/", "https://127.0.0.1/", "https://[::1]/"])
@pytest.mark.parametrize("product", ["nexus", "docker-registry"])
def test_https_targets_keep_default_port_and_scheme(product, target):
    from redposture_core.cli_args import parse_args
    from redposture_core.modules.registry.stage import build_registry_plan

    plan = build_registry_plan(parse_args([product, "-t", target]), product=product)
    jobs = list(plan.iter_target_specs())
    assert len(jobs) == 1 and jobs[0][2] == 443
    assert jobs[0][3].scheme == "https"


@pytest.mark.parametrize(
    "rest_header, expected", [("Nexus/3.72.0", "3.72.0"), ("Nexus", "3.72.0"), ("Nexus/3.73.0", None)]
)
def test_independent_banner_versions_must_agree(monkeypatch, rest_header, expected):
    result, _ = _detect(
        monkeypatch,
        "nexus",
        v2_headers={"server": "Nexus/3.72.0-04 (OSS)"},
        rest_status=200,
        rest_headers={"server": rest_header},
    )
    assert result["is_nexus"] is True
    assert result["nexus_info"].get("version") == expected


@settings(max_examples=500, deadline=None)
@given(
    prefix=st.lists(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-_", min_size=1, max_size=12), max_size=4),
    major=st.integers(3, 99),
    minor=st.integers(0, 999),
    patch=st.integers(0, 999),
    quote=st.sampled_from(["'", '"']),
)
def test_structural_ui_fuzz_preserves_mounts_quotes_and_exact_release(prefix, major, minor, patch, quote):
    version = f"{major}.{minor}.{patch}"
    mount = "/" + "/".join(prefix) if prefix else ""
    body = (
        "<HTML><HEAD><TITLE> Sonatype Nexus Repository </TITLE>"
        f"<LINK rel={quote}stylesheet{quote} href={quote}{mount}/static/nexus-rapture-bundle.css?_v={version}-01{quote}>"
        f"<SCRIPT src={quote}{mount}/static/nexus-rapture-bundle.js?_v={version}-01{quote}></SCRIPT>"
        "</HEAD><BODY></BODY></HTML>"
    )
    info = actions._nexus_application_info(body.encode())
    assert info is not None and info["version"] == version


@settings(max_examples=500, deadline=None)
@given(st.text(max_size=200))
def test_ui_documents_cannot_promote_escaped_examples_to_application(noise):
    from html import escape

    document = "<title>Sonatype Nexus Repository</title><article>" + escape(noise + _PAGE) + "</article>"
    assert actions._nexus_application_info(document.encode()) is None


@pytest.mark.parametrize("container", ["string", "object", "array"])
def test_json_strings_containing_app_examples_are_not_html_applications(container):
    snippet = (
        "<title>Sonatype Nexus Repository</title>"
        "<link rel='stylesheet' href='/static/nexus-rapture-bundle.css'>"
        "<script src='/static/nexus-rapture-bundle.js'></script>"
    )
    payload = snippet if container == "string" else {"example": snippet} if container == "object" else [snippet]
    assert actions._nexus_application_info(json.dumps(payload).encode()) is None


@pytest.mark.parametrize("product", ["nexus", "docker-registry"])
@pytest.mark.parametrize("banner", [False, True])
def test_real_nexus_bearer_connector_keeps_product_and_protocol_evidence_separate(monkeypatch, product, banner):
    # Captured from the official 3.72.0 DockerToken realm. /v2/token itself
    # is not Nexus-specific: an ordinary Distribution issuer can use it too.
    realm = "http://qa.invalid:5443/v2/token"
    headers = {
        "docker-distribution-api-version": "registry/2.0",
        "www-authenticate": f'Bearer realm="{realm}",service="{realm}"',
    }
    if banner:
        headers["server"] = "Nexus/3.72.0-04 (OSS)"
    row, _ = _detect(monkeypatch, product, v2_headers=headers, rest_status=400)
    assert row["is_registry"] is (banner if product == "nexus" else not banner)
    assert (row.get("is_nexus") is True) is banner
