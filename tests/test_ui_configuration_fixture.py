"""UI holdout content stays locked while newer config readers see typed empties."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

from scripts import discovery_ui_accuracy as ui


@pytest.mark.parametrize("product", ["kibana", "opensearch_dashboards"])
def test_locked_ui_fixture_models_all_selected_configuration_routes(product: str) -> None:
    case = next(c for c in ui.load()["cases"] if c["product"] == product and c["mode"] == "allowed")
    result = ui.run_case(case)
    assert result["status"] == "complete"
    assert ui.compare(case, result)["fn"] == ui.compare(case, result)["fp"] == 0
    expected_paths = {
        "/qa-ui/_alias",
        "/_snapshot",
        "/_cluster/state/metadata",
        *(
            {"/_ilm/policy", "/_slm/policy", "/_security/user", "/_security/role", "/_security/role_mapping"}
            if product == "kibana"
            else {
                "/_plugins/_security/api/internalusers",
                "/_plugins/_security/api/roles",
                "/_plugins/_security/api/rolesmapping",
            }
        ),
    }
    seen = set()
    for method, path in result["calls"]:
        query = parse_qs(urlsplit(path).query)
        backend_path = urlsplit(query["path"][0]).path
        if backend_path in expected_paths:
            assert method == "POST" and query["method"] == ["GET"]
            seen.add(backend_path)
    assert seen == expected_paths
    sources = {s["id"]: s for s in result["sources"]}
    for name in [
        "index_aliases",
        "snapshot_repositories",
        "stored_scripts",
        "security_users",
        "security_roles",
        "security_role_mappings",
    ]:
        assert sources["elastic." + name]["requested"] == 1
        assert sources["elastic." + name]["complete"] is True
    for name in ["lifecycle_policies", "snapshot_lifecycle_policies"]:
        assert sources["elastic." + name]["requested"] == (1 if product == "kibana" else 0)
        assert sources["elastic." + name]["complete"] is (product == "kibana")


@pytest.mark.parametrize("path", ["/_snapshot", "/_security/user", "/_cluster/state/metadata"])
def test_config_fixture_does_not_acknowledge_writes_as_pit_cleanup(path: str) -> None:
    case = next(c for c in ui.load()["cases"] if c["product"] == "kibana" and c["mode"] == "allowed")
    with pytest.raises(AssertionError):
        ui.UIHTTP(case)._backend("DELETE", path, b"")
