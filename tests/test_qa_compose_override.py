"""QA containers must not reuse names belonging to another fixture stack."""

from __future__ import annotations

import copy
import importlib.util
from pathlib import Path

import pytest


def _build_override(config: object, project: str) -> dict[str, object]:
    path = Path(__file__).resolve().parents[1] / "scripts" / "qa_compose_override.py"
    spec = importlib.util.spec_from_file_location("qa_compose_override", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_override(config, project)


def test_fixed_fixture_names_are_isolated_but_service_dns_stays_the_same() -> None:
    config = {
        "services": {
            "redis": {"container_name": "redposture-lab-redis", "image": "redis:7.4"},
            "api": {"image": "api:latest", "depends_on": ["redis"]},
        }
    }
    assert _build_override(config, "qa-123") == {
        "services": {
            "redis": {
                "container_name": "qa-123-redposture-lab-redis",
                "cpus": 4,
                "mem_limit": "8g",
            },
            "api": {"cpus": 4, "mem_limit": "8g"},
        }
    }
    assert config["services"]["api"]["depends_on"] == ["redis"]


def test_unnamed_heavy_services_receive_default_hard_caps() -> None:
    config = {
        "services": {
            "gitlab": {"image": "gitlab/gitlab-ee:latest", "ports": ["8080:80"]},
            "harbor": {"image": "goharbor/harbor-core:v2.11.1", "depends_on": ["database"]},
            "worker": {"image": "example/worker:latest", "container_name": "qa-worker"},
        }
    }
    before = copy.deepcopy(config)

    override = _build_override(config, "qa-heavy")["services"]

    assert override == {
        "gitlab": {"cpus": 4, "mem_limit": "8g"},
        "harbor": {"cpus": 4, "mem_limit": "8g"},
        "worker": {"container_name": "qa-heavy-qa-worker", "cpus": 4, "mem_limit": "8g"},
    }
    assert config == before


def test_existing_hard_resource_limits_are_preserved_and_zero_is_uncapped() -> None:
    config = {
        "services": {
            "direct-limits": {"cpus": 1.5, "mem_limit": "2g"},
            "deploy-limits": {"deploy": {"resources": {"limits": {"cpus": "0.75", "memory": "1g"}}}},
            "quota-and-cpuset": {"cpu_quota": 50000, "cpuset": "0-1", "mem_limit": "512m"},
            "quota-only": {"cpu_quota": 100000},
            "cpuset-only": {"cpuset": "0"},
            "shares-only": {"cpu_shares": 1024},
            "zero-limits": {
                "cpus": 0,
                "cpu_quota": "0",
                "mem_limit": "0",
                "deploy": {"resources": {"limits": {"cpus": "0", "memory": 0}}},
            },
        }
    }

    override = _build_override(config, "qa-limits")["services"]

    assert override["direct-limits"] == {}
    assert override["deploy-limits"] == {}
    assert override["quota-and-cpuset"] == {}
    assert override["quota-only"] == {"mem_limit": "8g"}
    assert override["cpuset-only"] == {"mem_limit": "8g"}
    assert override["shares-only"] == {"cpus": 4, "mem_limit": "8g"}
    assert override["zero-limits"] == {"cpus": 4, "mem_limit": "8g"}


def test_config_output_merge_keeps_unnamed_service_data_and_existing_caps(tmp_path: Path) -> None:
    import json
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    config = {
        "name": "fixture-project",
        "services": {
            "harbor": {
                "image": "goharbor/harbor-core:v2.11.1",
                "command": ["serve", "--fixture"],
                "environment": {"FIXTURE_MODE": "true"},
                "ports": [{"target": 8080, "published": "8080"}],
                "deploy": {"resources": {"limits": {"cpus": "1", "memory": "1g"}}},
                "depends_on": ["database"],
            },
            "gitlab": {
                "image": "gitlab/gitlab-ce:17.7.1-ce.0",
                "command": ["run", "--fixture"],
                "environment": {"FIXTURE_MODE": "true"},
            },
        },
    }
    before = copy.deepcopy(config)
    output = tmp_path / "compose-config.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(root / "scripts/qa_compose_override.py"),
            "--project",
            "qa-merged",
            "--config-output",
            str(output),
        ],
        input=json.dumps(config),
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )

    override = json.loads(proc.stdout)
    merged = json.loads(output.read_text(encoding="utf-8"))
    assert override["services"]["harbor"] == {}
    assert merged["services"]["harbor"] == config["services"]["harbor"]
    assert override["services"]["gitlab"] == {"cpus": 4, "mem_limit": "8g"}
    assert merged["services"]["gitlab"] == {
        **config["services"]["gitlab"],
        "cpus": 4,
        "mem_limit": "8g",
    }
    assert config == before


@pytest.mark.parametrize("replace_existing", [False, True])
def test_airflow_snapshot_uses_deterministic_auth_config_without_changing_anonymous_lab(replace_existing: bool) -> None:
    dags = {"type": "bind", "source": "/lab/dags", "target": "/opt/airflow/dags", "read_only": True}
    old_config = {"type": "bind", "source": "/lab/local.py", "target": "/opt/airflow/webserver_config.py"}
    config = {
        "services": {
            "airflow-auth": {
                "container_name": "redposture-lab-airflow-auth",
                "volumes": [dags, old_config] if replace_existing else [dags],
            },
            "airflow-anon": {"container_name": "redposture-lab-airflow-anon", "volumes": [old_config]},
        }
    }
    before = copy.deepcopy(config)
    override = _build_override(config, "qa-123")["services"]
    mounts = override["airflow-auth"]["volumes"]
    assert mounts == [
        dags,
        {
            "type": "bind",
            "source": str(Path(__file__).resolve().parent / "fixtures/airflow_golden_lab/webserver_config.py"),
            "target": "/opt/airflow/webserver_config.py",
            "read_only": True,
        },
    ]
    assert "volumes" not in override["airflow-anon"]
    assert config == before


@pytest.mark.parametrize("project", ["", "bad/name", "--bad", "has space"])
def test_invalid_project_name_is_rejected(project: str) -> None:
    with pytest.raises(ValueError, match="project name"):
        _build_override({"services": {}}, project)
