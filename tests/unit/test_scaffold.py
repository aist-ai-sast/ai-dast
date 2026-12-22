from dastlib import scaffold
from dastlib.registry.target_catalog import build_target_catalog
from dastlib.registry.target_spec import TargetSpec
from dastlib.scenarios.registry import launch_requirements_for


def test_scaffold_contains_placeholders_without_inventing_security_checks_or_organisation_values():
    spec = scaffold.scaffold_target_spec(
        "acme-api", component_type="api-backend", product_family="acme", scenario_type="blackbox"
    )

    assert spec["name"] == "acme-api"
    assert spec["product_family"] == "acme"
    assert spec["scenario_type"] == "blackbox"
    assert spec["environments"]["default_tier"] == "test"
    # A deployed product's checks live on its assets, so the skeleton offers one placeholder asset with no
    # checks invented on it, addressed on the default tier, and no target-level rows.
    assert spec["environments"]["test"] == {"rules": "full", "addresses": {"app": "https://REPLACE-ME.example"}}
    assert spec["assets"] == [{"id": "app", "required_checks": [], "explore": []}]
    assert "required_checks" not in spec
    assert "explore" not in spec
    assert spec["auth"] == {"methods": [], "accounts": []}
    defaulted = scaffold.scaffold_target_spec("another-api")
    assert defaulted["product_family"] == "another-api"
    assert defaulted["component_type"] == "api-backend"
    assert "scenario_type" not in defaulted
    # A perimeter spec has no assets to address: its tier carries rules only, and its rows stay at target level.
    network = scaffold.scaffold_target_spec("estate", scenario_type="network")
    assert network["environments"]["test"] == {"rules": "full"}
    assert "assets" not in network
    assert network["required_checks"] == []
    assert network["explore"] == []


def test_integration_scaffold_exposes_a_catalog_entry_without_enabling_execution():
    spec = scaffold.scaffold_target_spec("public-api", scenario_type="blackbox", integration=True)
    spec["description"] = "Public catalog under investigation"
    spec["environments"]["test"]["addresses"] = {"app": "https://catalog.example.test"}
    spec["assets"][0]["required_checks"] = [{"id": "PUBLIC", "skill": "web-vuln-hunter", "scope": "public endpoints"}]
    catalog, refusals = build_target_catalog(
        [TargetSpec.from_mapping(spec)], allowed_target_ids=["public-api"],
        resolve_launch_requirements=launch_requirements_for,
    )
    assert not refusals
    assert len(catalog) == 1
    assert not catalog[0].autonomous_ready
