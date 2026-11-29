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
    assert spec["required_checks"] == []
    assert spec["explore"] == []
    assert spec["auth"] == {"methods": [], "accounts": []}
    defaulted = scaffold.scaffold_target_spec("another-api")
    assert defaulted["product_family"] == "another-api"
    assert defaulted["component_type"] == "api-backend"
    assert "scenario_type" not in defaulted


def test_integration_scaffold_exposes_a_catalog_entry_without_enabling_execution():
    spec = scaffold.scaffold_target_spec("public-api", scenario_type="blackbox", integration=True)
    spec["description"] = "Public catalog under investigation"
    spec["environments"]["test"]["host"] = "https://catalog.example.test"
    spec["required_checks"] = [{"id": "PUBLIC", "skill": "web-vuln-hunter", "scope": "public endpoints"}]
    catalog, refusals = build_target_catalog(
        [TargetSpec.from_mapping(spec)], allowed_target_ids=["public-api"],
        resolve_launch_requirements=launch_requirements_for,
    )
    assert not refusals
    assert len(catalog) == 1
    assert not catalog[0].autonomous_ready
