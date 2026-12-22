"""A product of several assets, launched through the real CLI: each asset's floor on its own address."""

import json

import pytest

pytestmark = pytest.mark.integration

ESTATE = {
    "name": "estate", "description": "Product of several assets", "component_type": "api-backend",
    "product_family": "estate", "scenario_type": "blackbox",
    "environments": {
        "default_tier": "prod",
        "prod": {"rules": "controlled-write", "addresses": {
            "site": "https://example.test", "admin": "https://admin.example.test/panel", "cache": "10.1.2.3"}},
        "stage": {"rules": "full", "addresses": {"admin": "https://stage-admin.example.test/panel"}},
    },
    "assets": [
        {"id": "site", "required_checks": [{"id": "AUTH-site", "skill": "auth", "scope": "login"}],
         "explore": [{"id": "XPL-site-xss", "skill": "xss", "scope": "search"}]},
        {"id": "admin", "required_checks": [{"id": "IDOR-admin", "skill": "idor", "scope": "roles"}]},
        {"id": "cache", "required_checks": [{"id": "NET-cache", "skill": "network-services", "scope": "cache"}]},
    ],
    "exclude": ["*.example.test"],
    "schema_urls": {},
}


def _armed(isolated_dast, run_id, *, tier, rules, hosts=""):
    isolated_dast.run("snapshot", "--run-id", run_id, "--type", "deep", "--stand", tier, "--target", "estate",
                      "--tier", tier, "--env-rules", rules, "--hosts", hosts)
    isolated_dast.run("plan-build", run_id)
    run = isolated_dast.history_dir / "runs" / run_id
    plan = json.loads((run / "plan" / "check-plan.json").read_text())
    resolved = json.loads((run / "snapshot" / "resolved-target.json").read_text())
    context = json.loads((run / "snapshot" / "target-context.json").read_text())
    return plan, resolved, context


def test_production_run_plans_every_assets_floor_on_its_own_address(isolated_dast):
    isolated_dast.add_target("estate", ESTATE)
    plan, resolved, context = _armed(isolated_dast, "estate-prod", tier="prod", rules="controlled-write")

    assert sorted((row["id"], row["target"]) for row in plan["floor"]) == [
        ("AUTH-site", "https://example.test"),
        ("IDOR-admin", "https://admin.example.test/panel"),
        ("NET-cache", "10.1.2.3"),
    ]
    assert [(row["id"], row["target"]) for row in plan["explore"]] == [("XPL-site-xss", "https://example.test")]
    assert resolved["addresses"] == ESTATE["environments"]["prod"]["addresses"]
    assert resolved["target_host"] == ""
    assert context["environment"]["addresses"] == ESTATE["environments"]["prod"]["addresses"]


def test_a_stage_run_tests_only_the_assets_the_stage_addresses(isolated_dast):
    isolated_dast.add_target("estate", ESTATE)
    plan, resolved, _context = _armed(isolated_dast, "estate-stage", tier="stage", rules="full")

    assert [(row["id"], row["target"]) for row in plan["floor"]] == [
        ("IDOR-admin", "https://stage-admin.example.test/panel")]
    assert resolved["target_host"] == "https://stage-admin.example.test/panel"


def test_a_named_scope_narrows_the_run_to_the_assets_it_names(isolated_dast):
    isolated_dast.add_target("estate", ESTATE)
    plan, resolved, _context = _armed(
        isolated_dast, "estate-narrow", tier="prod", rules="controlled-write", hosts="admin.example.test")

    assert [(row["id"], row["target"]) for row in plan["floor"]] == [("IDOR-admin", "https://admin.example.test/panel")]
    assert resolved["addresses"] == {"admin": "https://admin.example.test/panel"}
