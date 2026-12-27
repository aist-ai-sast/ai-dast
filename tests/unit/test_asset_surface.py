"""A deployed product's assets: each tier tests the assets it addresses, each with the checks declared on it."""

import sqlite3
from types import SimpleNamespace

import pytest
from dastlib.domain import plan_models
from dastlib.domain.launch_models import LaunchInvocation, RunPreparation
from dastlib.registry.target_spec import TargetSpec
from dastlib.run import plan_state
from dastlib.scenarios import fixed_host
from dastlib.scenarios.blackbox.spec_models import BlackboxTargetSpec
from pydantic import ValidationError

SPEC = {
    "name": "estate",
    "description": "multi-asset product",
    "component_type": "api-backend",
    "product_family": "estate",
    "scenario_type": "blackbox",
    "environments": {
        "default_tier": "prod",
        "prod": {"rules": "controlled-write", "addresses": {
            "site": "https://example.com", "admin": "https://admin.example.com", "cache": "10.1.2.3"}},
        "stage": {"rules": "full", "addresses": {"admin": "https://stage-admin.example.com"}},
    },
    "assets": [
        {"id": "site", "required_checks": [{"id": "AUTH-site", "skill": "auth", "scope": "login"}],
         "explore": [{"id": "XPL-site-xss", "skill": "xss", "scope": "search"}]},
        {"id": "admin", "required_checks": [{"id": "IDOR-admin", "skill": "idor", "scope": "roles"}]},
        {"id": "cache", "required_checks": [{"id": "REDIS-cache", "skill": "redis", "scope": "no auth"}]},
    ],
    "exclude": ["*.example.com"],
}


def _pairs(planned):
    return sorted((check.id, check.row.skill, check.address) for check in planned)


def test_each_check_is_planned_only_on_its_own_assets_address():
    spec = TargetSpec.from_mapping(SPEC)
    prod = spec.resolve_environment("", tier_override="prod")
    assert _pairs(fixed_host.declared_floor(spec, environment=prod)) == [
        ("AUTH-site", "auth", "https://example.com"),
        ("IDOR-admin", "idor", "https://admin.example.com"),
        ("REDIS-cache", "redis", "10.1.2.3"),
    ]
    assert _pairs(fixed_host.declared_menu(spec, environment=prod)) == [("XPL-site-xss", "xss", "https://example.com")]


def test_a_tier_tests_only_the_assets_it_addresses_with_the_same_floor():
    spec = TargetSpec.from_mapping(SPEC)
    stage = spec.resolve_environment("", tier_override="stage")
    assert _pairs(fixed_host.declared_floor(spec, environment=stage)) == [("IDOR-admin", "idor", "https://stage-admin.example.com")]


def test_a_named_scope_narrows_the_run_to_its_assets_and_keeps_an_unowned_host_without_a_floor():
    spec = TargetSpec.from_mapping(SPEC)
    narrowed = spec.resolve_environment(
        "", tier_override="prod", scope_hosts=("admin.example.com", "extra.example.net"))
    assert narrowed.addresses == {"admin": "https://admin.example.com"}
    assert narrowed.extra_hosts == ("extra.example.net",)
    assert _pairs(fixed_host.declared_floor(spec, environment=narrowed)) == [("IDOR-admin", "idor", "https://admin.example.com")]


SHARED_HOST = {**SPEC, "environments": {"default_tier": "prod", "prod": {"rules": "controlled-write", "addresses": {
    "site": "https://app.example.com", "api": "https://app.example.com/api", "cache": "10.1.2.3:6379"}}},
    "assets": [
        {"id": "site", "required_checks": [{"id": "AUTH-site", "skill": "auth", "scope": "login"}]},
        {"id": "api", "required_checks": [{"id": "IDOR-api", "skill": "idor", "scope": "objects"}]},
        {"id": "cache", "required_checks": [{"id": "REDIS-cache", "skill": "redis", "scope": "no auth"}]},
    ]}


def test_assets_sharing_a_host_both_stay_in_a_run_confined_to_their_own_addresses():
    """Phase 2 confines the run to the addresses Phase 0 armed: two assets on one host are both kept."""
    spec = TargetSpec.from_mapping(SHARED_HOST)
    prod = spec.resolve_environment("", tier_override="prod")
    confined = spec.resolve_environment("", tier_override="prod", scope_hosts=tuple(prod.addresses.values()))
    assert confined.addresses == prod.addresses
    assert _pairs(fixed_host.declared_floor(spec, environment=confined)) == [
        ("AUTH-site", "auth", "https://app.example.com"),
        ("IDOR-api", "idor", "https://app.example.com/api"),
        ("REDIS-cache", "redis", "10.1.2.3:6379"),
    ]


def test_ownership_follows_the_longest_path_and_the_port():
    spec = TargetSpec.from_mapping(SHARED_HOST)
    assert spec.asset_of("https://app.example.com/api/v1/users/7") == "api"
    assert spec.asset_of("https://app.example.com/login") == "site"
    assert spec.asset_of("app.example.com") == "site"
    assert spec.asset_of("10.1.2.3:6379") == "cache"
    assert spec.asset_of("10.1.2.3:7000") == ""


def test_a_named_host_on_another_port_is_another_stand_not_the_declared_one():
    spec = TargetSpec.from_mapping({**SPEC, "environments": {
        "default_tier": "test", "test": {"rules": "full", "addresses": {"admin": "127.0.0.1:7001"}}}})
    moved = spec.resolve_environment("", scope_hosts=("127.0.0.1:7002",))
    assert moved.addresses == {"admin": "127.0.0.1:7002"}


def test_a_named_host_stating_a_port_the_address_leaves_open_keeps_that_port():
    spec = TargetSpec.from_mapping({**SPEC, "environments": {
        "default_tier": "test", "test": {"rules": "full", "addresses": {"admin": "127.0.0.1", "site": "https://example.com"}}}})
    narrowed = spec.resolve_environment("", scope_hosts=("127.0.0.1:7002",))
    assert narrowed.addresses == {"admin": "127.0.0.1:7002"}
    assert narrowed.extra_hosts == ()


def test_a_schemeless_stand_keeps_the_declared_path_without_inventing_a_scheme():
    spec = TargetSpec.from_mapping({**SPEC, "environments": {
        "default_tier": "test", "test": {"rules": "full", "addresses": {"admin": "app.example.com/portal"}}}})
    moved = spec.resolve_environment("", scope_hosts=("other.example.net",))
    assert moved.addresses == {"admin": "other.example.net/portal"}


def test_a_single_asset_tier_takes_one_named_host_as_that_asset_elsewhere():
    spec = TargetSpec.from_mapping({**SPEC, "environments": {
        "default_tier": "stage", "stage": {"rules": "full", "addresses": {"admin": "https://stage-admin.example.com"}}}})
    moved = spec.resolve_environment("", scope_hosts=("other-stand.example.net",))
    assert moved.addresses == {"admin": "https://other-stand.example.net"}
    assert moved.host == "https://other-stand.example.net"


def test_a_tier_of_several_assets_has_no_single_host():
    spec = TargetSpec.from_mapping(SPEC)
    assert spec.resolve_environment("", tier_override="prod").host == ""


def test_the_asset_of_a_target_is_the_same_on_every_tier():
    spec = TargetSpec.from_mapping(SPEC)
    assert spec.asset_of("https://stage-admin.example.com/users") == "admin"
    assert spec.asset_of("https://admin.example.com/users") == "admin"
    assert spec.asset_of("https://unrelated.example.org") == ""


def test_the_spec_model_accepts_the_shape():
    BlackboxTargetSpec.model_validate(SPEC)


@pytest.mark.parametrize(("mutate", "message"), [
    (lambda spec: spec["environments"]["prod"].update(host="https://example.com"), "Extra inputs"),
    (lambda spec: spec["environments"]["prod"]["addresses"].update(ghost="https://g.example.com"), "ghost"),
    (lambda spec: spec["assets"].append({"id": "lonely"}), "lonely"),
    (lambda spec: spec["assets"][1]["required_checks"].append({"id": "AUTH-site", "skill": "auth"}), "unique"),
    (lambda spec: spec["assets"][0]["explore"].append({"skill": "cors", "scope": "x"}),
     r"explore\.\d+\.id\s+Field required"),
    (lambda spec: spec.update(exclude=["not a host!"]), "exclude"),
    (lambda spec: spec["environments"]["prod"]["addresses"].update(cache="10.1.2.0/24")
     or spec.update(exclude=["10.1.2.7"]), "ranges around"),
])
def test_the_spec_model_refuses_an_incoherent_surface(mutate, message):
    import copy

    spec = copy.deepcopy(SPEC)
    mutate(spec)
    with pytest.raises(ValidationError, match=message):
        BlackboxTargetSpec.model_validate(spec)


def test_two_accounts_of_one_privilege_on_a_tier_owe_exactly_one_primary():
    accounts = [{"ref": "tenant-a", "privilege": "low"}, {"ref": "tenant-b", "privilege": "low"}]
    with pytest.raises(ValidationError, match="primary"):
        BlackboxTargetSpec.model_validate({**SPEC, "auth": {"accounts": accounts}})
    accounts[0]["primary"] = True
    BlackboxTargetSpec.model_validate({**SPEC, "auth": {"accounts": accounts}})


class _History:
    """A history store holding one prior run of `estate` that gave AUTH-site a verdict."""

    def __init__(self, path):
        self.path = path
        connection = sqlite3.connect(path)
        connection.executescript(
            "CREATE TABLE runs(run_id TEXT, target TEXT, run_date TEXT);"
            "CREATE TABLE check_results(run_id TEXT, check_id TEXT);"
            "INSERT INTO runs VALUES ('r1', 'estate', '2026-12-01');"
            "INSERT INTO check_results VALUES ('r1', 'AUTH-site');"
        )
        connection.commit()
        connection.close()

    def connect(self):
        return sqlite3.connect(self.path)


def test_the_budget_defers_the_floor_row_tested_most_recently_so_the_next_run_starts_with_the_rest(tmp_path):
    spec = TargetSpec.from_mapping({**SPEC, "checks": {"max_per_run": 2}})
    prod = spec.resolve_environment("", tier_override="prod")
    history = _History(str(tmp_path / "h.db"))
    floor = plan_state._floor_rows(
        plan_state._PlanInputs.of(spec, prod, target_name="estate", history_db=history))
    plan_state._budget_worklist(floor, [], [], [], target_spec=spec, parameters={}, org_default=None)
    deferred = [row.id for row in floor if row.status == plan_models.PlanRowStatus.DEFERRED_ROTATION]
    assert deferred == ["AUTH-site"]


def test_a_prior_finding_is_retested_where_its_asset_lives_on_this_tier(monkeypatch):
    spec = TargetSpec.from_mapping(SPEC)
    prod = spec.resolve_environment("", tier_override="prod")
    placed = [
        plan_models.PlanRow(id="REG-admin", skill="idor", target="admin", status=plan_models.PlanRowStatus.PENDING,
                            origin=plan_models.PlanRowOrigin.REGRESSION),
        plan_models.PlanRow(id="REG-gone", skill="idor", target="https://stage-only.example.net",
                            status=plan_models.PlanRowStatus.OUT_OF_SCOPE, origin=plan_models.PlanRowOrigin.REGRESSION),
    ]
    monkeypatch.setattr(plan_state, "regression_items", lambda *_args, **_kwargs: [row.model_copy() for row in placed])
    rows = plan_state._regression_rows(
        plan_state._PlanInputs.of(spec, prod, target_name="estate", history_db=SimpleNamespace()),
        work_of=None, performable=None,
    )
    assert [(row.id, row.target) for row in rows] == [
        ("REG-admin", "https://admin.example.com"),
        ("REG-gone", "https://stage-only.example.net"),
    ]


def test_a_fixed_host_verdict_is_backed_only_by_its_own_agents_probes():
    """A verdict naming an asset is credited with ANY agent's probe of it; a fixed-host run's agents all probe
    the same few hosts, so its verdicts name none and each stays on its recording agent's evidence."""
    from dastlib.findings import agent_attribution
    from dastlib.scenarios.base import RecordedFinding

    spec = TargetSpec.from_mapping(SPEC)
    findings = [RecordedFinding(recorded_target="https://admin.example.com/users", check_id="IDOR-admin")]
    assert fixed_host.finding_assets(spec, workspace_dir="", findings=findings) == ("",)
    assert agent_attribution.verdict_assets([("https://admin.example.com/users", "IDOR-admin")],
                                       target_spec=spec, workspace_dir="") == {}


@pytest.mark.parametrize("named", ["go.example.com", "https://go.example.com"])
def test_a_named_host_the_target_excludes_is_refused_rather_than_armed(named):
    """Naming a host arms it, and an armed host outranks the exclusions, so a name may not widen past them."""
    spec = TargetSpec.from_mapping(SPEC)
    with pytest.raises(ValueError, match=r"excludes (https://)?go\.example\.com"):
        spec.resolve_environment("", tier_override="prod", scope_hosts=(named,))
    with pytest.raises(ValueError, match=r"excludes (https://)?go\.example\.com"):
        fixed_host.prepare_launch(
            spec, context=None, prepared=RunPreparation(addresses={"admin": "https://admin.example.com"}),
            invocation=LaunchInvocation(scope=named))
    assert spec.resolve_environment("", tier_override="prod", scope_hosts=("admin.example.com",)).addresses == {
        "admin": "https://admin.example.com"}
