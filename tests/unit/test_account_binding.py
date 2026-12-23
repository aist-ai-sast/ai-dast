"""Several principals of one privilege: `account_low` binds the declared primary, `accounts` hands a check all."""

import json

import pytest
from dastlib.domain.agent_execution_models import AgentEngagementBoundary
from dastlib.domain.runbook_artifact_models import PreparedResource
from dastlib.workflow import skill_arguments

TWO_TENANTS = (
    {"key": "tenant-a@prod", "privilege": "low", "role": "customer", "primary": True},
    {"key": "tenant-b@prod", "privilege": "low", "role": "customer of another tenant", "primary": False},
    {"key": "admin@prod", "privilege": "high", "role": "ADMIN", "primary": False},
)


def _argument(name, accounts):
    values = skill_arguments.run_values(target="https://example.com", callback={}, accounts=accounts)
    return skill_arguments.ARGUMENT_SOURCES[name].read(values)


@pytest.mark.parametrize(("granted", "bound"), [
    ("full", "full"), ("controlled-write", "controlled-write"), ("", "read-only"),
])
def test_a_check_is_handed_the_rules_its_job_was_granted(granted, bound):
    """A job granted no rules is handed the narrowest, so a write gate stays closed and the job still runs."""
    skill = "---\nname: ssrf\narguments: [target_url, env_rules]\n---\n"
    values = skill_arguments.run_values(target="https://example.com", callback={}, env_rules=granted)
    assert skill_arguments.invocation("ssrf", skill, values) == f"/checks:ssrf https://example.com {bound}"


def test_a_shared_privilege_binds_its_primary_account():
    assert _argument("account_low", TWO_TENANTS) == "tenant-a@prod"
    assert _argument("account_high", TWO_TENANTS) == "admin@prod"


def test_accounts_lists_every_principal_with_its_privilege_role_and_primary_mark():
    assert _argument("accounts", TWO_TENANTS).splitlines() == [
        "tenant-a@prod\tlow\tcustomer\tprimary",
        "tenant-b@prod\tlow\tcustomer of another tenant\t",
        "admin@prod\thigh\tADMIN\t",
    ]


def test_two_primaries_of_one_privilege_are_refused_rather_than_picked_by_order():
    both = tuple({**row, "primary": True} for row in TWO_TENANTS[:2])
    with pytest.raises(skill_arguments.SkillArgumentError, match="primary"):
        _argument("account_low", both)


def test_excluded_hosts_lists_the_engagements_exclusions_one_per_line():
    values = skill_arguments.run_values(
        target="https://example.com", callback={},
        boundary=AgentEngagementBoundary(excluded=["*.example.com", "help.example.org"]))
    assert skill_arguments.ARGUMENT_SOURCES["excluded_hosts"].read(values).splitlines() == [
        "*.example.com", "help.example.org"]


def test_a_job_s_scope_is_the_engagement_s_hosts_and_its_own_less_what_is_excluded():
    """A listed host outranks an exclusion, a host only the job names does not, and prose names no host."""
    values = skill_arguments.run_values(
        target="https://example.com", callback={},
        boundary=AgentEngagementBoundary(
            in_scope=["https://App.Example.com:8443/path", "10.0.0.5"], excluded=["*.example.com", "10.0.0.0/8"]),
        scope=("api.example.com", "other.test", "*.shop.test", "object access across users"),
    )
    assert skill_arguments.ARGUMENT_SOURCES["scope_hosts"].read(values).splitlines() == [
        "app.example.com", "10.0.0.5", "other.test"]
    assert skill_arguments.ARGUMENT_SOURCES["scope_roots"].read(values).splitlines() == ["shop.test"]


def test_the_resources_a_check_is_shown_state_who_owns_them_and_not_how_to_remove_them():
    row = PreparedResource(
        resource="bucket", kind="object", status="ready", resource_id="own-bucket", created_this_run=True,
        ownership_marker="run-marker", cleanup_runbook="remove.md")
    values = skill_arguments.run_values(target="https://example.com", callback={}, resources=(row,))
    shown = json.loads(skill_arguments.ARGUMENT_SOURCES["resources"].read(values))
    assert (shown["resource_id"], shown["created_this_run"]) == ("own-bucket", True)
    assert not {"ownership_marker", "cleanup_runbook"} & set(shown)


@pytest.mark.parametrize("name", ["accounts", "excluded_hosts", "auth_methods", "scope_hosts", "resources"])
def test_a_value_spanning_lines_is_read_through_dast_job_and_never_bound_into_the_invocation(name):
    """Two tenants are two lines: bound positionally they would break the one-line invocation, so a check
    declaring such a value in `arguments:` is refused with the command that reads it."""
    skill = f"---\nname: probe\narguments: [target_url, {name}]\n---\nbody\n"
    values = skill_arguments.run_values(target="https://example.com", callback={}, accounts=TWO_TENANTS)
    with pytest.raises(skill_arguments.SkillArgumentError, match=f"dast job {name}"):
        skill_arguments.invocation("probe", skill, values)


def test_the_accounts_a_run_holds_read_back_from_its_snapshot_without_a_keyless_row():
    snapshot = {"accounts": [*TWO_TENANTS, {"key": "", "privilege": "low"}]}
    assert [row.key for row in skill_arguments.resolved_accounts(snapshot)] == [
        "tenant-a@prod", "tenant-b@prod", "admin@prod"]
