"""Several principals of one privilege: `account_low` binds the declared primary, `accounts` hands a check all."""

import pytest
from dastlib.workflow import skill_arguments

TWO_TENANTS = (
    {"key": "tenant-a@prod", "privilege": "low", "role": "customer", "primary": True},
    {"key": "tenant-b@prod", "privilege": "low", "role": "customer of another tenant", "primary": False},
    {"key": "admin@prod", "privilege": "high", "role": "ADMIN", "primary": False},
)


def _argument(name, accounts):
    values = skill_arguments.run_values(target="https://example.com", callback={}, accounts=accounts)
    return skill_arguments.ARGUMENT_SOURCES[name].read(values)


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
    values = skill_arguments.run_values(target="https://example.com", callback={},
                                        excluded=("*.example.com", "help.example.org"))
    assert skill_arguments.ARGUMENT_SOURCES["excluded_hosts"].read(values).splitlines() == [
        "*.example.com", "help.example.org"]


@pytest.mark.parametrize("name", ["accounts", "excluded_hosts", "auth_methods"])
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
