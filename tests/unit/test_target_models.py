import copy
import dataclasses
import json

import pytest
import yaml
from dastlib.domain import domain_base, resolved_target_models as resolved_target_models_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import plan_state as plan_state_mod, run_prep as run_prep_mod
from dastlib.scenarios import registry as scenarios_registry, registry as scenarios_registry_mod

from tests.helpers.alias_tables import assert_alias_table


def _resolves_every_skill(_skill):
    """A resolver that answers "yes, a check" for any name — these cases are about other rules.

    Named rather than defaulted in the validator: a resolver that could be omitted would disable the
    check-reference rule for every caller that forgot it, which is the escape this rule replaced.
    """
    return "/checks/any.md"


def _every_check_names_a_host(_skill):
    """A placement resolver that says every check binds a host — so each belongs on an asset.

    Named for the same reason as `_resolves_every_skill`: the validator takes no default for it.
    """
    return True


def _problems(payload, resolve_check_skill=_resolves_every_skill, check_names_host=_every_check_names_a_host):
    return targets_mod.validate_target_spec(
        payload,
        schema_path="",
        resolve_scenario_type=scenarios_registry.scenario_type_for,
        resolve_spec_model=scenarios_registry.resolve_spec_model,
        resolve_launch_requirements=scenarios_registry.launch_requirements_for,
        resolve_check_skill=resolve_check_skill,
        check_names_host=check_names_host,
    )


def _asset(*, required_checks=None, explore=None, asset_id="app"):
    """The one asset `_valid_target` declares, with the rows a case puts on it."""
    asset = {"id": asset_id, "required_checks": [{"id": "AUTH", "skill": "auth"}] if required_checks is None
             else required_checks}
    if explore is not None:
        asset["explore"] = explore
    return asset


def _valid_target(**overrides):
    target = {
        "name": "catalog-target",
        "description": "Target used by contract tests",
        "component_type": "api-backend",
        "product_family": "catalog",
        "environments": {"default_tier": "test", "test": {"rules": "full", "addresses": {"app": "https://test.invalid"}}},
        "assets": [_asset()],
    }
    target.update(overrides)
    return target


def _network_target(**overrides):
    """A perimeter spec: a tier with rules and no addresses, network checks and no assets."""
    target = {
        "name": "catalog-target",
        "description": "Target used by contract tests",
        "component_type": "api-backend",
        "product_family": "catalog",
        "scenario_type": "network",
        "environments": {"default_tier": "test", "test": {"rules": "full"}},
        "network_checks": [{"skill": "network-services"}],
    }
    target.update(overrides)
    return target


#: The parameter envelope an integration-enabled target declares — the schema the contract requires and
#: no parameters of its own. Spelled once: four cases need it and none of them is about its contents.
_INTEGRATION_PARAMETERS = {
    "schema": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "properties": {},
    },
    "defaults": {},
}


def _disabled_integration(**overrides):
    integration = {
        "enabled": False,
        "repository_keys": ["app"],
        "parameters": {"schema": {}, "defaults": {}},
        "autonomous": {"enabled": False},
    }
    integration.update(overrides)
    return integration


def test_local_only_target_remains_valid_without_integration_contract():
    assert _problems(_valid_target()) == []


def test_autonomous_target_requires_strict_inventory_and_eligibility_policy():
    integration = {
        "enabled": True,
        # The admission path (gateway.admission) refuses a target whose `scenarios` does not
        # name the scenario being launched, so a fixture without it does not represent a spec that
        # could ever run.
        "scenarios": ["autonomous"],
        "repository_keys": ["app"],
        "parameters": _INTEGRATION_PARAMETERS,
        "autonomous": {"enabled": True},
    }
    assert _problems(_valid_target(integration=integration))

    integration["autonomous"] = {
        "enabled": True,
        "inventory": {"source": "static", "stands": []},
        "eligibility": {
            "required_labels": {"autonomous": "approved"},
            "denied_labels": {"ownership": ["personal", "developer"]},
        },
    }
    assert _problems(_valid_target(integration=integration)) == []


def test_a_scenario_with_no_repository_and_no_stands_can_still_opt_into_an_unattended_launch():
    """The shape a network-scenario spec has, which the spec model used to refuse outright.

    A repository key answers which commit caused a run and a stand inventory names the hosts a run may be
    scanned on. Neither exists for a scenario whose surface changes in DNS, so requiring both of every
    integration-enabled target refused it a launch its own contract permits — and refused it in the spec
    model, before any admission code could ask the scenario. The requirement now follows the scenario's
    `launch_requirements()`.

    The second half is what keeps the relaxation from reaching scenarios that DO have both: a source-driven
    target still owes a repository key, and omitting it is still a problem.
    """
    integration = {
        "enabled": True,
        "scenarios": ["autonomous"],
        "parameters": _INTEGRATION_PARAMETERS,
        "autonomous": {"enabled": True},
    }
    estate = _network_target(
        required_checks=[],
        network_checks=[{"skill": "network-services"}],
        integration=integration,
    )
    assert _problems(estate) == []

    # Given everything else it owes — so the missing repository key is the only thing left to refuse.
    with_inventory = copy.deepcopy(integration)
    with_inventory["autonomous"] = {
        "enabled": True,
        "inventory": {"source": "static", "stands": []},
        "eligibility": {"required_labels": {"autonomous": "approved"}, "denied_labels": {}},
    }
    source_driven = _valid_target(sources=[{"repo": "app", "path": "src", "role": "core"}], integration=with_inventory)
    assert any("repository" in problem for problem in _problems(source_driven))


def test_a_malformed_integration_block_is_reported_rather_than_crashing_validation():
    """`validate_target_spec`'s contract is to RETURN problems, and one bad spec must not cost the others.

    `dast targets validate` with no name iterates every target, so a raise here loses the report for all of
    them; the gateway's startup check reaches the operator as a traceback instead of its stated refusal; and
    `_load_capability` catches `TargetSpecInvalid`, not `AttributeError`, so an integrator would be handed
    INTERNAL_ERROR where the code deliberately answers POLICY_DENIED.
    """
    for malformed in ("enabled", ["enabled"], 7):
        problems = _problems(_valid_target(integration=malformed))
        assert problems, f"a spec with integration={malformed!r} reported no problem"
        assert any("integration" in problem for problem in problems)


def test_a_declared_stand_pool_owes_an_eligibility_policy_whichever_scenario_declared_it():
    """The two facts are independent, and keying the requirement on the scenario alone let one through.

    Whether a scenario OWES an inventory is its own answer — the network scenario has no stands. But a spec
    that declares a pool anyway owes the filter that decides which of those stands an unattended run may
    select: `integration_eligibility_policy` builds an empty `StandEligibilityPolicy` from a missing block,
    and `filter_eligible_stands` then excludes nothing, so a stand labelled denied becomes selectable.
    """
    integration = {
        "enabled": True,
        "scenarios": ["autonomous"],
        "parameters": _INTEGRATION_PARAMETERS,
        "autonomous": {
            "enabled": True,
            "inventory": {"source": "static", "stands": []},
        },
    }
    declares_a_pool_and_no_filter = _network_target(
        required_checks=[],
        network_checks=[{"skill": "network-services"}],
        integration=integration,
    )

    problems = _problems(declares_a_pool_and_no_filter)

    assert any("eligibility" in problem for problem in problems)


def test_integration_contract_rejects_unknown_keys():
    integration = {
        "enabled": False,
        "repository_keys": ["app"],
        "parameters": {"schema": {"type": "object"}, "defaults": {}},
        "autonomous": {"enabled": False},
        "token": "must-never-be-accepted",
    }
    assert any("token" in problem for problem in _problems(_valid_target(integration=integration)))


def test_root_level_unknown_keys_are_rejected():
    """
    The root object is closed, not just the `integration` block. A typo in a root key used to
    pass validation silently and then be ignored by the engine, which reads as "configured".
    """
    assert any("enviroments" in problem for problem in _problems({**_valid_target(), "enviroments": {}}))


def test_target_tracker_accepts_reviewed_asset_bounded_queries():
    tracker = {
        "enabled": True,
        "assets": {"include_resolved_hosts": True, "aliases": ["Catalog API"]},
        "queries": [
            {
                "id": "open-security-issues",
                "purposes": ["dedup", "regression"],
                "skill": "web-vuln-hunter",
                "require_asset_match": True,
                "jql": "project = SEC AND ${asset_clause} ${key_clause} AND statusCategory != Done",
            }
        ],
    }

    assert _problems(_valid_target(tracker=tracker)) == []


def test_regression_tracker_query_cannot_be_unbounded():
    tracker = {
        "queries": [
            {
                "id": "all-open-security-issues",
                "purposes": ["regression"],
                "jql": "project = SEC AND statusCategory != Done",
            }
        ]
    }

    problems = _problems(_valid_target(tracker=tracker))

    assert any("must require an asset match" in problem for problem in problems)


def test_regression_tracker_query_owes_the_check_that_re_tests_its_issues():
    """A re-test row reaches a runner as one methodology bound to one asset, and a Jira issue records
    no work this engine performed — so a regression query that names no check produces a row nothing
    can run. Refused where the spec's author is, rather than mid-run at packet build.

    A `dedup` query owes nothing: it compares text and runs no check at all.
    """
    regression = {
        "queries": [
            {
                "id": "open-security-issues",
                "purposes": ["regression"],
                "require_asset_match": True,
                "jql": "project = SEC AND ${asset_clause} ${key_clause}",
            }
        ]
    }

    problems = _problems(_valid_target(tracker=regression))
    assert any("must name the check that re-tests its issues" in problem for problem in problems)

    dedup_only = {"queries": [{**regression["queries"][0], "purposes": ["dedup"]}]}
    # The whole validator answer, not one substring: the tolerance under test lives in the section
    # walker's own `owes_a_check` flag, whose refusal names no check and would slip past a narrower
    # assertion while every shipped dedup query stopped validating.
    assert _problems(_valid_target(tracker=dedup_only)) == []


def test_a_declared_check_name_is_refused_when_padding_would_make_it_bind_nowhere():
    """Every resolver strips before looking a check up, while the packet builder keys a row's
    methodology text by the row's raw value — so a padded name arms clean, settles clean, and then
    refuses the whole check job. Refused on each of the four sections that declare a check.
    """
    padded = " cors "
    assert any("required_checks skill" in problem for problem in _problems(
        _valid_target(assets=[_asset(required_checks=[{"id": "AUTH", "skill": padded}])])))
    assert any("explore skill" in problem for problem in _problems(
        _valid_target(assets=[_asset(explore=[{"id": "XPL-cors", "skill": padded, "scope": "everything"}])])))

    tracker = {
        "queries": [
            {
                "id": "open-security-issues",
                "purposes": ["regression"],
                "require_asset_match": True,
                "jql": "project = SEC AND ${asset_clause} ${key_clause}",
                "skill": padded,
            }
        ]
    }
    assert any("tracker query skill" in problem for problem in _problems(_valid_target(tracker=tracker)))

    network = _network_target(network_checks=[{"id": "NET-X", "skill": padded}])
    assert any("network_checks skill" in problem for problem in _problems(network))


def test_a_check_row_that_names_an_empty_skill_is_refused_by_name():
    """`skill: ""` passes the model's own `str` field, so this is the one refusal standing between a
    hand-edited spec and a floor row that settles `cannot-perform` on every run with nobody told why.

    Asserted on each section the walker holds to it, not one: the obligation is a per-section flag, so
    a section dropped from the table reads as protected while its rows stop being judged.
    """
    problems = _problems(_valid_target(assets=[_asset(required_checks=[{"id": "AUTH", "skill": ""}])]))
    assert any("'AUTH' names no skill" in problem for problem in problems)

    blank = {"id": "XPL-blank", "skill": "", "scope": "everything"}
    explore = _problems(_valid_target(assets=[_asset(explore=[blank])]))
    assert any("explore:" in problem and "names no skill" in problem for problem in explore)

    network = _network_target(network_checks=[{"id": "NET-X", "skill": ""}])
    assert any("'NET-X' names no skill" in problem for problem in _problems(network))


def test_a_tracker_block_that_is_not_a_mapping_is_reported_rather_than_raised():
    """Spec validation runs over the raw payload whether or not the model accepted it, so a reader
    that assumes the shape turns `dast targets validate` into a traceback instead of the list of
    problems its author needs — including the one saying the tracker block is wrong.
    """
    for malformed in ("yes", ["open-security-issues"], 7):
        problems = _problems(_valid_target(tracker=malformed))
        assert problems, f"a tracker block of {malformed!r} was accepted"


def test_asset_bounded_tracker_query_owes_the_mechanical_placeholder():
    tracker = {
        "queries": [
            {
                "id": "recent-security-issues",
                "purposes": ["dedup"],
                "require_asset_match": True,
                "jql": "project = SEC AND updated >= -400d",
            }
        ]
    }

    problems = _problems(_valid_target(tracker=tracker))

    assert any("must contain ${asset_clause}" in problem for problem in problems)


def test_asset_bounded_tracker_query_owes_the_key_attribution_placeholder():
    tracker = {
        "queries": [
            {
                "id": "recent-security-issues",
                "purposes": ["dedup"],
                "require_asset_match": True,
                "jql": "project = SEC AND ${asset_clause} ORDER BY updated DESC",
            }
        ]
    }

    problems = _problems(_valid_target(tracker=tracker))

    assert any("must contain ${key_clause}" in problem for problem in problems)


def test_enabled_tracker_is_refused_before_arming_when_it_cannot_resolve_any_asset_terms():
    """A reviewed JQL template is not runnable when the target disables both runtime sources and
    declares no alias; target validation must stop that configuration before a monthly run is armed."""
    tracker = {
        "enabled": True,
        "assets": {
            "include_resolved_hosts": False,
            "include_selected_assets": False,
            "aliases": [],
        },
        "queries": [
            {
                "id": "active-security-issues",
                "purposes": ["dedup", "regression"],
                "skill": "web-vuln-hunter",
                "require_asset_match": True,
                "jql": "project = SEC AND ${asset_clause} ${key_clause} AND statusCategory != Done",
            }
        ],
    }

    problems = _problems(_valid_target(tracker=tracker))

    assert any("must resolve asset terms" in problem for problem in problems)


def test_unknown_scenario_is_refused_before_a_run_can_choose_the_wrong_contract():
    problems = _problems(_valid_target(scenario_type="not-a-scenario"))
    assert any("no target-spec model implements" in problem for problem in problems)


def test_aws_regions_must_be_a_list_before_snapshot_iterates_them():
    payload = _valid_target(
        environments={"default_tier": "test", "aws_discovery": {"regions": "us-east-1"}, "test": {}}
    )
    assert any("aws_discovery/regions" in problem for problem in _problems(payload))


def test_aws_discovery_service_names_must_be_strings_before_snapshot_calls_string_methods():
    payload = _valid_target(
        environments={
            "default_tier": "test",
            "aws_discovery": {"cluster_glob": 7, "version_service": 9},
            "test": {},
        }
    )
    problems = _problems(payload)
    assert any("cluster_glob" in problem for problem in problems)
    assert any("version_service" in problem for problem in problems)


def test_stand_ids_must_be_strings_before_stand_selection_builds_the_candidate_pool():
    payload = _valid_target(
        environments={"default_tier": "test", "test": {"stands": [7], "addresses": {"app": "https://{stand}"}}}
    )
    assert any("stands/0" in problem for problem in _problems(payload))


def test_malformed_repository_keys_are_reported_instead_of_crashing_validation():
    payload = _valid_target(
        integration={
            "enabled": False,
            "repository_keys": [{}],
            "parameters": {"schema": {}, "defaults": {}},
            "autonomous": {"enabled": False},
        }
    )
    assert any("repository_keys/0" in problem for problem in _problems(payload))


def test_malformed_denied_labels_are_reported_instead_of_crashing_validation():
    payload = _valid_target(
        integration={
            "enabled": False,
            "repository_keys": ["app"],
            "parameters": {"schema": {}, "defaults": {}},
            "autonomous": {
                "enabled": False,
                "eligibility": {"required_labels": {"autonomous": "approved"}, "denied_labels": {"owner": [{}]}},
            },
        }
    )
    assert any("denied_labels/owner/0" in problem for problem in _problems(payload))


def test_inventory_labels_must_be_strings_before_eligibility_compares_them():
    payload = _valid_target(
        integration={
            "enabled": False,
            "repository_keys": ["app"],
            "parameters": {"schema": {}, "defaults": {}},
            "autonomous": {
                "enabled": False,
                "inventory": {
                    "source": "static",
                    "stands": [{"id": "s1", "labels": {"autonomous": True}, "source_commits": {"app": "a" * 40}}],
                },
            },
        }
    )
    assert any("labels/autonomous" in problem for problem in _problems(payload))


def test_dynamic_default_labels_must_be_strings_before_they_enter_each_candidate():
    payload = _valid_target(
        integration={
            "enabled": False,
            "repository_keys": ["app"],
            "parameters": {"schema": {}, "defaults": {}},
            "autonomous": {
                "enabled": False,
                "inventory": {
                    "source": "dynamic",
                    "dynamic": {
                        "tier": "test",
                        "resolver": "local-build",
                        "default_labels": {"autonomous": True},
                    },
                },
            },
        }
    )
    assert any("default_labels/autonomous" in problem for problem in _problems(payload))


def test_required_labels_must_be_strings_before_eligibility_compares_them():
    payload = _valid_target(
        integration={
            "enabled": False,
            "repository_keys": ["app"],
            "parameters": {"schema": {}, "defaults": {}},
            "autonomous": {
                "enabled": False,
                "eligibility": {"required_labels": {"autonomous": True}, "denied_labels": {}},
            },
        }
    )
    assert any("required_labels/autonomous" in problem for problem in _problems(payload))


def test_source_identity_requires_exactly_one_real_identity():
    for source in (
        {"repo": "app", "artifact": "bundle", "path": "src", "role": "core"},
        {"path": "src", "role": "core"},
    ):
        problems = _problems(_valid_target(scenario_type="source-driven", sources=[source]))
        assert any("exactly one of repo or artifact" in problem for problem in problems)


@pytest.mark.parametrize(
    ("payload", "problem_fragment"),
    [
        (_valid_target(name=""), "name must be non-empty"),
        (_valid_target(name="Bad_Name"), "name"),
        (_valid_target(product_family="-catalog"), "product_family"),
        (_valid_target(component_type="unknown-component"), "component_type"),
        (_valid_target(environments={"test": {"rules": "write-anything"}}), "rules"),
        (_valid_target(environments=[]), "environments"),
        (_valid_target(environments={"test": []}), "environments"),
        (
            _valid_target(environments={"test": {"stands": [], "addresses": {"app": "https://{stand}"}}}),
            "stands must contain at least one value",
        ),
        (
            _valid_target(environments={"test": {"stands": ["bad!"], "addresses": {"app": "https://{stand}"}}}),
            "stand is not a valid identifier",
        ),
        (
            _valid_target(environments={"test": {"stands": ["qa", "qa"], "addresses": {"app": "https://{stand}"}}}),
            "stands must contain unique values",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "inventory": {
                            "source": "static",
                            "stands": [{"id": "bad!", "labels": {}, "source_commits": {"app": "a" * 40}}],
                        },
                    }
                )
            ),
            "stand id is not a valid identifier",
        ),
        (
            # Whether a stand owes commits is the scenario's answer, not the stand model's: a commit-triggered
            # (source-driven) target ranks its stands on them.
            _valid_target(
                sources=[{"repo": "app", "path": "src", "role": "core"}],
                integration={
                    "enabled": True,
                    "scenarios": ["autonomous"],
                    "repository_keys": ["app"],
                    "parameters": _INTEGRATION_PARAMETERS,
                    "autonomous": {
                        "enabled": True,
                        "inventory": {"source": "static", "stands": [{"id": "test", "labels": {}}]},
                        "eligibility": {"required_labels": {"autonomous": "approved"}, "denied_labels": {}},
                    },
                },
            ),
            "every static stand declares source_commits — missing on: test",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "inventory": {
                            "source": "static",
                            "stands": [{"id": "qa", "labels": {}, "source_commits": {"app": "not-a-commit"}}],
                        },
                    }
                )
            ),
            "lowercase 40-character commits",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "inventory": {
                            "source": "dynamic",
                            "dynamic": {"tier": "test", "resolver": "local-build", "commit_repo": "bad!"},
                        },
                    }
                )
            ),
            "commit_repo is not a valid identifier",
        ),
        (
            _valid_target(
                integration=_disabled_integration(autonomous={"enabled": False, "inventory": {"source": "static"}})
            ),
            "static inventory must declare stands",
        ),
        (
            _valid_target(
                integration=_disabled_integration(autonomous={"enabled": False, "inventory": {"source": "dynamic"}})
            ),
            "dynamic inventory must declare dynamic",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "eligibility": {"required_labels": {}, "denied_labels": {}},
                    }
                )
            ),
            "required_labels must not be empty",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "eligibility": {
                            "required_labels": {"autonomous": "approved"},
                            "denied_labels": {"owner": []},
                        },
                    }
                )
            ),
            "denied_labels.owner must not be empty",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "eligibility": {
                            "required_labels": {"autonomous": "approved"},
                            "denied_labels": {"owner": ["personal", "personal"]},
                        },
                    }
                )
            ),
            "denied_labels.owner must contain unique values",
        ),
        (
            _valid_target(integration=_disabled_integration(autonomous={"enabled": True})),
            "enabled autonomous integration requires inventory and eligibility",
        ),
        (
            _valid_target(integration=_disabled_integration(repository_keys=["bad!"])),
            "repository_keys is not a valid identifier",
        ),
        (
            _valid_target(integration=_disabled_integration(repository_keys=["app", "app"])),
            "repository_keys must contain unique values",
        ),
        (
            _valid_target(integration=_disabled_integration(repository_keys=["app", "app"])),
            "repository_keys must contain unique values",
        ),
        (
            _valid_target(integration=_disabled_integration(repository_keys=["bad!"])),
            "repository_keys is not a valid identifier",
        ),
        (
            _valid_target(integration=_disabled_integration(display_name="")),
            "display_name",
        ),
        (
            _valid_target(integration=_disabled_integration(display_name="x" * 256)),
            "display_name",
        ),
        (
            _valid_target(integration=_disabled_integration(scenarios=["autonomous", "autonomous"])),
            "scenarios must contain unique values",
        ),
        (
            _valid_target(integration=_disabled_integration(enabled=True)),
            "enabled integration must declare at least one scenario",
        ),
        (
            _valid_target(scenario_type="source-driven", sources=[], assets=[_asset(required_checks=[])]),
            "a deployed product owes a floor: declare required_checks on an asset",
        ),
        (
            _valid_target(scenario_type="blackbox", assets=[_asset(required_checks=[])]),
            "a deployed product owes a floor: declare required_checks on an asset",
        ),
        (
            _network_target(network_checks=[]),
            "network target must declare at least one network check",
        ),
        (_valid_target(source_pin=[{"method": "unknown"}]), "source_pin/0/method"),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "inventory": {
                            "source": "static",
                            "stands": [{"id": "qa", "labels": {}, "source_commits": {"app": "a" * 40}, "priority": -1}],
                        },
                    }
                )
            ),
            "priority",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "inventory": {
                            "source": "static",
                            "stands": [
                                {
                                    "id": "qa",
                                    "labels": {},
                                    "source_commits": {"app": "a" * 40},
                                    "priority": 100001,
                                }
                            ],
                        },
                    }
                )
            ),
            "priority",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "inventory": {
                            "source": "dynamic",
                            "dynamic": {"tier": "", "resolver": "local-build"},
                        },
                    }
                )
            ),
            "tier",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={
                        "enabled": False,
                        "inventory": {
                            "source": "dynamic",
                            "dynamic": {"tier": "test", "resolver": "unknown"},
                        },
                    }
                )
            ),
            "resolver",
        ),
        (
            _network_target(
                network_checks=[{"skill": "tls"}],
                network_scope={"default_limit": 0},
            ),
            "default_limit",
        ),
        (
            _network_target(
                network_checks=[{"skill": "tls"}],
                network_scope={"per_role_cap": 0},
            ),
            "per_role_cap",
        ),
        (
            _network_target(
                network_checks=[{"skill": "tls"}],
                network_scope={"recheck_after_days": 0},
            ),
            "recheck_after_days",
        ),
        (
            _network_target(
                network_checks=[{"skill": "tls"}],
                network_scope={"deep_recheck_after_days": 0},
            ),
            "deep_recheck_after_days",
        ),
        (
            _valid_target(regression={"cooldown_days": 0}),
            "cooldown_days",
        ),
        (
            _valid_target(regression={"max_rows_per_run": 0}),
            "max_rows_per_run",
        ),
        (
            _valid_target(regression={"cooldown": 14}),
            "regression",
        ),
        (_valid_target(auth={"methods": [{"type": "bearer"}]}), "auth/methods/0/id"),
        (_valid_target(auth={"methods": [{"id": "token"}]}), "auth/methods/0/type"),
        (_valid_target(auth={"accounts": [{"role": "admin"}]}), "auth/accounts/0/ref"),
        (
            _valid_target(scenario_type="source-driven", sources=[{"repo": "app", "role": "core"}]),
            "sources/0/path",
        ),
        (
            _valid_target(scenario_type="source-driven", sources=[{"repo": "app", "path": "src"}]),
            "sources/0/role",
        ),
        (_valid_target(assets=[_asset(required_checks=[{"skill": "auth"}])]), "assets/0/required_checks/0/id"),
        (_valid_target(assets=[_asset(required_checks=[{"id": "AUTH"}])]), "assets/0/required_checks/0/skill"),
        (_valid_target(assets=[_asset(explore=[{"id": "XPL-auth", "skill": "auth"}])]), "assets/0/explore/0/scope"),
        # Every exploration entry names the plan row it is worked under.
        (_valid_target(assets=[_asset(explore=[{"skill": "auth", "scope": "s"}])]), "assets/0/explore/0/id"),
        (
            _network_target(network_checks=[{}]),
            "network_checks/0/skill",
        ),
    ],
)
def test_each_cross_field_spec_declaration_refuses_its_invalid_business_state(payload, problem_fragment):
    assert any(problem_fragment in problem for problem in _problems(payload))


@pytest.mark.parametrize(
    ("payload", "problem_fragment"),
    [
        (
            _valid_target(auth={"methods": [{"id": "token", "type": "bearer", "token_url": 42}]}),
            "auth/methods/0/token_url",
        ),
        (
            _valid_target(auth={"accounts": [{"ref": "admin", "role": 42}]}),
            "auth/accounts/0/role",
        ),
        (
            _valid_target(scenario_type="source-driven", sources=[{"repo": "app", "path": 42, "role": "core"}]),
            "sources/0/path",
        ),
        (
            _valid_target(scenario_type="source-driven", sources=[{"repo": "app", "path": "src", "role": 42}]),
            "sources/0/role",
        ),
        (_valid_target(source_pin=[{"diff_paths": "src"}]), "source_pin/0/diff_paths"),
        (_valid_target(source_pin=[{"resolve_from": "app"}]), "source_pin/0/resolve_from"),
        (_valid_target(assets=[_asset(required_checks=[{"id": 42, "skill": "auth"}])]),
         "assets/0/required_checks/0/id"),
        (_valid_target(assets=[_asset(required_checks=[{"id": "AUTH", "skill": 42}])]),
         "assets/0/required_checks/0/skill"),
        (_valid_target(assets=[_asset(explore=[{"id": "XPL-x", "skill": 42, "scope": "target"}])]),
         "assets/0/explore/0/skill"),
        (_valid_target(assets=[_asset(explore=[{"id": 42, "skill": "xss", "scope": "target"}])]),
         "assets/0/explore/0/id"),
        (
            _network_target(
                network_checks=[{"skill": 42}],
            ),
            "network_checks/0/skill",
        ),
    ],
)
def test_target_admission_refuses_wrong_json_types_before_rows_reach_consumers(payload, problem_fragment):
    assert any(problem_fragment in problem for problem in _problems(payload))


@pytest.mark.parametrize(
    ("payload", "field_name"),
    [
        (_valid_target(scenario_type=None), "scenario_type"),
        (
            _valid_target(environments={"aws_discovery": {"cluster_glob": None}, "test": {}}),
            "cluster_glob",
        ),
        (_valid_target(environments={"test": {"rules": None}}), "rules"),
        (
            _valid_target(
                scenario_type="source-driven",
                sources=[{"repo": None, "path": "src", "role": "core"}],
            ),
            "repo",
        ),
        (_valid_target(assets=[_asset(required_checks=[{"id": "AUTH", "skill": "auth", "scope": None}])]), "scope"),
        (_valid_target(build={"setup": None}), "setup"),
        (_valid_target(integration=None), "integration"),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={"enabled": False, "inventory": {"source": "static", "stands": None}}
                )
            ),
            "stands",
        ),
        (
            _valid_target(
                integration=_disabled_integration(
                    autonomous={"enabled": False, "inventory": {"source": "dynamic", "dynamic": None}}
                )
            ),
            "dynamic",
        ),
    ],
)
def test_optional_schema_properties_reject_explicit_null_when_they_are_present(payload, field_name):
    problems = _problems(payload)
    assert any(field_name in problem and "must not be null" in problem for problem in problems)


def test_history_keeps_the_two_null_values_the_former_schema_explicitly_allowed():
    assert _problems(_valid_target(history={"last_image": None, "last_commit": None})) == []


def test_network_check_extras_keep_the_open_shape_the_former_schema_allowed():
    payload = _network_target(
        required_checks=[],
        network_checks=[{"skill": "network-tls", "id": None, "scope": None}],
    )
    assert _problems(payload) == []


def test_validation_reports_non_mapping_specs_and_duplicate_skill_names():
    assert _problems([]) == ["spec is not a mapping"]
    problems = targets_mod.validate_target_spec(
        _valid_target(),
        schema_path="",
        resolve_scenario_type=scenarios_registry.scenario_type_for,
        resolve_spec_model=scenarios_registry.resolve_spec_model,
        resolve_launch_requirements=scenarios_registry.launch_requirements_for,
        resolve_check_skill=_resolves_every_skill,
        check_names_host=_every_check_names_a_host,
        duplicate_skill_names=("auth",),
    )
    assert problems == ["skill basenames must be unique across the skill tree — duplicated: auth"]


def test_enabled_integration_is_rejected_when_its_defaults_do_not_satisfy_its_contract():
    integration = _disabled_integration(
        enabled=True,
        scenarios=["autonomous"],
        parameters={
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": False,
                "properties": {"depth": {"type": "string"}},
                "required": ["depth"],
            },
            "defaults": {},
        },
    )
    problems = _problems(_valid_target(integration=integration))
    assert any("integration:" in problem and "defaults" in problem for problem in problems)


def test_source_driven_model_rejects_network_scope():
    payload = _valid_target(
        scenario_type="source-driven",
        sources=[{"repo": "app", "path": "src", "role": "core"}],
        network_scope={"default_limit": 10},
    )
    assert any("network_scope" in problem for problem in _problems(payload))


def test_a_scenario_that_materialises_its_floor_may_omit_required_checks_entirely():
    """The relaxation's whole point, on the shape that has it, and on the shape that must not.

    `required_checks` moved to optional on the shared base so a scenario whose floor is generated per run stops
    carrying an empty list to satisfy a requirement it does not have. Passing `required_checks=[]` explicitly
    does not exercise that: the field is still present. Omitting the key is what fails if the base's default is
    reverted to a required field.

    The second half is what keeps the relaxation from reaching the scenarios that DO have a static floor —
    there the omission is a spec with no floor at all, and the audit would hold the run to nothing.
    """
    network = _network_target(network_checks=[{"skill": "network-tls"}])
    assert "required_checks" not in network
    assert _problems(network) == []

    # A deployed product's floor may live on an asset or at target level; omitting it from both is the
    # spec with no floor at all.
    source_driven = _valid_target(sources=[{"repo": "app", "path": "src", "role": "core"}])
    del source_driven["assets"][0]["required_checks"]
    assert "required_checks" not in source_driven
    assert any("a deployed product owes a floor" in problem for problem in _problems(source_driven))

    blackbox = _valid_target()
    del blackbox["assets"][0]["required_checks"]
    assert any("a deployed product owes a floor" in problem for problem in _problems(blackbox))


def test_network_model_rejects_source_material():
    payload = _network_target(
        required_checks=[],
        network_checks=[{"skill": "network-tls"}],
        sources=[{"repo": "app", "path": "src", "role": "core"}],
    )
    assert any("sources" in problem for problem in _problems(payload))


def test_network_model_rejects_source_pin_used_by_application_inventory():
    payload = _network_target(
        required_checks=[],
        network_checks=[{"skill": "network-tls"}],
        source_pin=[{"method": "version-endpoint", "endpoint": "GET /version", "repo": "app"}],
    )
    assert any("source_pin" in problem for problem in _problems(payload))


def test_blackbox_model_rejects_source_material():
    payload = _valid_target(
        scenario_type="blackbox",
        sources=[{"repo": "app", "path": "src", "role": "core"}],
    )
    assert any("sources" in problem for problem in _problems(payload))


#: A two-stand test tier with one account per privilege and a prod account beside them. Invented here:
#: no case may name a target this product really scans, so a registry edit cannot silently rewrite what
#: these assertions mean.
TWO_STAND_ACCOUNTS_SPEC = """\
name: twostand
description: Synthetic target whose test tier carries two stands.
component_type: spa-frontend
product_family: twostand
environments:
  default_tier: test
  test: {stands: [qa, qa2], addresses: {app: "https://{stand}.example.test"}, rules: full}
  prod: {addresses: {app: "https://live.example.test"}, rules: controlled-write}
auth:
  methods:
    - {id: form-login, type: form-login}
  accounts:
    - {ref: primary, privilege: high, tier: test, role: "owns the system the cross-tenant checks act in"}
    - {ref: secondary, privilege: low, tier: test, role: "second tenant"}
    - {ref: prod-primary, tier: prod, role: "our own prod account, controlled-write"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "the login gate"}
"""

#: Accounts an operator must place by hand (2FA / SSO / admin-managed), plus one store field the engine
#: does not classify as a credential.
OPERATOR_SUPPLIED_SPEC = """\
name: handheld
description: Synthetic target whose test accounts cannot be self-registered.
component_type: api-backend
product_family: handheld
environments:
  default_tier: test
  test: {addresses: {app: "https://handheld.example.test"}, rules: full}
auth:
  methods:
    - {id: session-2fa, type: form-login}
  accounts:
    - {ref: held-admin, privilege: high, tier: test, provisioning: operator-supplied, role: "admin behind 2FA"}
    - {ref: held-user, privilege: low, tier: test, provisioning: operator-supplied, role: "low-priv behind 2FA"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "the login gate"}
"""

#: The self-service control: the same shape with no `provisioning` marker, so its keys stay
#: provision-or-die.
SELF_SERVICE_SPEC = """\
name: selfserve
description: Synthetic target whose test accounts are self-registerable.
component_type: api-backend
product_family: selfserve
environments:
  default_tier: test
  # A fixed instance declared the way a tier that names no stands is declared — an address with no
  # `{stand}` in it. The case is about a tier with no stands to key accounts by.
  test: {addresses: {app: "https://selfserve.example.test"}, rules: full}
auth:
  methods:
    - {id: basic, type: basic}
  accounts:
    - {ref: serve-admin, privilege: high, tier: test, role: "administrator"}
    - {ref: serve-reporter, privilege: low, tier: test, role: "reporting user"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "the login gate"}
"""


def test_an_account_the_run_s_own_stand_lacks_is_reported_missing_for_provisioning(isolated_dast, tmp_path):
    """An account is an object on one stand, so what the store answers for one stand says nothing about
    another. The second tenant was provisioned on qa; a qa2 run must report it missing, because that is
    the fact the Phase-1 provisioning job applies on — and reading the qa secret instead is a run whose
    cross-tenant checks authenticate as nobody. Asserted on `prepare`'s payload, which is what the run
    actually carries."""
    isolated_dast.add_target("twostand", TWO_STAND_ACCOUNTS_SPEC)
    runtime = isolated_dast.load_runtime()
    store = tmp_path / "creds.json"
    store.write_text(
        json.dumps(
            {
                "primary@qa": {"email": "a@example.test", "secret": "x"},
                "primary@qa2": {"email": "a@example.test", "secret": "x"},
                "secondary@qa": {"email": "b@example.test", "secret": "y"},
            }
        ),
        encoding="utf-8",
    )
    settings = dataclasses.replace(runtime.settings, org={**runtime.settings.org, "creds_path": str(store)})

    def prepared(stand):
        return run_prep_mod.prepare(
            "twostand",
            tier="test",
            run_type="light",
            stand=stand,
            settings=settings,
            history_db=runtime.history_db(),
            load_valid_spec=runtime.load_valid_spec,
        )["auth"]

    on_qa, on_qa2 = prepared("qa"), prepared("qa2")

    assert on_qa["credentials_store"] == "read"
    assert on_qa["missing_account_refs"] == []
    assert on_qa2["missing_account_refs"] == ["secondary@qa2"]
    # The prod account belongs to the prod tier, so a test run neither needs it nor reports it missing.
    assert "prod-primary@qa2" not in on_qa2["missing_account_refs"]


def test_phase_zero_names_every_credentials_field_the_run_will_not_redact(isolated_dast, tmp_path):
    """The run's own answer about what its redactor covers, carried where the operator reads it before
    anything is written. A field this engine does not classify holds its value through every artifact the
    run publishes, so the Phase-0 payload names it by `entry.field` rather than reporting a count."""
    isolated_dast.add_target("handheld", OPERATOR_SUPPLIED_SPEC)
    runtime = isolated_dast.load_runtime()
    store = tmp_path / "creds.json"
    store.write_text(
        json.dumps(
            {
                "held-admin@test": {
                    "email": "qa@example.test",
                    "secret": "Y7-store-value-not-a-real-password",
                    "session_blob": "Y7-another-store-value",
                },
            }
        ),
        encoding="utf-8",
    )
    settings = dataclasses.replace(runtime.settings, org={**runtime.settings.org, "creds_path": str(store)})

    auth = run_prep_mod.prepare(
        "handheld",
        tier="test",
        run_type="light",
        stand="",
        settings=settings,
        history_db=runtime.history_db(),
        load_valid_spec=runtime.load_valid_spec,
    )["auth"]

    assert auth["credential_redaction"]["redacted_fields"] == ["secret"]
    assert auth["credential_redaction"]["unprotected_fields"] == ["held-admin@test.session_blob"]


def test_an_operator_supplied_account_is_recorded_unprovisionable_not_missing(isolated_dast, tmp_path):
    """An `operator-supplied` account a run cannot self-register (2FA / SSO / admin-managed) must NOT
    enter `missing_account_refs` — that list drives the Phase-1 provisioning job and its precondition
    gate, and an un-fillable key there kills the run. It belongs in `unprovisionable_account_refs`: the
    gap is recorded, the run proceeds, and the checks that need it settle inconclusive. A `self-service`
    account stays provision-or-die. Asserted on `prepare`'s payload, which is what the run carries."""
    isolated_dast.add_target("handheld", OPERATOR_SUPPLIED_SPEC)
    isolated_dast.add_target("selfserve", SELF_SERVICE_SPEC)
    runtime = isolated_dast.load_runtime()
    store = tmp_path / "creds.json"
    store.write_text("{}", encoding="utf-8")
    settings = dataclasses.replace(runtime.settings, org={**runtime.settings.org, "creds_path": str(store)})

    def auth(target):
        return run_prep_mod.prepare(
            target,
            tier="test",
            run_type="light",
            stand="",
            settings=settings,
            history_db=runtime.history_db(),
            load_valid_spec=runtime.load_valid_spec,
        )["auth"]

    # Both test accounts are declared `provisioning: operator-supplied`.
    held = auth("handheld")
    assert "held-admin@test" not in held["missing_account_refs"]
    assert "held-user@test" not in held["missing_account_refs"]
    assert set(held["unprovisionable_account_refs"]) == {"held-admin@test", "held-user@test"}

    # The self-service control: the same accounts with no `provisioning` marker stay provision-or-die.
    served = auth("selfserve")
    assert set(served["missing_account_refs"]) == {"serve-admin@test", "serve-reporter@test"}
    assert served["unprovisionable_account_refs"] == []

    # Store UNREADABLE (no creds file placed yet) — the commonest real case for an operator-supplied
    # account. The operator-supplied keys must still route to unprovisionable, never back into
    # missing_account_refs where they would kill the run at the Phase-1 gate.
    no_store = dataclasses.replace(runtime.settings, org={**runtime.settings.org, "creds_path": ""})
    unreadable = run_prep_mod.prepare(
        "handheld",
        tier="test",
        run_type="light",
        stand="",
        settings=no_store,
        history_db=runtime.history_db(),
        load_valid_spec=runtime.load_valid_spec,
    )["auth"]
    assert unreadable["credentials_store"] == "unreadable"
    assert "held-admin@test" not in unreadable["missing_account_refs"]
    assert set(unreadable["unprovisionable_account_refs"]) == {"held-admin@test", "held-user@test"}


def test_a_single_instance_tier_keys_its_own_accounts_without_a_stand_being_supplied(isolated_dast, tmp_path):
    """A tier that names one fixed host declares no stands, and an attended run supplies none. The
    administrator is an object on that instance, so the run must still name a key for it — otherwise
    every authenticated check has no credential it may use and nothing reports one missing, because the
    check-runner may only use keys `account_refs` names."""
    isolated_dast.add_target("selfserve", SELF_SERVICE_SPEC)
    runtime = isolated_dast.load_runtime()
    store = tmp_path / "creds.json"
    store.write_text("{}", encoding="utf-8")
    settings = dataclasses.replace(runtime.settings, org={**runtime.settings.org, "creds_path": str(store)})

    prepared = run_prep_mod.prepare(
        "selfserve",
        tier="test",
        run_type="light",
        stand="",
        settings=settings,
        history_db=runtime.history_db(),
        load_valid_spec=runtime.load_valid_spec,
    )
    payload = plan_state_mod.resolved_target_mod.resolved_target_payload(
        "selfserve", "fixture-run", prepared["stand"], load_spec=runtime.load_spec, run_type="light"
    )

    assert prepared["stand"] == "test"
    assert "serve-admin@test" in prepared["auth"]["missing_account_refs"]
    assert "serve-admin@test" in payload["account_refs"]


def test_a_run_reuses_explicit_external_credentials_without_reprovisioning(isolated_dast, tmp_path):
    spec = yaml.safe_load(SELF_SERVICE_SPEC)
    spec["auth"]["accounts"] = [{
        "ref": "customer", "credential_ref": "prepared-registration.customer", "tier": "test", "privilege": "low",
    }]
    isolated_dast.add_target("selfserve", spec)
    runtime = isolated_dast.load_runtime()
    credentials = tmp_path / "host-credentials.json"
    credentials.write_text(json.dumps({"prepared-registration.customer": {"password": "test-password"}}))
    settings = dataclasses.replace(runtime.settings, org={**runtime.settings.org, "creds_path": str(credentials)})
    prepared = run_prep_mod.prepare(
        "selfserve", tier="test", run_type="light", stand="", settings=settings,
        history_db=runtime.history_db(), load_valid_spec=runtime.load_valid_spec,
    )
    resolved = plan_state_mod.resolved_target_mod.resolved_target_payload(
        "selfserve", "fixture-run", prepared["stand"], load_spec=runtime.load_spec, run_type="light",
    )
    assert prepared["auth"]["missing_account_refs"] == []
    assert resolved["account_refs"] == ["prepared-registration.customer"]
    assert resolved["accounts"] == [
        {"key": "prepared-registration.customer", "privilege": "low", "role": "", "primary": False}
    ]
    assert runtime.load_valid_spec("selfserve").account_keys(stand="prod", tier="prod") == []


def test_required_operator_access_blocks_launch_until_credentials_are_supplied(isolated_dast, tmp_path):
    spec = yaml.safe_load(SELF_SERVICE_SPEC)
    spec["auth"]["accounts"] = [{
        "ref": "admin", "role": "administrator", "tier": "test",
        "required": True, "provisioning": "operator-supplied",
    }]
    isolated_dast.add_target("selfserve", spec)
    runtime = isolated_dast.load_runtime()
    credentials = tmp_path / "host-credentials.json"
    settings = dataclasses.replace(runtime.settings, org={**runtime.settings.org, "creds_path": str(credentials)})

    def prepare():
        return run_prep_mod.prepare(
            "selfserve", tier="test", run_type="light", settings=settings,
            history_db=runtime.history_db(), load_valid_spec=runtime.load_valid_spec,
        )

    for contents in ({}, {"admin@test": {}}, {"admin@test": {"email": "admin@example.test", "password": ""}}):
        credentials.write_text(json.dumps(contents))
        with pytest.raises(run_prep_mod.RunPrepRefused, match="required operator-supplied.*admin@test"):
            prepare()
    from dastlib.credentials_store import CredentialChanges, apply_credentials

    credentials.write_text("{}")
    apply_credentials(credentials, CredentialChanges(updates={"admin@test": {"password": "test-password"}}))
    assert prepare()["auth"]["unprovisionable_account_refs"] == []


def test_a_run_whose_stand_is_not_chosen_yet_demands_no_account_key(isolated_dast, tmp_path):
    """A multi-stand tier with no stand identifies no account. Naming one after the TIER would send the
    provisioning job at `primary@test`, a key no check-runner reads — while the same run publishes
    `primary@qa2` once its stand is resolved."""
    isolated_dast.add_target("twostand", TWO_STAND_ACCOUNTS_SPEC)
    runtime = isolated_dast.load_runtime()
    store = tmp_path / "creds.json"
    store.write_text("{}", encoding="utf-8")
    settings = dataclasses.replace(runtime.settings, org={**runtime.settings.org, "creds_path": str(store)})

    unresolved = run_prep_mod.prepare(
        "twostand",
        tier="test",
        run_type="light",
        stand="",
        settings=settings,
        history_db=runtime.history_db(),
        load_valid_spec=runtime.load_valid_spec,
    )

    assert unresolved["stand"] == ""
    assert unresolved["auth"]["missing_account_refs"] == []


RESOLVED_TARGET_SPEC = """\
name: resolved-web
description: A web target whose spec carries every block the resolved target records.
component_type: spa-frontend
product_family: resolved
environments:
  default_tier: prod
  prod: {addresses: {web: "https://resolved.example.test"}, rules: read-only}
auth:
  methods:
    - {id: server-local, type: form}
  accounts:
    - {ref: resolved-user, role: "standard user"}
sources:
  - {repo: portal, path: adminui, role: "admin UI source"}
depends_on:
  - {target: backing-service, why: "served by a running backing service"}
schema_urls: {}
assets:
  - id: web
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""


def test_the_resolved_target_snapshot_writes_is_the_one_the_model_reads_back(isolated_dast):
    """`snapshot` writes `resolved-target.json` from the spec; plan-build, the audit and the report read it back.

    The writer and the reader have to agree on every key: a block the model stops decoding, or an alias it
    spells differently from the writer, empties that block for every later consumer with no error.
    """
    isolated_dast.add_target("resolved-web", RESOLVED_TARGET_SPEC)
    run_dir = isolated_dast.arm("2026-08-20_prod_deep_resolved-web", "resolved-web")
    payload = isolated_dast.read_json(run_dir / "snapshot" / "resolved-target.json")

    resolved_target = resolved_target_models_mod.ResolvedTarget.model_validate(payload)

    assert resolved_target.target_name == "resolved-web"
    assert resolved_target.product_family == "resolved"
    assert resolved_target.sources[0].repo == "portal"
    assert resolved_target.depends_on[0].target == "backing-service"
    assert resolved_target.auth_methods[0].identifier == "server-local"
    assert resolved_target.addresses == {"web": "https://resolved.example.test"}
    assert resolved_target.model_dump(by_alias=True, exclude_unset=True) == payload


def test_resolved_target_drops_empty_rows_before_consumers_treat_them_as_real_sources(isolated_dast):
    """Malformed historical list entries must not become blank source/dependency/auth records."""
    resolved = resolved_target_models_mod.ResolvedTarget.model_validate(
        {
            "sources": [{}, {"repo": "app", "path": "src", "role": "core"}],
            "depends_on": [{}, {"target": "database", "why": "data"}],
            "auth_methods": [{}, {"id": "token", "type": "bearer"}],
        }
    )

    assert [source.repo for source in resolved.sources] == ["app"]
    assert [dependency.target for dependency in resolved.depends_on] == ["database"]
    assert [method.identifier for method in resolved.auth_methods] == ["token"]


def test_every_on_disk_spelling_of_the_resolved_target_rows_maps_to_its_attribute(isolated_dast):
    """The second module's alias table — same walk, its own spellings.

    `auth_methods[].type` is the one that reaches furthest with the least protection: every check-runner agent
    is told to authenticate from the resolved artifact's `auth_methods`, so dropping that alias leaves the agent
    with no method type while the artifact stays byte-identical and the suite stays green. Nothing asserted it
    before this table.
    """
    targets = resolved_target_models_mod

    assert_alias_table(
        domain_base.ArtifactModel,
        [targets.ResolvedTargetAuthMethod, targets.ResolvedTargetSourcePin],
        # The two that remain are the two whose on-disk name cannot be a field name: `id` and `type`
        # are builtins. Every other field is spelled once, on disk and in code alike.
        [
            "ResolvedTargetAuthMethod.identifier<-id",
            "ResolvedTargetAuthMethod.auth_type<-type",
        ],
    )


#: A locally-hosted UI whose source commit is pinned out of another repository's build file — the shape
#: that puts an auth method and a resolvable pin into the artifact a check-runner reads.
PINNED_UI_SPEC = """\
name: pinned-ui
description: Synthetic locally-served admin UI pinned to another repository's build file.
component_type: spa-frontend
product_family: pinned
environments:
  default_tier: local
  local: {addresses: {ui: "https://127.0.0.1:8123"}, rules: full}
auth:
  methods:
    - {id: server-local, type: form-login, note: "local admin session"}
    - {id: service-token, type: bearer, note: "token for the sample catalog API"}
  accounts:
    - {ref: pinned-admin, privilege: high, role: "instance administrator"}
repos:
  portal: portal
schema_urls: {}
source_pin:
  - repo: portal
    resolve_from: {repo: palette, file: release_versions.py, at: deployed-build-commit}
    resolve_pattern: 'PALETTE_REVISION\\s*=\\s*"([0-9a-f]{40})"'
    diff_paths: [labels, colors, preview]
    use: "record as this target's source-head and diff the set between runs"
assets:
  - id: ui
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""


def test_the_artifact_snapshot_writes_carries_the_auth_methods_and_pin_a_check_runner_reads(isolated_dast):
    """The written shape, on the one path that actually calls the converted models' `to_dict`.

    `from_spec` is the path snapshot uses, so the keys a check-runner authenticates from are asserted on
    the artifact the product actually writes.
    """
    isolated_dast.add_target("pinned-ui", PINNED_UI_SPEC)
    runtime = isolated_dast.load_runtime()
    spec = runtime.load_valid_spec("pinned-ui")

    payload = targets_mod.resolved_target_from_spec(
        spec,
        run_id="2026-08-04_local_deep_pinned-ui",
        generated_at="2026-08-04T00:00:00",
        scenario_type=scenarios_registry_mod.scenario_type_for(spec.to_dict()),
        run_type="deep",
        stand="local",
        tier="local",
        target_scope="https://127.0.0.1:8123",
        env_rules="full",
    ).model_dump(by_alias=True, exclude_unset=True)

    assert [method["type"] for method in payload["auth_methods"]], (
        "the resolved artifact carries no auth-method type, so a check-runner has nothing to authenticate with"
    )
    pin = payload["source_pin"]
    assert pin["repo"] and pin["diff_paths"], "the pin carries no repository or no scope for the diff"
    assert "resolve_from" in pin, "the artifact does not say where the commit is declared"
    # Keys this code does not model stay: the spec's own extras are what a later reader may know how to use.
    assert set(pin) >= {"repo", "diff_paths", "resolve_from"}


def test_a_malformed_diff_path_list_scopes_nothing_rather_than_the_whole_repository(isolated_dast):
    """`diff_paths` decides what a run's git diff is narrowed to, so a bad value must narrow to nothing.

    Change analysis diffs the target's source between this run's pin and the previous one, restricted to these
    paths. A blank entry, or a value that is not a list at all, would leave the restriction empty — and an
    empty restriction is not "no paths", it is "the whole repository", so every unrelated commit in a shared
    monorepo becomes this target's drift and steers the run's extra checks.
    """
    pin_of = resolved_target_models_mod.ResolvedTargetSourcePin.model_validate

    assert pin_of({"repo": "storefront", "diff_paths": "front_end"}).diff_paths == []
    assert pin_of({"repo": "storefront", "diff_paths": None}).diff_paths == []
    assert pin_of({"repo": "storefront", "diff_paths": ["front_end", "", None, "open"]}).diff_paths == [
        "front_end",
        "open",
    ]


def test_the_declared_reference_hint_reaches_change_analysis_in_the_shape_the_spec_wrote(isolated_dast):
    """The hint says where a commit is declared, and change analysis passes it on rather than reading into it.

    The target schema types it as an object (`{repo, file, at}`) and a real target carries it that way,
    under the spec's own key. Flattening or dropping it would make the run resolve its pin from
    somewhere the spec did not name, and attribute the diff to the wrong commit.
    """
    pin_of = resolved_target_models_mod.ResolvedTargetSourcePin.model_validate
    hint = {"repo": "core", "file": "conanfile.py", "at": "deployed-build-commit"}

    current = pin_of({"repo": "storefront", "resolve_from": hint})

    assert current.reference_payload() == hint
    assert current.model_dump(by_alias=True, exclude_unset=True) == {"repo": "storefront", "resolve_from": hint}, (
        "the artifact came back under a key the spec never wrote"
    )
    # A copy, so a consumer cannot reach into a frozen model's retained value.
    taken = current.reference_payload()
    taken["at"] = "mutated"
    assert current.reference_payload()["at"] == "deployed-build-commit"


def test_allows_integration_scenario_requires_enabled_and_listed_scenario(isolated_dast):
    TargetSpec = targets_mod.TargetSpec

    no_block = TargetSpec.from_mapping({"name": "t"})
    assert no_block.allows_integration_scenario("autonomous") is False

    disabled = TargetSpec.from_mapping({"name": "t", "integration": {"enabled": False, "scenarios": ["autonomous"]}})
    assert disabled.allows_integration_scenario("autonomous") is False

    wrong_scenario = TargetSpec.from_mapping({"name": "t", "integration": {"enabled": True, "scenarios": ["blackbox"]}})
    assert wrong_scenario.allows_integration_scenario("autonomous") is False

    opted_in = TargetSpec.from_mapping({"name": "t", "integration": {"enabled": True, "scenarios": ["autonomous"]}})
    assert opted_in.allows_integration_scenario("autonomous") is True
    assert opted_in.allows_integration_scenario("network") is False


def test_a_tier_naming_an_undeclared_aws_profile_does_not_validate():
    """The declared set is what the login gate branches on, so an undeclared name resolves to no branch
    at all and the gate silently does not happen."""
    payload = _valid_target(
        environments={
            "test": {"addresses": {"app": "https://qa.example.test"}, "rules": "full", "aws_profile": "audit"}
        },
    )

    assert any("aws.profiles" in problem for problem in _problems(payload)), _problems(payload)
    assert (
        targets_mod.validate_target_spec(
            payload,
            schema_path="",
            resolve_scenario_type=scenarios_registry.scenario_type_for,
            resolve_spec_model=scenarios_registry.resolve_spec_model,
            resolve_launch_requirements=scenarios_registry.launch_requirements_for,
            resolve_check_skill=_resolves_every_skill,
            check_names_host=_every_check_names_a_host,
            declared_aws_profiles=("audit",),
        )
        == []
    )


def test_an_unreadable_aws_profile_block_is_reported_rather_than_raised(isolated_dast, monkeypatch, tmp_path):
    """The block is organisation config, so a typo in it is a configuration error the operator is told
    about — not a traceback out of a command whose whole contract is to report problems."""
    org = tmp_path / "org.yaml"
    org.write_text(yaml.safe_dump({"aws": {"profiles": {"audit": {"source": "roles-anywere"}}}}), encoding="utf-8")
    isolated_dast.env["DAST_ORG_CONFIG"] = str(org)

    result = isolated_dast.run("targets", "validate", check=False)

    assert result.returncode == 2
    assert "roles-anywere" in result.stdout


def _autonomous_integration(**overrides):
    integration = {
        "enabled": True,
        "scenarios": ["autonomous"],
        "repository_keys": ["app"],
        "parameters": _INTEGRATION_PARAMETERS,
        "autonomous": {
            "enabled": True,
            "inventory": {"source": "static", "stands": []},
            "eligibility": {"required_labels": {"autonomous": "approved"}, "denied_labels": {}},
        },
    }
    integration.update(overrides)
    return integration


def test_a_declared_repository_with_no_revision_is_refused_before_it_can_refuse_the_report():
    """A section with no revision in `source_commits` refuses the whole report at import.

    By then the run is over and every finding in it is lost, so the disagreement is answered where
    the spec's author is. Only a target published under several repositories carries sections.
    """
    spanning = _valid_target(
        sources=[{"repo": "app", "path": "api", "role": "backend"}],
        integration=_autonomous_integration(repository_keys=["app", "frontend"]),
    )
    assert any(
        "frontend" in problem and "no revision" in problem.replace("carry no revision", "no revision")
        for problem in _problems(spanning)
    ), _problems(spanning)

    # A single declared key publishes the flat shape, where a key naming no source is the ordinary
    # shape of a target triggered by a commit whose code this run does not read.
    assert _problems(_valid_target(integration=_autonomous_integration(repository_keys=["frontend"]))) == []

    spanning["sources"].append({"repo": "frontend", "path": "ui", "role": "ui"})
    assert _problems(spanning) == []


def test_a_check_row_is_refused_unless_it_both_binds_a_checkout_and_has_a_section():
    """The two ways a row's repository fails, each after the author has left.

    A name no `sources[]` declares binds no checkout and settles the row unperformable at plan time;
    a name the binding does not declare files its findings into a section the platform refuses.
    """
    # `source-review` binds `target_url`, so its row is declared on the asset it tests.
    unbindable = _valid_target(
        sources=[{"repo": "app", "path": "api", "role": "backend"}],
        assets=[_asset(required_checks=[{"id": "SRC", "skill": "source-review", "repository": "frontend"}])],
    )
    assert any("no checkout binds" in problem for problem in _problems(unbindable)), _problems(unbindable)

    unsectioned = _valid_target(
        sources=[{"repo": "app", "path": "api", "role": "backend"}, {"repo": "ui", "path": "ui", "role": "ui"}],
        assets=[_asset(required_checks=[{"id": "SRC", "skill": "source-review", "repository": "ui"}])],
        integration=_autonomous_integration(repository_keys=["app"]),
    )
    assert any("no section" in problem for problem in _problems(unsectioned)), _problems(unsectioned)

    unsectioned["integration"]["repository_keys"] = ["app", "ui"]
    assert _problems(unsectioned) == []
