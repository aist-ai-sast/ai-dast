import pytest
from dastlib.domain.check_result_models import PublishedCheckResult
from dastlib.domain.resolved_target_models import ResolvedTarget, TargetCapabilities
from dastlib.registry.targets import (
    TargetCapabilityError,
    TargetSpec,
    build_target_catalog,
    hosts_claimed_by_autonomous_targets,
    integration_dynamic_config,
    production_surface,
    resolved_target_from_spec,
)
from dastlib.scenarios import registry as scenarios_registry


def _scenario_type(spec):
    """How a caller resolves the value now: the registry decides, including for a spec that declares none."""
    return scenarios_registry.scenario_type_for(spec.to_dict())


def _spec(payload):
    base = {
        "name": "t",
        "description": "d",
        "component_type": "server",
        "product_family": "fam",
        "assets": [{"id": "app", "required_checks": [{"id": "X", "skill": "auth"}]}],
    }
    base.update(payload)
    return TargetSpec.from_mapping(base)


def test_target_capabilities_follow_the_resolved_scenario_and_selected_tier():
    source_driven = _spec(
        {
            "environments": {
                "default_tier": "test",
                "test": {"addresses": {"app": "https://{stand}.x"}, "rules": "full", "aws_profile": "probe-test"},
                "prod": {"addresses": {"app": "https://p"}, "rules": "controlled-write", "aws_profile": "probe-prod"},
            },
            "sources": [{"repo": "app", "path": "src", "role": "core"}],
            "source_pin": [{"method": "branch-tip", "repo": "app", "branch": "main"}],
            "build": {"from_source": True, "target": "server"},
        }
    )
    assert source_driven.capabilities("test", scenario_type=_scenario_type(source_driven)) == TargetCapabilities(
        scenario_type="source-driven",
        has_source=True,
        has_source_pin=True,
        has_build=True,
        has_aws=True,
        has_prod_tier=True,
    )

    blackbox = _spec(
        {
            "environments": {
                "default_tier": "prod",
                "prod": {"addresses": {"app": "https://acme.example.test"}, "rules": "read-only"},
            },
        }
    )
    assert blackbox.capabilities("prod", scenario_type=_scenario_type(blackbox)) == TargetCapabilities(
        scenario_type="blackbox",
        has_source=False,
        has_source_pin=False,
        has_build=False,
        has_aws=False,
        has_prod_tier=False,
    )

    network = _spec(
        {
            "scenario_type": "network",
            # A perimeter spec addresses no assets: its tier carries rules only.
            "environments": {"default_tier": "prod", "prod": {"rules": "read-only"}},
            "assets": [],
            "network_checks": [{"skill": "network-services"}],
        }
    )
    assert network.capabilities("prod", scenario_type=_scenario_type(network)).scenario_type == "network"

    tiered = _spec(
        {
            "environments": {
                "default_tier": "local",
                "local": {"addresses": {"app": "https://127.0.0.1"}, "rules": "full"},
                "test": {"addresses": {"app": "https://{stand}.x"}, "rules": "full", "aws_profile": "probe-test"},
            },
        }
    )
    assert tiered.capabilities("local").has_aws is False
    assert tiered.capabilities("test").has_aws is True

    controlled_write = _spec(
        {
            "environments": {
                "default_tier": "test",
                "test": {"addresses": {"app": "https://{stand}.x"}, "rules": "full"},
                "live": {"addresses": {"app": "https://live.x"}, "rules": "controlled-write"},
            },
        }
    )
    assert controlled_write.capabilities("test").has_prod_tier is True
    # A single-asset target's production counterpart is its sole controlled-write address, whatever host
    # the finding was recorded on.
    surface = production_surface(controlled_write)
    assert surface.addresses == {"app": "https://live.x"}
    assert surface.counterpart(PublishedCheckResult(target="https://qa.x/api", asset="app")) == "https://live.x"


def test_a_spec_whose_blocks_its_own_model_refuses_is_described_rather_than_raised():
    """Three read-only readers scan specs loaded WITHOUT validation and must answer, not raise.

    `dast audit` asks a stored run's spec for its capabilities long after the run; the perimeter's
    host attribution scans every sibling in the directory; admission asks whether a target offers a
    scenario. A refusal raised on any of those paths costs the caller every other target — or the
    whole command — for one spec nobody is currently running.
    """
    malformed_pin = TargetSpec.from_mapping(
        {"name": "probe", "source_pin": [{"method": "no-such-method", "repo": "app"}]}
    )
    # `source_pin_entries()` refuses this row by name; the capability says only that a pin is declared.
    assert malformed_pin.capabilities().has_source_pin is True

    refused_block = TargetSpec.from_mapping(
        {"name": "probe", "integration": {"enabled": True, "scenarios": ["autonomous"], "nonsense": 1}}
    )
    assert refused_block.allows_integration_scenario("autonomous") is False
    assert refused_block.integration_repository_keys() == ()


def test_a_sibling_spec_its_own_model_refuses_costs_only_its_own_hosts(tmp_path):
    """One half-written spec in the directory must not take the whole host attribution with it.

    `perimeter-select` subtracts these hosts from its own scope, so a raise here ends the command
    rather than the one target it is about.
    """
    for name, autonomous in (
        ("healthy", "{enabled: true, inventory: {source: static, stands: [{id: prod, "
                    "labels: {autonomous: approved}, source_commits: {app: " + "a" * 40 + "}}]}}"),
        # `enabled` must be a bool, so `Autonomous` refuses this block.
        ("half-written", "{enabled: sort-of}"),
    ):
        spec_dir = tmp_path / name
        spec_dir.mkdir()
        (spec_dir / "target.yaml").write_text(
            f"name: {name}\ndescription: d\ncomponent_type: api-backend\nproduct_family: p\n"
            f"environments: {{default_tier: prod, prod: {{addresses: {{app: 'https://{name}.example'}}, "
            f"rules: read-only}}}}\n"
            f"assets: [{{id: app, required_checks: [{{id: A, what: a, skill: auth}}]}}]\n"
            f"integration: {{enabled: true, scenarios: [autonomous], autonomous: {autonomous}}}\n",
            encoding="utf-8",
        )

    claimed = hosts_claimed_by_autonomous_targets(str(tmp_path))

    assert claimed == {"https://healthy.example": "healthy"}


def test_resolved_target_carries_capabilities():
    spec = _spec(
        {
            "environments": {
                "default_tier": "test",
                "test": {"addresses": {"app": "https://{stand}.x"}, "rules": "full", "aws_profile": "probe-test"},
            },
            "sources": [{"repo": "app", "path": "src", "role": "core"}],
        }
    )
    resolved = resolved_target_from_spec(
        spec, run_id="r1", stand="s1", generated_at="now", tier="test", scenario_type=_scenario_type(spec)
    )
    assert resolved.capabilities.has_source is True
    # The scenario the artifact records, asserted rather than merely supplied. `resolved_target_from_spec` made
    # this argument required because this file is what every later reader resolves the run's scenario from, and
    # a caller passing the declared-only value would write a blank scenario when the spec uses the default.
    assert resolved.capabilities.scenario_type == "source-driven"
    # The stand resolves into the asset's address on the run's tier.
    assert resolved.addresses == {"app": "https://s1.x"}
    payload = resolved.model_dump(by_alias=True, exclude_unset=True)
    # serialized as a plain dict on disk
    assert payload["capabilities"]["has_source"] is True
    assert payload["capabilities"]["has_aws"] is True
    # round-trips back into the dataclass through from_dict
    assert ResolvedTarget.model_validate(payload).capabilities.has_source is True


@pytest.mark.parametrize("display_name,description,expected", [
    ("Application API", "d", "Application API"),
    (None, "Short description", "Short description"),
    (None, "Detailed target description. " * 30, "allowed"),
])
def test_catalog_exposes_only_allowlisted_typed_capabilities_and_stable_revision(display_name, description, expected):
    integration = {
        "enabled": True,
        "scenarios": ["autonomous"],
        "repository_keys": ["app", "frontend"],
        "parameters": {
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": False,
                "properties": {"depth": {"enum": ["light", "deep"]}},
                "required": ["depth"],
            },
            "defaults": {"depth": "light"},
        },
        "autonomous": {
            "enabled": False,
        },
    }
    if display_name is not None:
        integration["display_name"] = display_name
    allowed = _spec({"name": "allowed", "description": description, "integration": integration})
    denied = _spec({"name": "denied", "integration": integration})

    first, _refused = build_target_catalog(
        [denied, allowed],
        allowed_target_ids={"allowed"},
        resolve_launch_requirements=scenarios_registry.launch_requirements_for,
    )
    second, _also_refused = build_target_catalog(
        [allowed],
        allowed_target_ids={"allowed"},
        resolve_launch_requirements=scenarios_registry.launch_requirements_for,
    )

    assert len(first) == 1
    assert first[0].provider_id == "allowed"
    assert first[0].display_name == expected
    assert allowed.description == description
    assert first[0].repository_keys == ("app", "frontend")
    assert first[0].autonomous_ready is False
    assert first[0].capability_revision == second[0].capability_revision
    payload = first[0].to_wire()
    assert "auth" not in payload
    assert payload["parameter_schema"]["additionalProperties"] is False


def test_one_refused_spec_is_named_and_leaves_the_rest_of_the_catalog_served():
    """The catalog endpoint loads specs without validating them, so a broken one reaches this builder.

    Raising there answers the integrator with no targets at all — every healthy one withheld because
    one spec is misconfigured — and the integrator cannot tell a broken estate from an empty one.
    """
    integration = {
        "enabled": True,
        "scenarios": ["autonomous"],
        "repository_keys": ["app"],
        "display_name": "Application API",
        "parameters": {
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "additionalProperties": False,
            },
            "defaults": {},
        },
        "autonomous": {"enabled": False},
    }
    healthy = _spec({"name": "healthy", "integration": integration})
    # No `parameters`, which is what the capability publishes its schema digest from.
    broken = _spec({"name": "broken", "integration": {key: value for key, value in integration.items()
                                                      if key != "parameters"}})

    catalog, refused = build_target_catalog(
        [broken, healthy],
        allowed_target_ids={"healthy", "broken"},
        resolve_launch_requirements=scenarios_registry.launch_requirements_for,
    )

    assert [item.provider_id for item in catalog] == ["healthy"]
    assert len(refused) == 1 and refused[0].startswith("broken: ")


def _dynamic_spec(*, stands, pin_method, commit_repo="app", second_pin_method=None):
    """A deployed-stands target whose tier, pin method and commit repository the caller chooses.

    `second_pin_method` declares a pin for a SECOND repository, which is the shape the multi-stand
    rule exists for: every declared entry is rankable, so every one must read the stand itself.
    """
    pins = [{"method": pin_method, "repo": "app", "endpoint": "GET /v", "branch": "main", "asset": "api"}]
    if second_pin_method is not None:
        pins.append({"method": second_pin_method, "repo": "shared", "endpoint": "GET /s", "branch": "main",
                     "asset": "api"})
    return TargetSpec.from_mapping(
        {
            "name": "probe-target",
            "description": "d",
            "component_type": "api-backend",
            "product_family": "probe",
            "repos": {"app": "app", "shared": "shared"},
            "environments": {
                "default_tier": "test",
                "test": {"addresses": {"api": "https://{stand}.invalid"}, "rules": "full", "stands": list(stands)},
            },
            "sources": [{"repo": "app", "path": ".", "role": "backend"}],
            "source_pin": pins,
            "assets": [{"id": "api", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
            "integration": {
                "enabled": True,
                "repository_keys": ["app"],
                "scenarios": ["autonomous"],
                "parameters": {"schema": {"type": "object", "additionalProperties": False}, "defaults": {}},
                "autonomous": {
                    "enabled": True,
                    "inventory": {
                        "source": "dynamic",
                        "dynamic": {"tier": "test", "resolver": "deployed-stands", "commit_repo": commit_repo},
                    },
                    "eligibility": {"required_labels": {"autonomous": "approved"}, "denied_labels": {}},
                },
            },
        }
    )


def test_a_stand_pool_is_refused_unless_its_pin_can_tell_the_stands_apart():
    """Only a version endpoint asks the stand what it runs; the other methods answer the same commit
    for every stand, so a pool ranked on one of them scans a stand nothing proved runs the trigger.

    The refusal is reached through `dast targets validate`, while the spec's author is present —
    without it the spec publishes a capability and the run dies at NO_ELIGIBLE_STAND instead.
    """
    with pytest.raises(TargetCapabilityError) as refused:
        integration_dynamic_config(_dynamic_spec(stands=["alpha", "beta"], pin_method="branch-tip"))

    assert "version-endpoint" in str(refused.value)

    # The rule binds EVERY declared entry, not only the commit repository's: a trigger ranks a stand
    # on whichever declared repository it names, so a second blind entry refuses the same way.
    with pytest.raises(TargetCapabilityError) as second_blind:
        integration_dynamic_config(
            _dynamic_spec(
                stands=["alpha", "beta"], pin_method="version-endpoint", second_pin_method="branch-tip"
            )
        )
    assert "shared" in str(second_blind.value), second_blind.value

    # The same pool is admitted once every entry reads each stand, and one stand needs no such pin.
    assert integration_dynamic_config(
        _dynamic_spec(
            stands=["alpha", "beta"], pin_method="version-endpoint", second_pin_method="version-endpoint"
        )
    ).tier == "test"
    assert integration_dynamic_config(
        _dynamic_spec(stands=["alpha"], pin_method="branch-tip", second_pin_method="branch-tip")
    ).tier == "test"


def test_a_commit_repository_with_no_pin_entry_is_refused_rather_than_read_as_an_endpoint():
    """`commit_repo` naming a repository no entry pins is the configuration that can never resolve:
    every stand yields no commit for it, so the run fails closed at ranking. An absent entry must
    refuse here rather than default to the version-endpoint method and pass."""
    with pytest.raises(TargetCapabilityError) as refused:
        integration_dynamic_config(
            _dynamic_spec(stands=["alpha", "beta"], pin_method="version-endpoint", commit_repo="unpinned")
        )

    assert "unpinned" in str(refused.value)
