"""Build an unopinionated target specification skeleton."""

from __future__ import annotations

import copy

from jsonschema import Draft202012Validator

from dastlib.domain.target_context_models import EnvRules
from dastlib.registry.spec_models import IntegrationScenario
from dastlib.scenarios import registry as scenarios_registry


def scaffold_target_spec(name, component_type="", product_family="", scenario_type="", *, integration=False):
    """Return a target skeleton without guessing its security worklist."""
    spec = {
        "name": name,
        "description": f"TODO: describe {name} and its testing surfaces.",
        "component_type": component_type or "api-backend",
        "product_family": product_family or name,
    }
    if scenario_type:
        spec["scenario_type"] = scenario_type
    # What a new spec of this shape starts with is its spec model's answer, not its scenario's name's.
    model = scenarios_registry.resolve_spec_model(scenario_type or scenarios_registry.scenario_type_for(spec))
    # `.value`: this mapping is written by `yaml.safe_dump`, which refuses a `str` subclass.
    spec["environments"] = {"default_tier": "test", "test": {"rules": EnvRules.FULL.value,
                                                             **copy.deepcopy(model.SKELETON_TIER)}}
    # A placeholder account becomes a real provisioning precondition if it survives research.
    # The interview supplies actual methods and account references, just as it supplies checks.
    spec["auth"] = {"methods": [], "accounts": []}
    if integration:
        spec["integration"] = {
            "enabled": True,
            "scenarios": [IntegrationScenario.AUTONOMOUS.value],
            "parameters": {
                "schema": {"$schema": Draft202012Validator.META_SCHEMA["$id"], "type": "object",
                           "properties": {}, "additionalProperties": False},
                "defaults": {},
            },
            "autonomous": {"enabled": False},
        }
    spec.update(copy.deepcopy(model.SKELETON_CHECKS))
    spec["history"] = {"last_image": None, "last_commit": None}
    spec["notes"] = (
        "Complete the placeholders and choose each asset's required_checks from the target threat model; "
        "then run `dast targets validate " + name + "`."
    )
    return spec
