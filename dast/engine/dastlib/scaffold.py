"""Build an unopinionated target specification skeleton."""

from __future__ import annotations

from jsonschema import Draft202012Validator

from dastlib.domain.target_context_models import EnvRules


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
    spec["environments"] = {
        "default_tier": "test",
        # `.value`: this mapping is written by `yaml.safe_dump`, which refuses a `str` subclass.
        "test": {"host": "https://REPLACE-ME.example", "rules": EnvRules.FULL.value},
    }
    # A placeholder account becomes a real provisioning precondition if it survives research.
    # The interview supplies actual methods and account references, just as it supplies checks.
    spec["auth"] = {"methods": [], "accounts": []}
    if integration:
        spec["integration"] = {
            "enabled": True,
            "scenarios": ["autonomous"],
            "parameters": {
                "schema": {"$schema": Draft202012Validator.META_SCHEMA["$id"], "type": "object",
                           "properties": {}, "additionalProperties": False},
                "defaults": {},
            },
            "autonomous": {"enabled": False},
        }
    spec["required_checks"] = []
    spec["explore"] = []
    spec["history"] = {"last_image": None, "last_commit": None}
    spec["notes"] = (
        "Complete the placeholders and choose required_checks from the target threat model; "
        "then run `dast_engine targets validate " + name + "`."
    )
    return spec
