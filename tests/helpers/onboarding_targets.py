"""The target a research turn drafts and the integrator it works for, shared by every onboarding case."""

from dastlib.gateway import integrators


def public_api_target(name, **changes) -> dict:
    """A publishable blackbox target with one public API and the integration block a binding needs."""
    return {
        "name": name, "description": "A researched target", "component_type": "api-backend",
        "product_family": "synthetic", "scenario_type": "blackbox",
        "environments": {"default_tier": "test",
                         "test": {"addresses": {"api": "https://example.test"}, "rules": "full"}},
        "assets": [{"id": "api", "required_checks": [{"id": "AUTHN", "skill": "auth", "scope": "session identity"}]}],
        "integration": {
            "enabled": True, "scenarios": ["autonomous"], "autonomous": {"enabled": False},
            "parameters": {"schema": {"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object",
                                      "additionalProperties": False, "properties": {}}, "defaults": {}},
        },
        **changes,
    }


def onboarding_integrator(runtime, *, name="research", targets=()) -> str:
    """The id of an integrator that may onboard targets, with access to `targets`."""
    with runtime.open_connection() as connection:
        owner, _token, _changed = integrators.ensure(
            connection, name=name, cidrs=[], targets=list(targets), policy=integrators.merge_policy({}),
            expires_at=None, now=runtime.now(), capabilities=["targets:onboard"],
        )
    return str(owner["id"])
