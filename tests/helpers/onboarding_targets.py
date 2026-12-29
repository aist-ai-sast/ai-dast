"""The target a research turn drafts and the integrator it works for, shared by every onboarding case."""

import yaml
from dastlib.gateway import integrators, onboarding_service
from dastlib.onboarding.research_models import PROPOSAL_FILE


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
    return str(owner.id)


def onboarding_document(runtime, task) -> dict:
    """The document the gateway serves the task's owner."""
    with runtime.open_connection() as connection:
        owner = next(row for row in integrators.list_integrators(connection) if row.id == int(task.owner))
    return onboarding_service.read(runtime, owner, task.id)["document"]


def write_proposal_text(drafts, limitations=()):
    """What a research session tells the operator about the drafts it leaves beside this file."""
    targets = {}
    for file in drafts.glob("*/target.yaml"):
        target = yaml.safe_load(file.read_text())
        checks = [check for owner in (target, *target.get("assets", ()))
                  for section in ("required_checks", "explore") for check in owner.get(section, ())]
        targets[file.parent.name] = {
            "summary": "A shop people buy from",
            "components": {asset["id"]: f"Why {asset['id']} matters" for asset in target.get("assets", ())},
            "checks": {check["id"]: f"Why {check['id']} runs" for check in checks},
        }
    (drafts / PROPOSAL_FILE).write_text(yaml.safe_dump({"targets": targets, "limitations": [
        {"title": title, "detail": "What it leaves out", "importance": "note"} for title in limitations
    ]}))
