"""Integration capabilities and stand inventory derived from target specs."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from dataclasses import dataclass

import jsonschema

from dastlib.domain.stand_models import StandCandidate, StandEligibilityPolicy
from dastlib.registry import spec_models, target_spec as target_spec_mod
from dastlib.registry.spec_models import StandInventoryResolver
from dastlib.scenarios.base import LaunchRequirement


class TargetCapabilityError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class DastTargetCapability:
    provider_id: str
    display_name: str
    contract_revision: str
    capability_revision: str
    schema_digest: str
    parameter_schema: dict
    defaults: dict
    repository_keys: tuple[str, ...]
    launch_requirements: tuple[str, ...]
    autonomous_ready: bool

    def __post_init__(self):
        object.__setattr__(self, "parameter_schema", deepcopy(self.parameter_schema))
        object.__setattr__(self, "defaults", deepcopy(self.defaults))

    def to_wire(self):
        return {
            "id": self.provider_id,
            "display_name": self.display_name,
            "contract_revision": self.contract_revision,
            "capability_revision": self.capability_revision,
            "schema_digest": self.schema_digest,
            "parameter_schema": deepcopy(self.parameter_schema),
            "defaults": deepcopy(self.defaults),
            "repository_keys": list(self.repository_keys),
            "launch_requirements": list(self.launch_requirements),
            "autonomous_ready": self.autonomous_ready,
        }


def _canonical_digest(payload):
    """This catalog's own digest, deliberately not `kernel.canonical_digest`.

    `ensure_ascii` is left at its default here, so a non-ASCII spec digests differently than it
    would there. The values are `capability_revision` and `schema_digest`, which integrators hold
    and send back; folding this into the shared helper would change them on the wire and refuse
    every run that still names the old one.
    """
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _integration_parameters(spec, block):
    if block.parameters is None:
        raise TargetCapabilityError(f"target {spec.name!r} has no integration parameter contract")
    schema = deepcopy(block.parameters.parameter_schema)
    defaults = deepcopy(block.parameters.defaults)
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise TargetCapabilityError(f"target {spec.name!r} must advertise Draft 2020-12 parameters")
    if schema.get("type") != "object" or schema.get("additionalProperties") is not False:
        raise TargetCapabilityError(f"target {spec.name!r} parameter schema must be a strict object")
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.Draft202012Validator(schema).validate(defaults)
    except jsonschema.SchemaError as exc:
        raise TargetCapabilityError(f"target {spec.name!r} parameter schema is invalid") from exc
    except jsonschema.ValidationError as exc:
        raise TargetCapabilityError(f"target {spec.name!r} defaults are invalid") from exc
    undefaulted = sorted(set(schema.get("properties") or {}) - set(defaults))
    if undefaulted:
        raise TargetCapabilityError(
            f"target {spec.name!r} declares parameter(s) with no value in `defaults`: " + ", ".join(undefaulted)
        )
    return schema, defaults


def target_capability(spec, *, requires_repository, requires_stands, operator_selects_worklist):
    """Build the integration capability under explicit scenario requirements."""
    block = _declared(spec.integration_block)
    if block is None or not block.enabled:
        return None
    schema, defaults = _integration_parameters(spec, block)
    repository_keys = spec.integration_repository_keys()
    if requires_repository and not repository_keys:
        raise TargetCapabilityError(f"target {spec.name!r} has no repository keys")
    # A target declaring no autonomous block is not autonomous-ready; the catalogue still serves it,
    # and `admission` refuses every run of it as POLICY_DENIED.
    autonomous_ready = bool(block.autonomous and block.autonomous.enabled)
    if (
        enters_stand_selection(spec, requires_declared_stands=requires_stands)
        and autonomous_ready
        and integration_inventory_mode(spec) is spec_models.StandInventorySource.DYNAMIC
    ):
        integration_dynamic_config(spec)
    launch_requirements = []
    if requires_repository:
        launch_requirements.append(LaunchRequirement.REPOSITORY_TRIGGER.value)
    if requires_stands:
        launch_requirements.append(LaunchRequirement.DECLARED_STANDS.value)
    if operator_selects_worklist:
        launch_requirements.append(LaunchRequirement.OPERATOR_SELECTS_WORKLIST.value)
    public = {
        "id": spec.name,
        "display_name": block.catalog_display_name(name=spec.name, description=spec.description),
        "contract_revision": "2.0",
        "schema_digest": _canonical_digest(schema),
        "parameter_schema": schema,
        "defaults": defaults,
        # The declared set, because this is also what a report files its findings under: narrowing it
        # to the repositories a stand can report a commit for would advertise fewer identities than
        # the report publishes sections for, which the consuming platform refuses.
        "repository_keys": list(repository_keys),
        "launch_requirements": launch_requirements,
        "autonomous_ready": autonomous_ready,
    }
    return DastTargetCapability(
        provider_id=public["id"],
        display_name=public["display_name"],
        contract_revision=public["contract_revision"],
        capability_revision=_canonical_digest(public),
        schema_digest=public["schema_digest"],
        parameter_schema=schema,
        defaults=defaults,
        repository_keys=repository_keys,
        launch_requirements=tuple(launch_requirements),
        autonomous_ready=public["autonomous_ready"],
    )


def build_target_catalog(specs, *, allowed_target_ids, resolve_launch_requirements):
    """The target capabilities visible to an integrator, as `(catalog, refusals)`.

    A spec this layer refuses is left out and named. Raising instead would hand the integrator no
    catalogue at all — every other target with it — because one spec is misconfigured, which is a
    far wider failure than the one it is about. The caller reports the refusals.
    """
    catalog = []
    refusals = []
    for spec in sorted(specs, key=lambda item: item.name):
        if spec.name not in allowed_target_ids:
            continue
        try:
            launch = resolve_launch_requirements(spec.to_dict())
            capability = target_capability(
                spec,
                requires_repository=launch.requires_repository(),
                requires_stands=launch.requires_declared_stands(),
                operator_selects_worklist=launch.operator_selects_worklist(),
            )
        except TargetCapabilityError as refused:
            refusals.append(f"{spec.name}: {refused}")
            continue
        if capability is not None:
            catalog.append(capability)
    return tuple(catalog), tuple(refusals)


def target_catalog_etag(catalog):
    return _canonical_digest([item.to_wire() for item in catalog])


def enters_stand_selection(spec, *, requires_declared_stands):
    """Whether the scenario requirement or autonomous inventory requires stand selection."""
    return bool(requires_declared_stands or _declared(spec.autonomous_inventory))


def _declared(read):
    """`read()`, with a refused spec block stated as a capability error.

    The one place a declaration refusal becomes the exception this module's callers already catch,
    rather than crossing the registry's boundary as something they do not.
    """
    try:
        return read()
    except target_spec_mod.SpecDeclarationInvalid as invalid:
        raise TargetCapabilityError("; ".join(invalid.problems)) from invalid


def integration_inventory_mode(spec):
    """Return the autonomous stand-inventory mode, defaulting to ``static``."""
    inventory = _declared(spec.autonomous_inventory)
    return inventory.source if inventory else spec_models.StandInventorySource.STATIC


@dataclass(frozen=True, slots=True)
class IntegrationDynamicConfig:
    tier: str
    resolver: StandInventoryResolver
    commit_repo: str
    default_labels: dict


def integration_dynamic_config(spec):
    """Validate and return the host-side dynamic inventory configuration."""
    inventory = _declared(spec.autonomous_inventory)
    dynamic = inventory.dynamic if inventory else None
    if dynamic is None or not dynamic.tier:
        raise TargetCapabilityError("dynamic inventory needs a tier and a supported resolver")
    tier, resolver = dynamic.tier, dynamic.resolver
    primary = _declared(spec.primary_source_pin)
    commit_repo = dynamic.commit_repo or (primary.repo if primary else "") or ""
    if not commit_repo:
        raise TargetCapabilityError(
            "dynamic inventory needs commit_repo (or a source_pin entry to take it from)"
        )
    environments = spec.environments or {}
    if not isinstance(environments.get(tier), dict):
        raise TargetCapabilityError(f"dynamic inventory tier {tier!r} is not a declared environment")
    if resolver is StandInventoryResolver.DEPLOYED_STANDS:
        pin = _declared(lambda: spec.source_pin_for(commit_repo))
        if pin is None:
            raise TargetCapabilityError(
                f"deployed-stands resolver needs a source_pin entry for {commit_repo!r} to read "
                "each stand's commit"
            )
        stands = spec.scannable_stand_ids(tier)
        if not stands:
            raise TargetCapabilityError(
                f"deployed-stands resolver needs environments.{tier} to name what may be scanned: "
                "either `stands` (for a {stand}-templated tier) or a single fixed `host`"
            )
        # Only a version-endpoint pin asks the stand itself; any other method answers the same commit
        # for every stand, which cannot tell a pool of them apart. Every declared entry is checked,
        # because a trigger ranks a stand on whichever declared repository it names.
        blind = [
            entry.repo
            for entry in _declared(spec.source_pin_entries)
            if entry.resolution_method() is not spec_models.SourcePinMethod.VERSION_ENDPOINT
        ]
        if len(stands) > 1 and blind:
            raise TargetCapabilityError(
                f"deployed-stands resolver over {len(stands)} stands needs a version-endpoint "
                f"source_pin for every triggerable repository; {', '.join(blind)} cannot tell the "
                "stands apart"
            )
    return IntegrationDynamicConfig(
        tier=tier,
        resolver=resolver,
        commit_repo=commit_repo,
        default_labels=dict(dynamic.default_labels),
    )


def integration_stand_candidates(spec):
    """Return the static hand-listed stand candidates for a target."""
    inventory = _declared(spec.autonomous_inventory)
    if inventory is None or inventory.source is not spec_models.StandInventorySource.STATIC:
        raise TargetCapabilityError("unsupported stand inventory source")
    candidates = []
    for row in inventory.stands or ():
        candidates.append(
            StandCandidate(
                stand_id=row.id,
                source_commits=dict(row.source_commits),
                labels=dict(row.labels),
                priority=row.priority,
            )
        )
    return candidates


def integration_eligibility_policy(spec):
    """The declared stand-eligibility policy.

    A target that declares a stand pool owes one: an absent or empty policy there admits every
    candidate, which is a safety gate that passes rather than a target without one. A scenario
    declaring no pool has nothing to be eligible for and keeps the empty policy.
    """
    eligibility = _declared(spec.autonomous_eligibility)
    if eligibility is None:
        if _declared(spec.autonomous_inventory) is not None:
            raise TargetCapabilityError(
                "a declared stand inventory needs an autonomous.eligibility policy; without one "
                "every candidate stand is eligible"
            )
        return StandEligibilityPolicy(required_labels={}, denied_labels={})
    return StandEligibilityPolicy(
        required_labels=dict(eligibility.required_labels),
        denied_labels={key: set(values) for key, values in eligibility.denied_labels.items()},
    )


for _public in (
    TargetCapabilityError,
    DastTargetCapability,
    IntegrationDynamicConfig,
    target_capability,
    build_target_catalog,
    target_catalog_etag,
    enters_stand_selection,
    integration_inventory_mode,
    integration_dynamic_config,
    integration_stand_candidates,
    integration_eligibility_policy,
):
    _public.__module__ = "dastlib.registry.targets"
