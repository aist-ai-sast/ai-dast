"""Target-spec loading, validation and target capability services."""

from __future__ import annotations

import functools
import os
from dataclasses import replace

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.production_surface import ProductionSurface
from dastlib.domain.resolved_target_models import ResolvedTarget
from dastlib.domain.target_context_models import EnvRules
from dastlib.registry import (
    authority as _authority_mod,
    spec_models as _spec_models_mod,
    target_catalog as _catalog_mod,
    target_validation as _validation_mod,
)
from dastlib.registry.target_bundles import (
    MANIFEST_FILE,
    TARGET_FILE,
    BundleReference,
    read_bundle,
    read_target_payload,
)
from dastlib.registry.target_spec import (
    ExcludedHostNamed as ExcludedHostNamed,
    ResolvedEnvironment,
    SpecDeclarationInvalid,
    TargetSpec,
)

try:
    import yaml
except Exception:
    yaml = None

ResolvedEnvironment.__module__ = __name__
TargetSpec.__module__ = __name__

load_target_schema = _validation_mod.load_target_schema
_target_model_problems = _validation_mod._target_model_problems
_organisation_schema_problems = _validation_mod._organisation_schema_problems
_skill_reference_problems = _validation_mod._skill_reference_problems
_aws_profile_problems = _validation_mod._aws_profile_problems
_retired_spec_key_problems = _validation_mod._retired_spec_key_problems
_account_tier_problems = _validation_mod._account_tier_problems


def production_environment(spec):
    """Return the unambiguous controlled-write production ``(tier, ResolvedEnvironment)``, or ``("", None)``."""
    target_spec = spec if isinstance(spec, TargetSpec) else TargetSpec.from_mapping(spec)
    if target_spec is None:
        return "", None
    controlled_tiers = target_spec.controlled_write_tiers()
    if "prod" in controlled_tiers:
        tier = "prod"
    elif len(controlled_tiers) == 1:
        tier = controlled_tiers[0]
    else:
        return "", None
    environment = target_spec.resolve_environment("", tier_override=tier)
    if environment.rules != EnvRules.CONTROLLED_WRITE:
        return "", None
    return tier, environment


def on_production_host(spec, address) -> bool:
    """Whether `address` is on a host that the target declares for its production tier alone, on any port or scheme.

    Asked of an address nothing has tested yet; whether a verdict's target is on production is
    `ProductionSurface.holds`. A host merely below a production domain is not, as stands are routinely there.
    """
    tier = production_environment(spec)[0]
    return bool(tier) and {place[0] for place in spec.environments_on_host(address)} == {tier}


def production_surface(spec, tested=None):
    """The production addresses `spec` declares, mapped against the addresses a run `tested`."""
    environment = production_environment(spec)[1]
    return ProductionSurface(
        addresses=dict(environment.addresses) if environment is not None else {},
        tested=dict(tested or {}),
    )


def tested_addresses(runs_dir, run_id):
    """The asset addresses the run's resolved target froze, `{}` before Phase 2 resolved it."""
    resolved = run_folder.resolved_target_file(runs_dir, run_id)
    payload = kernel_mod.json_file_or_default(resolved, {}) if os.path.exists(resolved) else {}
    return dict(ResolvedTarget.model_validate(payload if isinstance(payload, dict) else {}).addresses)


class ArmedSpecUnreadable(ValueError):
    """The run's armed target spec is present and torn, so its production standing is unknown."""


class LaunchSpecUnavailable(ValueError):
    """A run has no target spec frozen at launch that this engine can read."""


def launch_spec(runs_dir, run_id) -> TargetSpec:
    """The spec this run was launched with, or a refusal naming the run.

    The one reader of `work/target-spec.json` as a spec. Absent, torn and empty refuse alike, because
    an empty spec reads as a target that declares nothing — no sources, no gates, no scenario of its
    own — and every answer read from it would be a confident wrong one. A caller that has an answer
    for a run without one catches the refusal; `launch_authority` reads the file's own bytes itself.
    """
    payload = kernel_mod.json_file_or_default(run_folder.workflow_launch_spec_file(runs_dir, run_id), None)
    if not isinstance(payload, dict) or not payload:
        raise LaunchSpecUnavailable(f"run {run_id!r} has no immutable workflow target spec")
    return TargetSpec.from_mapping(payload)


class EngagementSpecUnreadable(ValueError):
    """The spec authorising a run's engagement exists and cannot be read, so its boundary is unknown."""


def engagement_spec(runs_dir, run_id) -> TargetSpec | None:
    """The spec that authorises this run's engagement, or `None` before anything authorised it.

    The spec the run was launched with; for a run armed by hand, which never passed through launch, the
    spec it was armed with. `None` only for a hand-armed run before arming, which no spec has yet scoped.
    A spec that exists and cannot be read refuses: what it excludes is unknown, not empty.
    """
    if os.path.exists(run_folder.workflow_launch_spec_file(runs_dir, run_id)):
        try:
            return launch_spec(runs_dir, run_id)
        except LaunchSpecUnavailable as error:
            raise EngagementSpecUnreadable(str(error)) from error
    try:
        armed = run_folder.armed_target_spec_or_refuse(runs_dir, run_id)
    except ValueError as error:
        raise EngagementSpecUnreadable(f"run {run_id!r} has an unreadable armed spec: {error}") from error
    return TargetSpec.from_mapping(armed) if armed else None


def engagement_exclusions(runs_dir, run_id) -> tuple[str, ...]:
    """What the run's engagement excludes (`engagement_spec`'s `exclude`); none before anything scoped it."""
    spec = engagement_spec(runs_dir, run_id)
    return tuple(spec.exclude) if spec is not None else ()


def _armed_for_production(runs_dir, run_id):
    """The armed spec a statement about production rests on; a torn one is refused, never read as absent."""
    try:
        return run_folder.armed_target_spec_or_refuse(runs_dir, run_id)
    except ValueError as error:
        raise ArmedSpecUnreadable(f"production standing is unknown: {error}") from error


def production_surface_for_run(runs_dir, run_id):
    """The controlled-write production surface the run was armed with.

    One owner for the whole question, because every caller publishes the answer as a measured fact: a
    torn spec read as "this run declared no production asset" turns a file nobody could read into a
    statement that nobody owed production a verdict.
    """
    return production_surface(_armed_for_production(runs_dir, run_id), tested_addresses(runs_dir, run_id))


def projected_production_surface(runs_dir, run_id):
    """The same answer where a torn spec must not be what stops it: an empty surface where it is torn.

    The tolerant half, for the projections that answer what a run still OWES: a run interrupted
    mid-write has to stay readable, and the dispatcher refuses such a run before it drives any phase.
    Anything that writes or attests the answer takes `production_surface_for_run` instead. Named here
    beside it so the two tolerances are one decision in one place rather than a composition each
    caller makes for itself.
    """
    return production_surface(run_folder.armed_target_spec(runs_dir, run_id) or {}, tested_addresses(runs_dir, run_id))


def wider_than_production(env_rules) -> bool:
    """Whether a run's own rules permit at least what production does, so production's replace them there.

    Narrower or unresolved rules stay in force on production: a run granted less gains nothing by moving.
    """
    return env_rules in (EnvRules.FULL, EnvRules.CONTROLLED_WRITE)


def production_target_for_run(runs_dir, run_id) -> ResolvedTarget:
    """The production environment of the target this run was armed with, resolved as a tested tier is.

    A run whose own rules are narrower than production's keeps them there. Refuses when the armed spec cannot
    be read or declares no controlled-write production tier.
    """
    spec = TargetSpec.from_mapping(_armed_for_production(runs_dir, run_id))
    tier, environment = production_environment(spec)
    if environment is None:
        raise ValueError(f"run {run_id!r} was armed with no controlled-write production tier")
    tested = ResolvedTarget.model_validate(
        kernel_mod.json_file_or_default(run_folder.resolved_target_file(runs_dir, run_id), {})
    )
    production = resolved_target_from_spec(
        spec,
        run_id=run_id,
        stand="",
        generated_at=tested.generated_at,
        scenario_type=tested.capabilities.scenario_type,
        run_type=tested.run_type,
        tier=tier,
    )
    # Set on the result: an override left blank would ask for the tier's own rules.
    return production if wider_than_production(tested.env_rules) else production.model_copy(
        update={"env_rules": tested.env_rules})


def resolved_target_from_spec(
    spec,
    *,
    run_id,
    stand,
    generated_at,
    scenario_type,
    run_type="",
    tier="",
    scope_hosts=(),
    env_rules="",
):
    """Project a validated spec and required scenario type into the run artifact."""
    target, _environment = resolved_target_and_environment_from_spec(
        spec,
        run_id=run_id,
        stand=stand,
        generated_at=generated_at,
        scenario_type=scenario_type,
        run_type=run_type,
        tier=tier,
        scope_hosts=scope_hosts,
        env_rules=env_rules,
    )
    return target


def resolved_target_and_environment_from_spec(
    spec,
    *,
    run_id,
    stand,
    generated_at,
    scenario_type,
    run_type="",
    tier="",
    scope_hosts=(),
    env_rules="",
):
    """Resolve one environment and project its canonical declared target together.

    `scope_hosts` are the hosts the operator confined the run to: they narrow the tier's assets, and any
    host no asset owns joins the run without an asset's floor.
    """
    resolved_environment = spec.resolve_environment(
        stand,
        tier_override=tier,
        scope_hosts=scope_hosts,
        rules_override=env_rules,
    )
    target = ResolvedTarget(
        version=1,
        run_id=run_id,
        target_name=spec.name,
        generated_at=generated_at,
        run_type=run_type or "",
        stand=stand,
        product_family=spec.product_family,
        tier=resolved_environment.tier,
        target_host=resolved_environment.host,
        addresses=dict(resolved_environment.addresses),
        env_rules=resolved_environment.rules,
        component_type=spec.component_type,
        description=spec.description,
        auth_methods=spec.sanitized_auth_methods(),
        account_refs=spec.account_keys(stand=stand, tier=resolved_environment.tier),
        accounts=spec.resolved_accounts(stand=stand, tier=resolved_environment.tier),
        sources=spec.sources,
        repository_keys=list(spec.integration_repository_keys()),
        # The field's own type validates it and `ResolvedTarget._serialize_source_pin` writes it with
        # the same options, so validating and dumping here would state that twice.
        source_pin=spec.primary_source_pin_payload(),
        depends_on=spec.sanitized_dependencies(),
        capabilities=spec.capabilities(resolved_environment.tier, scenario_type=scenario_type),
        notes=spec.notes,
    )
    return target, resolved_environment


TargetCapabilityError = _catalog_mod.TargetCapabilityError
DastTargetCapability = _catalog_mod.DastTargetCapability
_canonical_digest = _catalog_mod._canonical_digest
_integration_parameters = _catalog_mod._integration_parameters


target_capability = _catalog_mod.target_capability
build_target_catalog = _catalog_mod.build_target_catalog
target_catalog_etag = _catalog_mod.target_catalog_etag


enters_stand_selection = _catalog_mod.enters_stand_selection
integration_inventory_mode = _catalog_mod.integration_inventory_mode
#: Re-exported beside the function that answers in it, so a caller comparing a mode has the vocabulary.
StandInventorySource = _spec_models_mod.StandInventorySource
IntegrationScenario = _spec_models_mod.IntegrationScenario
IntegrationDynamicConfig = _catalog_mod.IntegrationDynamicConfig
integration_dynamic_config = _catalog_mod.integration_dynamic_config
integration_stand_candidates = _catalog_mod.integration_stand_candidates
integration_eligibility_policy = _catalog_mod.integration_eligibility_policy



def target_file_path(targets_dir, name):
    """Where target `name`'s published spec lives under `targets_dir`."""
    return os.path.join(targets_dir, name, TARGET_FILE)


@functools.lru_cache(maxsize=256)
def _parse_target_spec(target_file, _stat_key):
    # Resolved bundle identity and nanosecond metadata invalidate both activations and local edits.
    return TargetSpec.from_mapping(read_target_payload(target_file))


class TargetSpecInvalid(ValueError):
    """A target spec that cannot drive a run, with its ordered problems."""

    def __init__(self, name, problems):
        super().__init__(f"target {name!r} is not valid: " + "; ".join(problems))
        self.name = name
        self.problems = list(problems)


def load_target_spec(targets_dir, name):
    """Load a spec without enforcing validity for read-only history consumers."""
    target_file = os.path.realpath(target_file_path(targets_dir, name))
    if not os.path.exists(target_file) or yaml is None:
        return None
    stat = os.stat(target_file)
    directory = os.path.dirname(target_file)
    bundle = None
    if os.path.lexists(os.path.join(directory, MANIFEST_FILE)):
        manifest = read_bundle(directory, expected_revision=os.path.basename(directory))
        bundle = BundleReference(directory=directory, target=manifest.target, revision=manifest.revision)
    spec = _parse_target_spec(target_file, (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_ino, stat.st_size))
    return replace(spec, directory=directory, bundle=bundle) if spec is not None else None


def product_family_for_target(target_name, *, load_spec, default="misc"):
    """Return a target's report-tree program folder or the supplied default."""
    name = str(target_name or "").strip()
    if not name:
        return default
    spec = load_spec(name)
    family = str(spec.product_family if spec else "").strip()
    return family or default


@functools.lru_cache(maxsize=256)
def _frozen_program_by_mtime(path, _mtime):
    resolved = kernel_mod.jload(path, {})
    if not isinstance(resolved, dict):
        return "", ""
    return (
        str(resolved.get("product_family") or "").strip(),
        str(resolved.get("target_name") or "").strip(),
    )


def _frozen_program(runs_dir, run_id):
    """Return the run's frozen program and target, cached by snapshot mtime."""
    path = run_folder.resolved_target_file(runs_dir, run_id)
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return "", ""
    return _frozen_program_by_mtime(path, mtime)


def program_for_run(run_id, *, load_spec=None, runs_dir="", target_names=(), default="misc"):
    """Resolve a run's report program from its frozen snapshot, then known target names."""
    frozen, snapshot_name = _frozen_program(runs_dir, run_id) if runs_dir else ("", "")
    if frozen:
        return frozen
    if load_spec is None:
        return default
    for name in (snapshot_name, *target_names):
        family = product_family_for_target(name, load_spec=load_spec, default="")
        if family:
            return family
    return default


def hosts_claimed_by_autonomous_targets(targets_dir, *, exclude=""):
    """Declared hosts owned by other autonomous targets, preserving spec spelling.

    A scan of every spec in the tree, loaded without validation, so a sibling whose block its own
    model refuses is skipped rather than raised: one half-written spec must not cost the caller the
    whole attribution.
    """
    claimed = {}
    for name in list_target_names(targets_dir):
        if name == exclude:
            continue
        spec = load_target_spec(targets_dir, name)
        if spec is None or not spec.allows_integration_scenario(IntegrationScenario.AUTONOMOUS):
            continue
        try:
            autonomous = spec.autonomous_block()
        except SpecDeclarationInvalid:
            continue
        if autonomous is None or not autonomous.enabled:
            continue
        for _asset, address in spec.declared_addresses():
            claimed.setdefault(address, name)
    return claimed


def list_target_names(targets_dir):
    if not os.path.isdir(targets_dir):
        return []
    return sorted(
        name for name in os.listdir(targets_dir) if os.path.exists(target_file_path(targets_dir, name))
    )


_integration_capability_problems = _validation_mod._integration_capability_problems
validate_target_spec = _validation_mod.validate_target_spec
validate_target_spec.__module__ = __name__


# Compatibility facade: authority comparison has a dedicated owner, while existing imports remain stable.
AUTHORIZATION_SPEC_PATHS = _authority_mod.AUTHORIZATION_SPEC_PATHS
RUN_WRITABLE_SPEC_PATHS = _authority_mod.RUN_WRITABLE_SPEC_PATHS
LIST_ITEM = _authority_mod.LIST_ITEM
authorization_paths = _authority_mod.authorization_paths
authorization_facts_changed = _authority_mod.authorization_facts_changed
