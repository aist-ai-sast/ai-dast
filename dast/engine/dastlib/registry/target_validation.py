"""Target-spec shape, organisation, reference, and cross-field validation."""

from __future__ import annotations

import functools
import json
import os

import jsonschema
from pydantic import ValidationError

from dastlib.registry import spec_models, target_catalog as target_catalog_mod
from dastlib.registry.target_spec import _ENVIRONMENT_METADATA_KEYS, TargetSpec


@functools.lru_cache(maxsize=4)
def load_target_schema(schema_path):
    with open(schema_path, encoding="utf-8") as schema_file:
        return json.load(schema_file)


def _target_model_problems(payload, resolve_scenario_type, resolve_spec_model):
    scenario_type = resolve_scenario_type(payload)
    try:
        model = resolve_spec_model(scenario_type)
    except KeyError as error:
        return [str(error)]
    try:
        model.model_validate(payload)
    except ValidationError as error:
        return spec_models.model_problems(error, f"{scenario_type} model")
    return []


def _organisation_schema_problems(payload, schema_path):
    # An organisation may tighten the product model with an optional local JSON Schema.
    if not schema_path or not os.path.isfile(schema_path):
        return []
    schema = load_target_schema(schema_path)
    try:
        validator = jsonschema.validators.validator_for(schema)
        validator.check_schema(schema)
        validator(schema).validate(payload)
    except jsonschema.ValidationError as error:
        location = "/".join(str(part) for part in error.absolute_path) or "(root)"
        return [f"organisation schema: {location}: {error.message}"]
    except jsonschema.SchemaError as error:
        return [f"organisation schema file is invalid: {error.message}"]
    return []


def _skill_reference_problems(payload, resolve_check_skill):
    """Every row that owes a check names a skill that can be INVOKED as a check.

    Asked of the same resolver the planner and the packet builder ask, rather than of an index over
    every skill of every kind: a row naming a reference skill validates clean against the wider index,
    and then settles `cannot-perform` at plan time — which the audit drops from the floor it holds the
    run to. The spec's author is the one who can fix it, so the refusal belongs where they are.
    """
    # Each section with whether a row of it owes a check at all. A regression tracker query owes one and
    # a dedup query owes none, which its own model decides, so the tracker section is the one that
    # tolerates a blank here. The three others declare work, and a blank there would settle the row
    # `cannot-perform` at plan time and drop it from the floor the audit holds the run to.
    sections = [
        (name, payload.get(name) or [], True)
        for name in (*spec_models.SECTION_FIELDS.values(), "network_checks")
    ]
    sections.extend(
        (f"assets[{asset.get('id')!r}].{name}", asset.get(name) or [], True)
        for asset in _declared_assets(payload)
        for name in spec_models.SECTION_FIELDS.values()
    )
    # A `tracker:` that is not a mapping is a spec defect the model reports; reading it for queries here
    # would raise instead, and this function runs on the raw payload whether or not the model validated.
    tracker = payload.get("tracker")
    sections.append(("tracker.queries", (tracker.get("queries") or []) if isinstance(tracker, dict) else [], False))
    problems = []
    for section, entries, owes_a_check in sections:
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            skill = entry.get("skill")
            label = entry.get("id") or skill or "(unnamed)"
            if not skill:
                if owes_a_check:
                    problems.append(f"{section}: '{label}' names no skill, so no check can perform it")
                continue
            if not resolve_check_skill(skill):
                problems.append(
                    f"{section}: '{label}' -> skill '{skill}' is not a check; a plan row's skill is "
                    f"invoked as /checks:{skill} and no such check exists"
                )
    return problems


def _declared_assets(payload):
    """The `assets` rows that are mappings; a malformed block is the model's to report."""
    assets = payload.get("assets")
    return [asset for asset in assets if isinstance(asset, dict)] if isinstance(assets, list) else []


def _check_placement_problems(payload, resolve_scenario_type, resolve_spec_model, check_names_host):
    """Whether every check sits where the scenario's spec shape says it can bind (`placement_problems`)."""
    try:
        model = resolve_spec_model(resolve_scenario_type(payload))
    except KeyError:
        return []
    return model.placement_problems(payload, check_names_host)


def _aws_profile_problems(payload, declared_aws_profiles):
    """A tier naming an AWS profile the organisation does not declare is a configuration error.

    Not a warning and not a skip: the declared set is what an operator-login gate branches on, so an
    undeclared name would resolve to no branch at all and the gate would silently not happen.
    """
    environments = payload.get("environments")
    if not isinstance(environments, dict):
        return []
    declared = set(declared_aws_profiles)
    problems = []
    for tier, settings in environments.items():
        profile = (settings or {}).get("aws_profile") if isinstance(settings, dict) else None
        if profile and str(profile) not in declared:
            problems.append(
                f"environments.{tier}.aws_profile names {profile!r}, "
                "which org config does not declare under aws.profiles"
            )
    return problems


#: Spec keys the engine no longer reads. The models accept unknown keys, so a re-declaration would
#: otherwise validate and be ignored, leaving the spec saying one thing and the run doing another.
_RETIRED_SPEC_KEYS = (
    ("sources", "branch", "the ref a run synchronises comes from the trigger, else the mirror's own origin/HEAD"),
)

def _retired_spec_key_problems(payload):
    """A declaration the engine dropped, refused rather than ignored."""
    problems = []
    for section, key, replacement in _RETIRED_SPEC_KEYS:
        rows = payload.get(section)
        for index, row in enumerate(rows if isinstance(rows, list) else ()):
            if isinstance(row, dict) and key in row:
                problems.append(f"{section}[{index}].{key} is no longer read — {replacement}")
    return problems


def _account_tier_problems(payload):
    """An account row naming a tier the spec does not declare removes that account from every run.

    Same failure shape as an undeclared AWS profile, and just as silent: `accounts_for_tier` keeps a row
    only for the tier it names, so a mistyped name drops the credential from `account_refs` AND from the
    missing-key list — the run then tests unauthenticated with nothing recording the gap.
    """
    environments = payload.get("environments")
    accounts = (payload.get("auth") or {}).get("accounts") if isinstance(payload.get("auth"), dict) else None
    if not isinstance(environments, dict) or not isinstance(accounts, list):
        return []
    declared = {
        str(name)
        for name, block in environments.items()
        if name not in _ENVIRONMENT_METADATA_KEYS and isinstance(block, dict)
    }
    problems = []
    for account in accounts:
        tier = str((account or {}).get("tier") or "") if isinstance(account, dict) else ""
        if tier and tier not in declared:
            problems.append(
                f"auth.accounts[{(account.get('ref') or '?')!r}].tier names {tier!r}, "
                f"which environments does not declare ({', '.join(sorted(declared)) or 'none'})"
            )
    return problems


def _repository_key_problems(payload, prior_problems):
    """Which repositories this target publishes under, against what its run can bind and resolve.

    Each rule here refuses, while the spec's author is present, a disagreement that would otherwise
    surface after the run is over — the whole report refused at import, or a floor row settled
    unperformable at plan time.
    """
    if prior_problems:
        return []
    spec = TargetSpec.from_mapping(payload)
    declared = spec.integration_repository_keys()
    bindable = (*spec.source_repository_names(), *spec.source_archives())
    problems = []
    # Phase 1 checks out every declared entry, but the stored pin and the change-analysis baseline
    # record the first one only. A second entry would therefore be checked out and then attributed to
    # nothing, silently — so the author is refused here rather than the run reporting success. Lifting
    # this means carrying `source_commits`' per-repository shape into the stored artifact.
    if len(spec.pinned_repository_names()) > 1:
        problems.append(
            "source_pin: declares more than one entry, which the stored pin cannot yet record: the "
            "run would check each repository out and attribute its findings to the first alone"
        )
    # Only a target published under several repositories carries sections, and only a section needs a
    # revision. A target with one key publishes the flat list, where a key naming no source is the
    # ordinary shape of a target triggered by a commit whose code this run does not read.
    if len(declared) > 1:
        unresolvable = [key for key in declared if key not in spec.recorded_repository_names()]
        if unresolvable:
            problems.append(
                "integration: `repository_keys` declares " + ", ".join(unresolvable) + ", which no "
                "`sources[]` or `source_pin` entry names, so its section would carry no revision"
            )
    for entry in spec.required_check_rows():
        repository = str(entry.repository or "")
        if not repository:
            continue
        label = entry.id or repository
        # Checked against what `_source_root` binds from, which is `sources[]` alone — a row naming the
        # `source_pin` repository would pass a laxer gate here and then fail at job build.
        if repository not in bindable:
            problems.append(
                f"required_checks: '{label}' names repository '{repository}', which this target's "
                f"`sources[]` do not declare, so no checkout binds for it"
            )
        elif declared and repository not in declared:
            problems.append(
                f"required_checks: '{label}' names repository '{repository}', which "
                f"`integration.repository_keys` does not declare, so its findings have no section"
            )
    return problems


def _inventory_problems(spec, inventory, launch):
    """What makes an autonomous inventory unable to name a stand an unattended run can test.

    An unattended run tests `default_tier`, so every inventory stand is one of its scannable stands; how
    the stands are ranked follows from whether a commit causes the run — by deployed commit when one does,
    by declared priority when none does.
    """
    if inventory is None:
        return []
    default_tier = spec.default_tier()
    scannable = set(spec.scannable_stand_ids(default_tier))
    foreign = [stand.id for stand in inventory.stands or () if stand.id not in scannable]
    if foreign:
        return [
            f"integration: an autonomous run tests default_tier {default_tier!r}, whose scannable stands are "
            f"{', '.join(sorted(scannable)) or 'none'}; the inventory names " + ", ".join(foreign)
        ]
    if launch.requires_repository():
        bare = [stand.id for stand in inventory.stands or () if not stand.source_commits]
        return [
            "integration: a commit-triggered target ranks its stands on their deployed commits, so every "
            "static stand declares source_commits — missing on: " + ", ".join(bare)
        ] if bare else []
    if inventory.dynamic is not None:
        return [
            "integration: dynamic inventory resolves stands against a triggering commit, which a target no "
            "commit causes never receives; declare a static inventory ranked by priority"
        ]
    return []


def _integration_capability_problems(payload, prior_problems, resolve_launch_requirements):
    # Shape errors take precedence so malformed integration data remains a reported problem, not an exception.
    if prior_problems:
        return []
    spec = TargetSpec.from_mapping(payload)
    integration = spec.integration_block()
    autonomous = integration.autonomous if integration else None
    if integration is None or not (integration.enabled or (autonomous and autonomous.enabled)):
        return []
    launch = resolve_launch_requirements(payload)
    # An integration that offers the autonomous scenario owes the block that decides whether a run of
    # it is permitted. Without this the spec validates, reaches the catalogue with
    # `autonomous_ready: false`, and every run of it is refused POLICY_DENIED — a failure the author
    # meets only at run time, which is the one `dast targets validate` exists to move earlier.
    if integration.enabled and "autonomous" in (integration.scenarios or ()) and autonomous is None:
        return ["integration: a target offering the autonomous scenario must declare `autonomous`"]
    if (
        target_catalog_mod.enters_stand_selection(
            spec, requires_declared_stands=launch.requires_declared_stands()
        )
        and autonomous
        and autonomous.enabled
        and not (autonomous.inventory and autonomous.eligibility)
    ):
        return ["integration: enabled autonomous integration requires inventory and eligibility"]
    inventory_problems = _inventory_problems(spec, autonomous.inventory if autonomous else None, launch)
    if inventory_problems or not integration.enabled:
        return inventory_problems
    try:
        target_catalog_mod.target_capability(
            spec,
            requires_repository=launch.requires_repository(),
            requires_stands=launch.requires_declared_stands(),
        )
    except target_catalog_mod.TargetCapabilityError as error:
        return [f"integration: {error}"]
    return []


def validate_target_spec(
    payload,
    *,
    schema_path,
    resolve_scenario_type,
    resolve_spec_model,
    resolve_launch_requirements,
    resolve_check_skill,
    check_names_host,
    duplicate_skill_names=(),
    declared_aws_profiles=(),
):
    """Return ordered problems using caller-supplied scenario and organisation contracts."""
    if not isinstance(payload, dict):
        return ["spec is not a mapping"]

    problems = _target_model_problems(payload, resolve_scenario_type, resolve_spec_model)
    problems.extend(_organisation_schema_problems(payload, schema_path))
    if duplicate_skill_names:
        problems.append(
            "skill basenames must be unique across the skill tree — duplicated: " + ", ".join(duplicate_skill_names),
        )
    problems.extend(_skill_reference_problems(payload, resolve_check_skill))
    problems.extend(_check_placement_problems(payload, resolve_scenario_type, resolve_spec_model, check_names_host))
    problems.extend(_aws_profile_problems(payload, declared_aws_profiles))
    problems.extend(_account_tier_problems(payload))
    problems.extend(_retired_spec_key_problems(payload))
    problems.extend(_integration_capability_problems(payload, problems, resolve_launch_requirements))
    problems.extend(_repository_key_problems(payload, problems))
    return problems
