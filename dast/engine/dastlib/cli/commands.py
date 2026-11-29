"""Handlers for core CLI commands."""

from __future__ import annotations

import json
import os
import sys

from dastlib import (
    org_config as org_config_mod,
    scaffold as scaffold_mod,
    source_pin as source_pin_mod,
)
from dastlib.dispatch import for_scenario
from dastlib.findings import agent_ingest as agent_ingest_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import snapshot_runtime as snapshot_runtime_mod
from dastlib.scenarios import registry as scenarios_registry_mod

try:
    import yaml
except Exception:
    yaml = None


def cmd_init(args, runtime):
    """Create the runtime tree and the history database, so a first run has somewhere to write."""
    layout = runtime.layout
    os.makedirs(layout.runs_dir, exist_ok=True)
    os.makedirs(layout.reports_dir, exist_ok=True)
    runtime.open_connection().close()
    print(f"initialised {layout.database_path}")


def cmd_assert_synced(args, runtime):
    """Synchronise a source repo to a ref and assert HEAD landed on it — deterministic replacement for
    the orchestrator manually running git and eyeballing the result."""
    result = snapshot_runtime_mod.assert_synced(
        args.repo, args.ref, project_root=runtime.layout.instance_root, repos=runtime.settings.repos)
    print(json.dumps(result.to_wire()))
    if not result.ok:
        print(f"FAIL: {result.reason or 'sync assertion failed'}")
        sys.exit(1)


def cmd_pin_source(args, runtime):
    """Resolve a target's source_pin (deployed version endpoint or branch tip) and check the repo
    out to that commit. Thin CLI wrapper over dastlib.source_pin.resolve_source_pin — the shared
    resolver the host-side stand resolver also uses."""
    spec = runtime.load_spec(args.target)
    if not spec:
        print(f"target '{args.target}' not found/invalid")
        sys.exit(1)
    try:
        result = source_pin_mod.resolve_source_pin(
            spec, args.host,
            project_root=runtime.layout.instance_root,
            repos=runtime.settings.repos,
            branch=getattr(args, "branch", ""),
            token_file=args.token_file,
            fetch=args.fetch,
            checkout=not args.no_checkout,
            repo=getattr(args, "repo", ""),
        )
    except source_pin_mod.SourcePinError as exc:
        print(f"FAIL: {exc}")
        sys.exit(1)
    print(json.dumps(result.to_wire()))


def cmd_resolve_stand(args, runtime):
    """Resolve the live deployed stand nearest an AIST trigger ref for a dynamic-inventory target,
    and print it as JSON. Deterministic replacement for a scan session hand-enumerating stands:
    candidates and their deployed commits are resolved LIVE (never a frozen pin), then ranked by
    git ancestry against the requested ref (GIT_HASH / GIT_BRANCH / GIT_TAG) so the run scans the
    stand actually running the requested version. Exits non-zero (fail-closed) when none matches."""
    from dastlib import (
        integration_contract as ic,
        stand_resolution as stand_resolution_mod,
        stand_selection as stand_selection_mod,
    )
    from dastlib.stand_selection import StandSelectionError

    spec = runtime.load_spec(args.target)
    if not spec:
        print(f"target '{args.target}' not found/invalid")
        sys.exit(1)
    try:
        cfg = targets_mod.integration_dynamic_config(spec)
        eligibility = targets_mod.integration_eligibility_policy(spec)
    except targets_mod.TargetCapabilityError as exc:
        # The refusal names the block it is about; this line must not claim one of its own.
        print(f"FAIL: target '{args.target}' cannot be resolved to a stand: {exc}")
        sys.exit(1)
    try:
        trigger = ic.DastTrigger(repository_key=args.repo or cfg.commit_repo, type=args.type, ref=args.ref)
    except ic.DastContractError as exc:
        print(f"FAIL: invalid trigger: {exc}")
        sys.exit(1)
    try:
        selection = stand_resolution_mod.resolve_stand_for_trigger(
            spec, cfg, eligibility, trigger,
            project_root=runtime.layout.instance_root,
            repos=runtime.settings.repos,
            token_file=args.token_file,
        )
    except StandSelectionError as exc:
        # The per-stand reasons too: `NO_ELIGIBLE_STAND` alone leaves an operator to guess whether the
        # pool was empty, mislabelled, or every candidate ahead of the ref they asked for.
        print(json.dumps({
            "resolved": False,
            "reason": getattr(exc, "code", str(exc)),
            "excluded_stands": stand_selection_mod.exclusions_to_wire(getattr(exc, "exclusions", ())),
        }, default=str))
        sys.exit(1)
    winner = selection.winner
    host = spec.resolve_environment(winner.stand_id, tier_override=cfg.tier).host
    print(json.dumps(
        {
            "resolved": True,
            "target": args.target,
            "stand": winner.stand_id,
            "host": host,
            # The repository the trigger named, and the commit the stand was ranked on for it.
            "repository_key": trigger.repository_key,
            "commit": winner.commit_for(trigger.repository_key),
            "source_commits": winner.source_commits,
            "selection": selection.to_wire(),
        },
        sort_keys=True,
    ))


def cmd_ingest_agents(args, runtime):
    """Backfill subagent transcripts into the run's activity.jsonl (idempotent).

    Documented SubagentStop-based capture (activity_logger_subagent.py) handles this
    live for future runs; this is the backfill/repair + audit-time safety net.
    """
    files, entries = agent_ingest_mod.ingest_run_subagents(runtime.layout, args.run_id)
    print(f"ingest-agents {args.run_id}: {entries} entr(y/ies) from {files} subagent transcript(s)")


def cmd_subagent_canary(args, runtime):
    """Scripted subagent-logging verification: ingest finished subagent transcripts, then
    confirm a canary token echoed by a canary subagent reached activity.jsonl.

    Spawning the canary subagent is an Agent-tool action (a script cannot create a
    subagent); this command is the deterministic ingest+check half. Exit 3 on FAIL so
    the orchestrator aborts the fan-out (mirrors the logging canary)."""
    from dastlib import run_folder

    files, entries = agent_ingest_mod.ingest_run_subagents(runtime.layout, args.run_id)
    activity_log_path = run_folder.activity_log_file(runtime.layout.runs_dir, args.run_id)
    found = False
    if os.path.exists(activity_log_path):
        with open(activity_log_path) as activity_log_file:
            found = any(args.token in line for line in activity_log_file)
    if found:
        print(
            f"SUBAGENT-CANARY OK: token captured (ingested {entries} entr(y/ies) "
            f"from {files} transcript(s)) — subagent logging live."
        )
        return
    print(f"SUBAGENT-CANARY FAIL: token '{args.token}' absent after ingesting {files} subagent transcript(s). "
          f"Subagent evidence is NOT being captured — resolve before fanning out (verdicts would audit UNVERIFIED).")
    sys.exit(3)


def _targets_list(runtime):
    for name in targets_mod.list_target_names(runtime.layout.target_specs_dir):
        spec = runtime.load_spec(name)
        description = (spec.description if spec else "?")[:70]
        component_type = spec.component_type if spec else "?"
        print(f"  {name:16} [{component_type:14}] {description}")


def _targets_show(args, runtime):
    spec = runtime.load_spec(args.name)
    if not spec:
        print(f"target '{args.name}' not found/invalid")
        sys.exit(1)
    print(json.dumps(spec.to_dict(), indent=2, default=str))


def _targets_capabilities(args, runtime):
    spec = runtime.load_spec(args.name)
    if not spec:
        print(f"target '{args.name}' not found/invalid")
        sys.exit(1)
    default_tier = spec.environments.get("default_tier") if isinstance(spec.environments, dict) else ""
    tier = str(getattr(args, "tier", "") or default_tier or "")
    scenario_type = scenarios_registry_mod.scenario_type_for(spec.to_dict())
    capabilities = spec.capabilities(tier, scenario_type=scenario_type).model_dump(
        by_alias=True, exclude_unset=True
    )
    capabilities["tier"] = tier
    # Transport/credentials are organisation-wide; which queries apply is a reviewed target fact.
    capabilities["has_tracker"] = bool(
        runtime.settings.org.get("tracker")
        and isinstance(spec.tracker, dict)
        and spec.tracker.get("enabled")
        and spec.tracker.get("queries")
    )
    # Both launch modes consume the same scenario dispatch declaration.
    try:
        capabilities["dispatch"] = for_scenario(scenario_type).to_dict()
    except scenarios_registry_mod.UnknownScenario as refusal:
        # Phase 0 of both dispatching contracts runs this command, so a spec naming a scenario the engine
        # does not carry has to read as a stated refusal rather than as a traceback. `refusal.args[0]`
        # because `UnknownScenario` subclasses `KeyError`, whose `str()` adds quotes.
        print(f"targets capabilities: {refusal.args[0]}")
        sys.exit(2)
    print(json.dumps(capabilities, indent=2, default=str))


def _targets_scaffold(args, runtime):
    if not args.name:
        print("targets scaffold: a target name is required "
              "(e.g. `targets scaffold acme-api --component-type api-backend`)")
        sys.exit(1)
    if yaml is None:
        print("pyyaml not installed — cannot emit a target.yaml")
        sys.exit(2)
    spec_dict = scaffold_mod.scaffold_target_spec(
        args.name,
        component_type=getattr(args, "component_type", "") or "",
        product_family=getattr(args, "product_family", "") or "",
        scenario_type=getattr(args, "scenario", "") or "",
        integration=getattr(args, "integration", False),
    )
    target_dir = os.path.join(runtime.layout.target_specs_dir, args.name)
    target_file = os.path.join(target_dir, "target.yaml")
    if os.path.exists(target_file) and not getattr(args, "force", False):
        print(f"targets scaffold: {target_file} already exists (use --force to overwrite)")
        sys.exit(1)
    os.makedirs(target_dir, exist_ok=True)
    with open(target_file, "w", encoding="utf-8") as scaffold_fh:
        yaml.safe_dump(spec_dict, scaffold_fh, sort_keys=False, default_flow_style=False, width=100)
    print(f"scaffolded {target_file} — complete the REPLACE-ME/TODO fields, then: targets validate {args.name}")


def _targets_validate(args, runtime):
    layout = runtime.layout
    names = [args.name] if args.name else targets_mod.list_target_names(layout.target_specs_dir)
    if yaml is None:
        print("pyyaml not installed — cannot validate")
        sys.exit(2)
    # An unreadable AWS-profile block is an organisation-config error, and it is reported as one here
    # rather than reaching the operator as a traceback out of a command whose job is to report problems.
    try:
        declared_aws_profiles = runtime.declared_aws_profiles
    except org_config_mod.AwsProfilesInvalid as error:
        print(f"targets validate: {error}")
        sys.exit(2)
    _skill_paths, duplicate_skills = runtime.skill_index()
    bad = 0
    for name in names:
        target_file = os.path.join(layout.target_specs_dir, name, "target.yaml")
        try:
            with open(target_file, encoding="utf-8") as spec_file:
                payload = yaml.safe_load(spec_file.read())
        except OSError as error:
            print(f"  [FAIL] {name}\n      - cannot read {target_file}: {error}")
            bad += 1
            continue
        # One definition of "valid", shared with the run's load path and the test suite.
        problems = targets_mod.validate_target_spec(
            payload,
            schema_path=layout.target_schema_path,
            resolve_scenario_type=scenarios_registry_mod.scenario_type_for,
            resolve_spec_model=scenarios_registry_mod.resolve_spec_model,
            resolve_launch_requirements=scenarios_registry_mod.launch_requirements_for,
            resolve_check_skill=runtime.check_skill,
            duplicate_skill_names=tuple(duplicate_skills),
            declared_aws_profiles=declared_aws_profiles,
        )
        mark = "OK" if not problems else "FAIL"
        print(f"  [{mark}] {name}" + ("" if not problems else "\n      - " + "\n      - ".join(problems)))
        bad += bool(problems)
    sys.exit(1 if bad else 0)


def _targets_skill_path(args, runtime):
    skill_paths, _ = runtime.skill_index()
    path = skill_paths.get(args.name)
    if not path:
        print(f"skill '{args.name}' not found under .claude/commands/**")
        sys.exit(1)
    print(os.path.relpath(path, runtime.layout.project_root))


def _targets_authorising_paths(args, runtime):
    """Print the spec paths a run may not change, for the target named or for every scenario at once.

    The one place a contract, a doctrine page or a person asks. It reports the answer rather than
    working it out: the scenario's paths come from the registry the gate asks, and the union from the
    comparison that enforces it, so this cannot say something the gate does not do.

    JSON, and `protected` kept apart from `run_writable`, because the reader is usually an agent
    deciding whether an edit it is about to make will stop the run — and one that mistook a writable
    path for a protected one would refuse the account descriptor its own runbook orders it to write.
    """
    name = str(getattr(args, "name", "") or "")
    spec = runtime.load_spec(name) if name else None
    if name and not spec:
        print(f"target '{name}' not found/invalid")
        sys.exit(1)
    if spec is None:
        scenario = "every scenario at once — name a target for the set one run is held to"
        scenario_paths = scenarios_registry_mod.every_authorization_spec_path()
    else:
        scenario = scenarios_registry_mod.scenario_type_for(spec.to_dict())
        scenario_paths = scenarios_registry_mod.authorization_spec_paths_for(spec.to_dict())
    print(json.dumps({
        "target": name,
        "scenario": scenario,
        "protected": list(targets_mod.authorization_paths(scenario_paths)),
        "run_writable": sorted(targets_mod.RUN_WRITABLE_SPEC_PATHS),
    }, indent=2))


#: In the order the parser offers them, which is the order this map is written in — `choices` is derived
#: from these keys, so the two cannot disagree about which actions exist or about how they are listed.
TARGET_ACTIONS = {
    "list": lambda args, runtime: _targets_list(runtime),
    "show": _targets_show,
    "validate": _targets_validate,
    "capabilities": _targets_capabilities,
    "authorising-paths": _targets_authorising_paths,
    "scaffold": _targets_scaffold,
    "skill-path": _targets_skill_path,
}


def cmd_targets(args, runtime):
    """Read, validate, scaffold and locate the target specs and the skills they name."""
    TARGET_ACTIONS[args.action](args, runtime)
