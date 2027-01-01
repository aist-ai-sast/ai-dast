"""Artifact-backed workflow applicability and postcondition facts."""

from __future__ import annotations

import dataclasses
import os

from dastlib import kernel as kernel_mod, ledger_view as ledger_view_mod, run_folder
from dastlib.domain import (
    host_scope as host_scope_mod,
    plan_models as plan_models_mod,
    policy as policy_mod,
    verdict_queues as verdict_queues_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.domain.agent_execution_models import AgentEngagementBoundary
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.resolved_target_models import ResolvedTarget
from dastlib.domain.run_work import RunWork
from dastlib.domain.target_context_models import EnvRules
from dastlib.domain.workflow_models import (
    AgentContractName,
    DerivedQueueName,
    JobStatus,
    LaunchMode,
    ScopeRelations,
)
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    artifact_facts as artifact_facts_mod,
    plan_persistence as plan_persistence_mod,
    production as production_mod,
    resolved_target as resolved_target_mod,
    run_state_store as run_state_store_mod,
    runner_host as runner_host_mod,
)
from dastlib.scenarios.base import AuditRequirement
from dastlib.store import sync_runtime as sync_runtime_mod
from dastlib.workflow.retested_finding import RetestedFindings
from dastlib.workflow.stage_facts import ArtifactFacts, StageFacts


def execution_capacity(runs_dir, run_id):
    """Read the operator's model-session ceiling; absent or invalid policy is serial."""
    policy = IntegrationContext.load(runs_dir, run_id).execution_policy
    return max(policy.session_capacity, runner_host_mod.SERIAL_CAPACITY)


class UnreadableAuthority(ValueError):
    """The run's resolved target is present and cannot be read, so its tier is unknown."""


def _launch(runs_dir, run_id):
    """This run's launch record, with its refusal spelled the way this layer's callers classify it.

    `UnreadableAuthority` is what the CLI's refusal table knows (`cli/registry._QUERY_REFUSAL`), so a
    launch record that cannot be read exits as a refusal rather than as an engine fault.
    """
    try:
        return artifact_facts_mod.launch(runs_dir, run_id)
    except artifact_facts_mod.UnreadableLaunch as unreadable:
        raise UnreadableAuthority(str(unreadable)) from unreadable


def initial(runs_dir, run_id, scenario=None):
    """The artifact-derived facts, as they stand right now.

    Returns `ArtifactFacts` rather than the full structure on purpose: these are exactly the facts a
    refresh takes again, so a fact that does not belong to that half cannot be answered here — the
    constructor refuses it. A caller seeding a run builds the `StageFacts` and refreshes it from this.

    `scenario` defaults to nothing for a run with no armed spec, or one whose spec names a scenario
    this engine does not have; the run then reads as owing no tracker record. Both callers that have one pass it.
    """
    work = run_work(runs_dir, run_id)
    return ArtifactFacts(
        has_workflow_launch=os.path.isfile(run_folder.workflow_launch_file(runs_dir, run_id)),
        owes_research=work.research,
        owes_required_checks=work.required_checks,
        owes_coverage=work.coverage,
        durability_required=sync_runtime_mod.durable_push_required(),
        has_tracker=work.tracker and tracker_is_enabled(runs_dir, run_id),
        needs_environment_preparation=needs_environment_preparation(runs_dir, run_id),
        missing_account_refs=tuple(missing_account_refs(runs_dir, run_id)),
        needs_envelope=needs_envelope(runs_dir, run_id),
        report_tracker_required=report_tracker_required(runs_dir, run_id, scenario),
        coverage_current=coverage_current(runs_dir, run_id),
        checks_await_library=checks_await_library(runs_dir, run_id),
    )


def coverage_current(runs_dir, run_id):
    """Whether the coverage stage last measured from exactly the analysed check ids this run holds now.

    Projected, because a status seeds these facts too; a torn verdicts file reads as not current, and the
    coverage stage that then runs refuses it by name.
    """
    # Imported here: `check_publication` reaches the store, which imports this module.
    from dastlib.findings import check_publication

    counted = tuple(run_state_store_mod.load_run_state(runs_dir, run_id).coverage_counted)
    return counted == check_publication.projected_recorded_results(runs_dir, run_id).analysed_check_ids()


def checks_await_library(runs_dir, run_id):
    """Whether this run owes the shared checks an exchange. One stopped, or whose audit did not pass, owes none.

    The lessons are final once the closing job has completed; until then a repeated close may replace them. An
    accepted answer not yet written into its record comes first.
    """
    # Imported here: `check_growth` reaches the store, which imports this module.
    from dastlib.run import check_growth

    ledger = ledger_view_mod.projected_ledger(runs_dir, run_id)
    closer = ledger.job(workflow_models_mod.CoreJob.SKILL_GROWTH)
    return (closer is not None and closer.status == JobStatus.COMPLETED
            and run_state_store_mod.load_run_state(runs_dir, run_id).audit_done
            and not run_folder.stop_requested(runs_dir, run_id)
            and all(job.status != JobStatus.PUBLICATION_PENDING for job in ledger.jobs)
            and check_growth.GrowthStore(runs_dir, run_id).awaits_library())


def run_work(runs_dir, run_id) -> RunWork:
    """`run/artifact_facts.run_work`, with an unreadable launch as this layer's own refusal."""
    try:
        return artifact_facts_mod.run_work(runs_dir, run_id)
    except artifact_facts_mod.UnreadableLaunch as unreadable:
        raise UnreadableAuthority(str(unreadable)) from unreadable


def scenario_stage_ids(runs_dir, run_id, scenario, spec):
    """The mechanical stages this run's scenario steps require, in declaration order.

    Here rather than in the stage builder because two consumers must agree about it: the dispatcher,
    which performs the stages, and the operator queue's planned projection, which lists the work the
    run owes. Derived in one of them only, the other silently answers `()` and omits a stage the run
    will perform.
    """
    return tuple(dict.fromkeys(
        stage_id for step in owed_steps(runs_dir, run_id, scenario, spec=spec) for stage_id in step.requires_stages
    ))


def seeded(runs_dir, run_id, scenario=None, *, spec=None):
    """The facts a run enters dispatch with: its identity, the artifact half, and its scenario's stages.

    One owner, because a stage's `applies` may read any field and two places build this structure. A
    seeding that fills only part of it does not fail — the predicate reads a default and answers no,
    so the stage is simply absent from whatever that caller projects.
    """
    facts = StageFacts(runs_dir=runs_dir, run_id=run_id)
    facts.refresh(initial(runs_dir, run_id, scenario))
    facts.scenario_stage_ids = scenario_stage_ids(runs_dir, run_id, scenario, spec)
    return facts


def needs_envelope(runs_dir, run_id):
    """Return whether an integration request requires the Phase-8 envelope."""
    return IntegrationContext.load(runs_dir, run_id).awaits_report


def missing_account_refs(runs_dir, run_id):
    """Credential refs admission found empty, from the immutable launch preparation."""
    refs = _launch(runs_dir, run_id).prepared.auth.missing_account_refs
    return tuple(ref for ref in refs if ref.strip())


def declared_dependencies(runs_dir, run_id):
    """The `depends_on` rows of the run's resolved target, each identified by its `target`."""
    return job_target(runs_dir, run_id).named_dependencies


def required_dependencies(runs_dir, run_id):
    """The declared dependencies this run's work cannot do without."""
    return tuple(row for row in declared_dependencies(runs_dir, run_id) if not row.optional)


def needs_environment_preparation(runs_dir, run_id):
    """A full test run always prepares fixtures; declared dependencies also need their runbook."""
    rules = artifact_facts_mod.env_rules(runs_dir, run_id)
    return rules == EnvRules.FULL or bool(declared_dependencies(runs_dir, run_id))


def tracker_is_enabled(runs_dir, run_id):
    """Return whether the armed target enables tracker synchronization."""
    return artifact_facts_mod.tracker_is_enabled(runs_dir, run_id)


def report_tracker_required(runs_dir, run_id, scenario):
    return bool(
        scenario is not None and scenario.audit_requirements().tracker_record and tracker_is_enabled(runs_dir, run_id)
        and launch_mode(runs_dir, run_id) is LaunchMode.ATTENDED
    )


def record_plan_rows(facts, runs_dir, run_id):
    """Count this run's worklist onto the facts: every row, and the floor rows required checks live in.

    Written onto the structure rather than returned as a pair, because a second shape holding the
    same two counts is one more place for them to disagree about which plan they describe. The run
    is named by the caller like every other reader here, so a default-constructed structure cannot
    make this read an empty path and record a plan of nothing.
    """
    plan = plan_persistence_mod.load_plan(runs_dir, run_id)
    facts.plan_rows = len(plan.all_rows())
    facts.floor_rows = len(plan.section_rows(plan_models_mod.PlanSection.FLOOR))


#: Target capability required for a scenario audit requirement, when one exists.
CAPABILITY_FOR_REQUIREMENT = {AuditRequirement.PROD_VALIDATION: "has_prod_tier"}


def requirement_met(scenario, requirement: AuditRequirement, *, spec):
    """Whether an audit requirement this scenario declares is actually met for this target.

    One evaluator for both things that branch on a requirement: whether a scenario step runs, and
    whether the run owes the derived queue that step feeds. Written twice, the two drift and the run
    mints work its own queue does not offer.
    """
    if not getattr(scenario.audit_requirements(), requirement):
        return False
    capability = CAPABILITY_FOR_REQUIREMENT.get(requirement)
    if capability is None:
        return True
    return bool(spec is not None and getattr(spec.capabilities(), capability, False))


def step_applies(scenario, step, *, spec):
    """Whether this run owes the step: always, or when the audit requirement it names is met."""
    return not step.applies_when or requirement_met(scenario, step.applies_when, spec=spec)


def owed_steps(runs_dir, run_id, scenario, *, spec):
    """The scenario steps this run performs, in declaration order."""
    if scenario is None or not run_work(runs_dir, run_id).scenario_steps:
        return ()
    return tuple(step for step in scenario.steps() if step_applies(scenario, step, spec=spec))


def authority(runs_dir, run_id, *, validation_asset="", asset=""):
    """Return the tier rules and launch mode stamped onto a job the run adds.

    The rules are those of the environment `job_target` answers for the job, so the two cannot differ.

    Where the run may send traffic is not stamped: `engagement_boundary` states it, read fresh each time,
    because the related assets a run accepts widen it while the run works.
    """
    granted = _tested_authority(runs_dir, run_id)
    if not validation_asset or not production_mod.wider_than_production(granted.env_rules):
        return granted
    return dataclasses.replace(granted, env_rules=job_target(runs_dir, run_id, validation_asset, asset).env_rules)


def _tested_authority(runs_dir, run_id):
    """The authority of a job on the tier this run tests."""
    path = run_folder.resolved_target_file(runs_dir, run_id)
    if not os.path.exists(path):
        # Phase 0 uses its immutable launch record before the Phase 2 snapshot exists.
        launch = _launch(runs_dir, run_id)
        # `prepared` always validates to a `RunPreparation`, so testing the object for truth would
        # answer yes for a launch that carries no preparation at all. `says_anything` asks whether
        # the payload carried any key under it.
        prepared = launch.phase_0_prepared and launch.prepared.says_anything()
        # Blank rules narrow what an unresolved launch may do.
        return workflow_models_mod.GrantedAuthority(
            env_rules=launch.prepared.env_rules if prepared else "",
            launch_mode=str(launch_mode(runs_dir, run_id) or ""),
        )
    resolved = kernel_mod.json_file_or_default(path, None)
    if not isinstance(resolved, dict):
        # A present but unreadable authority artifact must fail closed.
        raise UnreadableAuthority(f"cannot read this run's resolved target from {path}")
    return workflow_models_mod.GrantedAuthority(
        env_rules=ResolvedTarget.model_validate(resolved).env_rules,
        launch_mode=str(launch_mode(runs_dir, run_id) or ""),
    )


def job_target(runs_dir, run_id, validation_asset="", asset="") -> ResolvedTarget:
    """The environment one job works in: the tier the run tests, or production for a job that validates a
    production asset: that of the dependency `asset` names, else the target's own.

    The one answer to which addresses, rules, login methods and accounts are the job's, so none of them can
    be the tested stand's while the asset is production's.
    """
    if validation_asset:
        return production_mod.production_target_for_run(runs_dir, run_id, asset)
    return resolved_target_mod.of_run(runs_dir, run_id)


def discovered_asset(runs_dir, run_id, address) -> str:
    """The host of the run's discovered pool that `address` is on, for a target whose assets are the hosts it
    discovers; "" for one that declares its assets by name, and for a host outside the pool."""
    if job_target(runs_dir, run_id).asset_names:
        return ""
    host = host_scope_mod.scope_host(address)
    return host if host and host in map(host_scope_mod.canonical_host, engagement_assets(runs_dir, run_id)) else ""


def launch_mode(runs_dir, run_id) -> LaunchMode | None:
    """The adapter that admitted this run; it changes gate policy, never research content.

    `None` for a run whose launch record names no mode this engine knows — an absence, not a third
    mode: `dispatch.MODES` is keyed on every member of `LaunchMode`, so a run that is neither is one
    nothing admitted rather than one admitted differently.
    """
    return _launch(runs_dir, run_id).mode or None


def sqlmap_allowed(runs_dir, run_id) -> bool:
    """Whether this run may run sqlmap: an operator at the console may, an unattended run only by its policy."""
    if launch_mode(runs_dir, run_id) == LaunchMode.ATTENDED:
        return True
    return policy_mod.run_policy(runs_dir, run_id).value("sqlmap", "allow") is True


def degradation_caveats(runs_dir, run_id):
    """Operator-visible losses every later agent job must carry, from the gate outcome owner."""
    state = run_state_store_mod.load_run_state(runs_dir, run_id)
    caveats = []
    for row in state.degradations:
        if not row.gate:
            continue
        detail = row.detail or "the run continued with this declared degradation"
        provenance = (
            f" [{row.answer_source}; {row.policy_path}={row.answer}]"
            if row.answer_source and row.policy_path and row.answer
            else ""
        )
        caveats.append(f"{row.gate}{provenance}: {detail}")
    return tuple(caveats)


def armed_assets(runs_dir, run_id):
    """Return the frozen scoped surface, falling back to the resolved or launch hosts."""
    scoped = kernel_mod.jload(run_folder.scoped_assets_file(runs_dir, run_id), {})
    rows = scoped.get("all") if isinstance(scoped, dict) else None
    if isinstance(rows, list) and rows:
        return tuple(str(row) for row in rows if isinstance(row, str) and row.strip())
    resolved = kernel_mod.jload(run_folder.resolved_target_file(runs_dir, run_id), {})
    host = str(resolved.get("target_host") or "") if isinstance(resolved, dict) else ""
    if not host:
        return tuple(row for row in _launch(runs_dir, run_id).hosts if row.strip())
    return (host,)


def accepted_relations(runs_dir, run_id):
    """The related assets this run has accepted, as the addresses an agent may work."""
    payload = kernel_mod.json_file_or_default(run_folder.workflow_scope_relations_file(runs_dir, run_id), {})
    stored = ScopeRelations.model_validate(payload if isinstance(payload, dict) else {})
    return tuple(row.asset for row in stored.relations if row.asset)


def work_addresses(runs_dir, run_id, job) -> tuple[str, ...]:
    """Where this job sends its requests, which its `scope` states only for work done where its verdict is about."""
    if job.validation_asset:
        return (job.validation_asset,)
    if job.agent_contract == AgentContractName.RETEST:
        retested = RetestedFindings(runs_dir, run_id)
        findings = [finding for row_id in job.plan_rows if (finding := retested.of(row_id))]
        if findings:
            return tuple(address for finding in findings for address in finding.addresses)
    return tuple(job.scope)


def engagement_boundary(runs_dir, run_id, *, job=None):
    """The one statement of where this run may send traffic. Every job's authority carries it, the pre-tool
    guard enforces it, and relation admission and agent-proposed work ask its `exclusion_of`.

    `in_scope` is what the run was armed with, the related assets it accepted and the addresses it was launched to
    re-test findings at, plus the production the job it is stated to tests: the assigned address for a production
    validation, and every one for a re-test. `production` is every production address the run's findings are
    re-tested at (`ProductionSurface.counterparts`). `excluded` is what the
    spec authorising the engagement excludes (`targets.engagement_exclusions`), which raises when that spec
    exists and cannot be read, and for work on a dependency's production also what its own target excludes.
    """
    production = tuple(production_mod.projected_production_surface(runs_dir, run_id).counterparts())
    in_scope = [
        *engagement_assets(runs_dir, run_id), *accepted_relations(runs_dir, run_id),
        *(address for finding in RetestedFindings(runs_dir, run_id) for address in finding.addresses)]
    if job is not None and job.agent_contract == AgentContractName.PRODVAL:
        in_scope += work_addresses(runs_dir, run_id, job)
    if job is not None and job.agent_contract == AgentContractName.RETEST:
        in_scope += production
    excluded = list(targets_mod.engagement_exclusions(runs_dir, run_id))
    if about := _asset_taken_to_production(runs_dir, run_id, job):
        dependency = production_mod.dependency_production(runs_dir, run_id).get(about)
        excluded += dependency.exclude if dependency else ()
    return AgentEngagementBoundary(
        in_scope=list(kernel_mod.dedup_keep_order(in_scope)),
        production=list(production),
        excluded=list(kernel_mod.dedup_keep_order(excluded)),
    )


def _asset_taken_to_production(runs_dir, run_id, job) -> str:
    """What a job that may work on production is about; "" for any other job."""
    if job is None:
        return ""
    if job.agent_contract == AgentContractName.PRODVAL:
        return job.asset
    if job.agent_contract == AgentContractName.RETEST:
        findings = RetestedFindings(runs_dir, run_id)
        return next((found.row.asset for row in job.plan_rows if (found := findings.of(row)) and found.row), "")
    return ""


def engagement_assets(runs_dir, run_id):
    """Return the immutable authority pool, which may exceed the selected floor."""
    rows = _launch(runs_dir, run_id).engagement_assets
    if rows:
        return tuple(row for row in rows if row.strip())
    return armed_assets(runs_dir, run_id)


def queue_candidates_for_run(runs_dir, run_id, queue_name, rows):
    """Resolve queue candidates against the run's immutable production surface.

    Reads the armed spec tolerantly, because this projects what a run still owes, and a status must stay
    readable for a run interrupted mid-write; the dispatcher refuses a torn run before it drives any
    phase. Minting durable work from it refuses for itself in `queue_updates._validation_asset`, where
    the asset is stamped into the job.
    """
    production = None
    if queue_name == DerivedQueueName.PRODVAL:
        production = production_mod.projected_production_surface(runs_dir, run_id)
    return verdict_queues_mod.queue_candidates(queue_name, rows, production=production)
