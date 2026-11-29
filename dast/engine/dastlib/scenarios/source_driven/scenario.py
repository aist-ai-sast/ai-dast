"""Source-driven scenario plugin."""

from __future__ import annotations

from dataclasses import dataclass, fields

from dastlib import (
    integration_contract as integration_contract_mod,
    kernel as kernel_mod,
    layout as layout_mod,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain.check_result_models import PRODVAL_PREFIX
from dastlib.domain.workflow_models import DerivedQueueName
from dastlib.registry import targets as _targets_mod
from dastlib.registry.target_spec import TargetSpec
from dastlib.scenarios import fixed_host as fixed_host_mod
from dastlib.scenarios.base import (
    SCENARIO_INPUTS_KEY,
    AuditRequirements,
    GateRequest,
    GateTag,
    LaunchPreparation,
    LaunchRequirement,
    LaunchRequirements,
    ScenarioGate,
    ScenarioPhase,
    ScenarioStep,
    TargetResolution,
    gate_named,
)
from dastlib.scenarios.source_driven.spec_models import SourceDrivenTargetSpec
from dastlib.workflow import handlers as workflow_handlers

#: Agent contract registered for this scenario.
contract = ".claude/commands/scenario-source-driven.md"


scenario_type = "source-driven"

targets_mod = _targets_mod


@dataclass(frozen=True, slots=True)
class LaunchInputs:
    """The optional inputs this scenario alone understands at launch.

    Each field IS an accepted input's name, so what a launch may supply and what the run reads are
    one declaration: an input added here is accepted and read, and one that is not declared is
    refused at admission rather than accepted and silently never looked at.
    """

    token_file: str = ""

    @classmethod
    def from_context(cls, admitted):
        supplied = (admitted or {}).get(SCENARIO_INPUTS_KEY) or {}
        return cls(**{row.name: str(supplied.get(row.name) or "") for row in fields(cls)})


def launch_inputs():
    """Optional inputs this plugin alone understands at launch."""
    return frozenset(row.name for row in fields(LaunchInputs))


def describe_stands(spec, *, prepared, context):
    """Resolve every attended candidate's deployed build before the operator chooses."""
    services = context.runtime_services()

    try:
        return services.describe_aws_stands(spec, prepared.get("stands") or ())
    except services.aws_session_unavailable as unavailable:
        gate_name = _gate("aws-sso-login").name
        if gate_name in services.answered_gates(context.runs_dir, context.run_id):
            return [
                {"stand": stand, "version": "unavailable", "deployed_at": "unavailable", "suggested": False}
                for stand in prepared.get("stands") or ()
            ]
        raise GateRequest(gate_name, detail=str(unavailable)) from unavailable


def resolve_dynamic_stand(spec, *, context, project_root, repos, services, recorded=None):
    """Resolve an integration-triggered stand as this scenario's complete launch operation."""
    if isinstance(recorded, dict) and recorded.get("selected_stand"):
        return dict(recorded)
    return services.resolve_dynamic_stand(
        spec,
        context,
        project_root,
        repos,
    )


def spec_model():
    """The strict spec shape this scenario owns."""
    return SourceDrivenTargetSpec


def resolve_targets(spec, *, recon_dir, invocation_scope="", scope_is_a_file=False, limit=0):
    """Return an explicitly supplied host; stand resolution is completed by the caller."""
    del recon_dir, scope_is_a_file, limit
    return TargetResolution(hosts=(invocation_scope,) if invocation_scope else ())


def prepare_launch(spec, *, context, target_host="", invocation_scope="", scope_is_a_file=False, limit=0):
    """Resolve the already-selected stand host; source work belongs to the post-restore hook."""
    del spec, context, scope_is_a_file, limit
    host = invocation_scope or target_host
    return LaunchPreparation(hosts=(host,) if host else ())


def _admitted_trigger(admitted, *, context):
    """The admitted run's trigger, through the contract's own parser, or None.

    A row the contract refuses leaves this phase with no ref of the trigger's choosing, same as a run
    that carries none — but it is a different fact, so it is recorded. Without that, every source
    takes its mirror's default branch, the run reports success, and its findings are attributed to a
    ref nobody asked for. Parsed by `from_wire` rather than by key, so this reader admits exactly
    what every other reader of that row admits.
    """
    row = admitted.get("trigger")
    if not row:
        return None
    try:
        return integration_contract_mod.DastTrigger.from_wire(row)
    except integration_contract_mod.DastContractError as refused:
        _event(context, "stage-degraded", f"Phase 1 · admitted trigger refused: {refused}", "WARN")
        return None


def prepare_restored(spec, *, context, launch):
    """Synchronise and pin source after restore and before the run is armed.

    Two operations under one phase, each with its own gate: `sources[]` is synchronised from its
    mirror, then each `source_pin[]` entry is resolved to a deployed commit and checked out.
    """
    services = context.runtime_services()
    admitted = context.integration_context or {}
    trigger = _admitted_trigger(admitted, context=context)
    _synchronise_declared_sources(spec, context=context, services=services, trigger=trigger)
    _pin_declared_entries(
        spec,
        context=context,
        services=services,
        trigger=trigger,
        host=launch.hosts[0] if launch.hosts else "",
        token_file=LaunchInputs.from_context(admitted).token_file,
    )
    return launch


def _synchronise_declared_sources(spec, *, context, services, trigger):
    """Put every declared `sources[]` repository on the trigger's ref, else its mirror's default."""
    for repository in spec.source_repository_names():
        repository_path = layout_mod.target_repo_dir(context.project_root, context.repos, repository)
        # Prefer the triggering ref; otherwise use the mirror's default branch.
        ref = ""
        if trigger is not None and trigger.repository_key == repository:
            ref = trigger.ref
        if not ref:
            _event(context, "stage-started", f"Phase 1 · reading the default branch of {repository} from its mirror")
            services.repair_mirror_head(repository_path)
            ref = services.default_branch(repository, repository_path)
        _event(context, "stage-started", f"Phase 1 · source synchronisation started: {repository} {ref or '(no ref)'}")
        if not ref:
            _degrade_or_raise(
                context,
                _gate("source-remote-auth"),
                f"cannot determine the ref to synchronise for {repository}",
            )
            continue
        synced = services.assert_synced(
            repository,
            ref,
            project_root=context.project_root,
            repos=context.repos,
        )
        if not synced.ok:
            _degrade_or_raise(
                context,
                _gate("source-remote-auth"),
                synced.reason or "source synchronisation failed",
            )
            continue
        _event(
            context,
            "stage-completed",
            f"Phase 1 · source synchronisation completed: {repository} {ref}",
        )

def _pin_declared_entries(spec, *, context, services, trigger, host, token_file):
    """Check out each `source_pin[]` repository whose entry resolves to a commit.

    Every such entry, because one left at its synced branch tip would be published under a commit
    nothing read. A version endpoint asks the stand, a branch tip asks the mirror; an entry pinning
    from a committed file names a commit the snapshot reads, so nothing is checked out for it.
    """
    _event(context, "stage-started", "Phase 1 · deployed source pin started")
    repositories = spec.deployed_pin_repository_names()
    if not repositories:
        if spec.source_archives() and not spec.source_repository_names() and not spec.pinned_repository_names():
            _event(context, "stage-completed", "Phase 1 · source identified by archive SHA-256; "
                   "correspondence to the deployed build is not established by a Git pin")
            return
        if spec.pinned_repository_names():
            # Every declared entry pins from a committed file, which the snapshot reads. The run is
            # attributed to a commit; none of it is checked out here.
            _event(
                context,
                "stage-completed",
                "Phase 1 · deployed source pin completed: every entry pins from a committed file",
            )
            return
        # Its own outcome, not a nameless repository in the loop: this target states no commit to
        # attribute its findings to, and the gate decides whether that stops the run.
        _degrade_or_raise(
            context,
            _gate("source-pin"),
            f"target {spec.name!r} has no source_pin block",
        )
        return
    # Per entry, and each outcome reported as it lands. A gate the operator already answered lets
    # `_degrade_or_raise` return, so one `try` around the whole loop would leave every later
    # repository unpinned — at whatever commit the mirror held — with nothing saying so.
    for repository in repositories:
        try:
            result = services.resolve_source_pin(
                spec,
                host,
                project_root=context.project_root,
                repos=context.repos,
                branch=_trigger_branch_for(trigger, repository),
                token_file=token_file,
                fetch=True,
                checkout=True,
                repo=repository,
            )
        except services.source_pin_error as refusal:
            _degrade_or_raise(context, _gate("source-pin"), f"{repository}: {refusal}")
            continue
        _event(
            context,
            "stage-completed",
            f"Phase 1 · deployed source pin completed: {result.repo} {result.commit}",
        )


def _trigger_branch_for(trigger, repository):
    """The trigger's ref where it names this repository's branch, else empty.

    A ref belongs to the repository the trigger names, so it overrides that entry's declared branch
    and no other.
    """
    if trigger is None or trigger.type is not integration_contract_mod.DastTriggerType.GIT_BRANCH:
        return ""
    return trigger.ref if repository == trigger.repository_key else ""


def _gate(name):
    """One of this scenario's declared gates, under the id a run records it by."""
    return gate_named(gates(), name, scenario_type)


def _degrade_or_raise(context, gate, detail):
    run_id = context.run_id or str(context.integration_context.get("run_id") or "")
    if run_id and context.runs_dir:
        settled = context.runtime_services().answered_gates(context.runs_dir, run_id)
        if gate.name in settled:
            _event(context, "stage-degraded", f"{gate.policy_key}.{gate.policy_field}: {detail}", "WARN")
            return
    # The shared dispatcher decides whether an operator or autonomous policy settles the gate.
    raise GateRequest(gate.name, detail=detail)


def _event(context, operation, message, level="INFO"):
    if context.event is not None:
        context.event(operation, message, level)


def phases():
    """This scenario's additions to the shared phases, each naming the phase it adds to and where it is stated."""
    return (
        ScenarioPhase(
            adds_to="0",
            name="AWS stand selection",
            where=f"{contract} § Phase 0 addition — AWS stand selection",
        ),
        ScenarioPhase(
            adds_to="0",
            name="non-subdomain recon",
            where=f"{contract} § Phase 0 addition — non-subdomain recon",
        ),
        ScenarioPhase(
            adds_to="1",
            name="source sync and pin",
            where=f"{contract} § Phase 1 addition — source sync + pin (SOURCE)",
        ),
        ScenarioPhase(
            adds_to="3",
            name="build and dependent-service preconditions",
            where=f"{contract} § Phase 3 addition — build / dependent-service preconditions",
        ),
        ScenarioPhase(
            adds_to="4",
            name="AI change analysis",
            where=f"{contract} § Phase 4 addition — AI change analysis (drives the run)",
        ),
        ScenarioPhase(
            adds_to="7b",
            name="prod cross-validation",
            where=f"{contract} § Phase 7b addition — prod cross-validation",
        ),
    )


def steps():
    """Return recon, change-analysis, and conditional production-validation work."""
    return (
        ScenarioStep(
            id="source-driven:recon-collect",
            phase="0",
            handler_id="collect-recon",
            completion="artifact:artifacts/recon-collection.json",
        ),
        ScenarioStep(
            id="source-driven:recon",
            phase="0",
            seed_agent_job="custom",
            agent_contract="recon",
            concurrency_key="target-recon",
            inputs=("artifacts/recon-collection.json",),
            objective="Judge the source-driven Phase 0 passive collection in "
            "`artifacts/recon-collection.json`, add non-mechanical research and hypotheses, and "
            "return the typed recon result for host publication",
            completion="artifact:artifacts/recon.json",
        ),
        ScenarioStep(
            id="source-driven:change-analysis",
            phase="4",
            seed_agent_job="analyse",
            agent_contract="change-analysis",
            concurrency_key="source-analysis",
            inputs=("artifacts/change-intelligence.json",),
            completion="artifact:change-analysis.json",
            requires_stages=(workflow_handlers.PHASE_4_CHANGESET,),
        ),
        ScenarioStep(
            id="source-driven:prod-access-probe",
            phase="7b",
            handler_id="probe-prod-access",
            completion="artifact:artifacts/prod-access.json",
            applies_when="audit:prod_validation",
        ),
        ScenarioStep(
            id="source-driven:prod-validation",
            phase="7b",
            requests_queue=DerivedQueueName.PRODVAL,
            requires_gate=_gate("prod-cross-validation-access").name,
            requires_gate_when="prod_access_unproven",
            completion=f"verdicts:{PRODVAL_PREFIX}",
            applies_when="audit:prod_validation",
        ),
    )


def handlers():
    """Return fixed-host deterministic handlers for this scenario."""
    return fixed_host_mod.handlers(
        scenario_type=scenario_type,
        kernel=kernel_mod,
        run_folder=run_folder,
        secret_scrub=secret_scrub_mod,
    )


def authorization_spec_paths():
    """Return no scenario-specific launch-authority paths."""
    return ()


def gates():
    """This scenario's hard gates, each tagged and each naming the policy key that answers it unattended."""
    return (
        ScenarioGate(
            name="source-remote-auth",
            tag=GateTag.OPERATOR_INPUT,
            why="A source remote that needs a credential cannot be fetched by the run, and only a person can "
            "install one. Continuing marks every source-dependent check with the caveat that the tree is not "
            "the deployed revision.",
            policy_key="source_remote_auth",
            policy_field="on_failure",
            degrades_to="continue-caveat",
        ),
        ScenarioGate(
            name="source-pin",
            tag=GateTag.OPERATOR_INPUT,
            why="White-box tracing and the change-analysis diff are only about the deployed build while the "
            "tree is pinned to it, so a failed pin makes every source-dependent verdict a claim about other "
            "code. Continuing records that caveat rather than hiding it.",
            policy_key="source_pin",
            policy_field="on_failure",
            degrades_to="continue-caveat",
        ),
        ScenarioGate(
            name="aws-sso-login",
            tag=GateTag.OPERATOR_INPUT,
            why="Resolving a tier's deployed stands needs a live AWS session, and whether one can be obtained "
            "without a person depends on how the tier's profile gets its credentials — the gate contract "
            "branches on that. Continuing without one costs the AWS-derived stand facts, not the run.",
            policy_key="aws_session",
            policy_field="on_unavailable",
            degrades_to="skip-aws",
        ),
        ScenarioGate(
            name="prod-cross-validation-access",
            tag=GateTag.OPERATOR_INPUT,
            why="Doctrine requires a production verdict for every confirmed finding when the spec declares a "
            "controlled-write prod tier, and reaching prod needs credentials only a person can supply. "
            "Continuing records each missing verdict as not-tested with its reason, which the audit accepts "
            "where silence it does not.",
            policy_key="prod_validation",
            policy_field="on_unavailable",
            degrades_to="record-not-tested",
        ),
    )


def floor_rows(spec, *, assets=()):
    """Use the core-owned static floor and reject discovered asset rows."""
    return fixed_host_mod.floor_rows(scenario_type, spec, assets=assets)


def accepts_related_asset(spec, *, asset, discovered=(), workspace_dir=""):
    """Accept an asset only when it is within this run's armed host set."""
    return fixed_host_mod.accepts_related_asset(spec, asset=asset, discovered=discovered, workspace_dir=workspace_dir)


def audit_requirements():
    """Require evidence-backed verdicts and production validation when reachable."""
    return AuditRequirements(
        prod_validation=True,
        evidence_backed_verdicts=True,
        notes=(
            "Every source-dependent verdict is a claim about the pinned revision, so the pin's outcome is part "
            "of the run's evidence rather than a step that merely happened.",
            "A CVE sweep of the pinned build's own versions is expected, because the deployed revision is known.",
        ),
    )


def finding_assets(spec, *, workspace_dir, findings):
    """Keep every finding in the target-wide regression set."""
    return fixed_host_mod.finding_assets(spec, workspace_dir=workspace_dir, findings=findings)


def command_assets(spec, *, workspace_dir, command_texts):
    """Associate target-wide commands with no narrower asset."""
    return fixed_host_mod.command_assets(spec, workspace_dir=workspace_dir, command_texts=command_texts)


def coverage(spec, *, workspace_dir, check_ids=()):
    """Return no coverage fraction for a non-enumerable surface."""
    return fixed_host_mod.coverage(spec, workspace_dir=workspace_dir, check_ids=check_ids)


def read_boundary(_layout):
    """Nothing: this scenario reasons from the pinned tree, which is what its source-guided research reads."""
    return ()


def launch_requirements(payload=None):
    """Archive-only sources have no repository trigger; declared stands remain required."""
    spec = TargetSpec.from_mapping(payload)
    if spec is not None and spec.source_archives() and not spec.source_repository_names():
        return LaunchRequirements.of(LaunchRequirement.DECLARED_STANDS)
    return LaunchRequirements.of(
        LaunchRequirement.REPOSITORY_TRIGGER,
        LaunchRequirement.DECLARED_STANDS,
    )


def subcommands():
    """Return no scenario-specific CLI commands."""
    return ()
