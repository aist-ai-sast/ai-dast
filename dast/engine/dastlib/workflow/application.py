"""Application service shared by interactive and gateway workflow adapters.

The CLI and the gateway pass typed launch intent here.  This module owns composition of deterministic
mechanics; scenario plugins receive one call for their complete Phase 0 preparation and one call after
Phase 1 restore.  It never returns a command recipe for an agent to replay.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import os
from dataclasses import dataclass, replace

from dastlib import (
    kernel as kernel_mod,
    oob as oob_mod,
    org_config as org_config_mod,
    run_folder,
    scenario_services as scenario_services_mod,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain import (
    host_scope as host_scope_mod,
    plan_models as plan_models_mod,
    stand_models as stand_models_mod,
)
from dastlib.domain.launch_models import LaunchAuthentication, normalised_resolution
from dastlib.domain.plan_models import RunPhase
from dastlib.domain.queue_control_models import QueuePage
from dastlib.domain.retest_models import RetestSubject
from dastlib.domain.workflow_models import EventLevel, LaunchMode, WorkflowOperation
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    access_preflight as access_preflight_mod,
    check_backlog,
    connection as connection_mod,
    lifecycle as lifecycle_mod,
    plan_state as plan_state_mod,
    snapshot_runtime as snapshot_runtime_mod,
    teardown as teardown_mod,
)
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry_mod
from dastlib.store import sync_restore as sync_restore_mod, sync_runtime as sync_runtime_mod
from dastlib.workflow import (
    bootstrap_coordinator as bootstrap_coordinator_mod,
    facts as facts_mod,
    finalization as finalization_mod,
    launch_authority as launch_authority_mod,
    queue_descriptor as queue_descriptor_mod,
    store as workflow_store_mod,
)
from dastlib.workflow.engine_models import BootstrapKind, BootstrapOutcome

# These module names are test and integration seams used by existing callers.
aist_export_mod = finalization_mod.aist_export_mod
operator_actions_mod = finalization_mod.operator_actions_mod
handlers_mod = finalization_mod.handlers_mod
gates_mod = bootstrap_coordinator_mod.gates_mod
run_prep_mod = bootstrap_coordinator_mod.run_prep_mod
scoped_assets_mod = bootstrap_coordinator_mod.scoped_assets_mod


@dataclass(frozen=True)
class BootstrapRequest:
    """Launch intent admitted by either the interactive or unattended adapter."""

    run_id: str = ""
    target: str = ""
    #: `None` resumes a run in the mode its launch recorded; a new launch names one.
    mode: LaunchMode | None = LaunchMode.ATTENDED
    stand: str = ""
    run_type: str = ""
    tier: str = ""
    env_rules: str = ""
    hosts: str = ""
    connection: str = ""
    note: str = ""
    scope: str = ""
    scope_is_file: bool = False
    limit: int = 0
    scenario_inputs: tuple[str, ...] = ()
    #: The findings to re-test; a launch naming any is a re-test run and looks for nothing else.
    retest: tuple[RetestSubject, ...] = ()
    objectives: tuple[str, ...] = ()
    validation_requirements: tuple[str, ...] = ()

    def __post_init__(self):
        # An adapter's text becomes a member here, so a mode outside the set is refused where it enters.
        object.__setattr__(self, "mode", LaunchMode(self.mode) if self.mode else None)


class BootstrapRefused(RuntimeError):
    """A deterministic launch operation failed or its admitted facts conflict."""

    def __init__(self, detail, *, exit_code=4):
        super().__init__(str(detail))
        self.exit_code = int(exit_code)


def host_redactor(runtime):
    """The redactor a process on the host writes through.

    It reads the credentials store, which is the point: the exact values are removed where output is
    captured. The network-facing process has no such store and must not load one, so it passes
    `secret_scrub.gateway_redactor` instead — which is why this is named at each call rather than
    defaulted. A default here reaches whichever process forgets to say.
    """
    return secret_scrub_mod.project_redactor(runtime.layout.project_root, runtime.layout.database_path)


def _store_for_existing_run(runtime, run_id, *, redactor):
    """Open an existing run's store to read or command it; a run that is absent stays absent.

    Operator commands address a run someone else started, so creating one here would turn a typo
    into an empty run rather than into an error. The host CLI and the gateway both open it, and both
    judge an operator's correction of proposed check work as any other route admits that work.
    """
    return _build_store(runtime, run_id, validate_authority=False, redactor=redactor)


def _store(runtime, run_id, *, validate_authority=True, redactor=None):
    """Open a run's store for a process running on the host, creating the run when it is new."""
    run_folder.create_run_directory(run_folder.run_dir(runtime.layout.runs_dir, run_id))
    store = _build_store(runtime, run_id, validate_authority=validate_authority,
                         redactor=redactor or host_redactor(runtime))
    store.ensure_ledger(run_id)
    return store


def _build_store(runtime, run_id, *, validate_authority, redactor):
    runtime = runtime.for_run(run_id)
    del run_id  # the store is per-runs-directory; the run id only selects what callers then address
    return workflow_store(
        runtime.layout, load_spec=runtime.load_spec, redactor=redactor, validate_authority=validate_authority,
    )


def workflow_store(layout, *, load_spec, redactor, validate_authority=True):
    """The ledger store a command composes, with every service it owes the work it admits.

    One composition for every route that admits work — an operator command, the CLI's job rows, the
    gateway and the application of an agent's result — so none of them can leave a service out. The
    admission of agent-proposed check work reads the run's plan-time values and the check catalog
    (`plan_state.performability_judge`), both of which every one of those processes can read.
    `validate_authority` is off where the caller addresses a run without holding its launch: an
    operator's queue command, or a read.
    """
    return workflow_store_mod.WorkflowStore(
        layout.runs_dir,
        load_spec=load_spec,
        reports_dir=layout.reports_dir,
        project_root=layout.project_root,
        layout=layout,
        redactor=redactor,
        required_output_validators=teardown_mod.closer_output_validators(layout.runs_dir, layout.project_root),
        authority_validator=(
            (lambda run_id: launch_authority_mod.validate(layout.runs_dir, run_id, database_path=layout.database_path))
            if validate_authority
            else None
        ),
        performability=plan_state_mod.performability_judge(layout),
    )


def query_queue(runtime, run_id, *, redactor, **query) -> QueuePage:
    """Read the operator queue through its single owner, without creating missing runs."""
    store = _store_for_existing_run(runtime, run_id, redactor=redactor)
    page = store.queue_snapshot(run_id, **query)
    return page.model_copy(update={
        "handoffs": check_backlog.handoffs_for_source(runtime.history_db(), run_id),
        "descriptor_digest": _queue_descriptor(
            runtime, run_id, store, run_state=page.run_state,
        ).descriptor_digest,
    })


def _queue_descriptor(runtime, run_id, store, capabilities=(), *, run_state=None):
    """The descriptor this run's queue is projected under, built from one set of inputs.

    The page carries its digest and the endpoint carries the whole thing, so both are this one
    construction rather than two readings of the same facts. `run_state` is passed by the page,
    which has just read it under the ledger lock, so one request reads the run's lifecycle once.
    """
    return queue_descriptor_mod.build(
        run_id=run_id,
        run_state=store.strict_state(run_id).lifecycle if run_state is None else run_state,
        capabilities=capabilities,
        session_capacity=facts_mod.execution_capacity(runtime.layout.runs_dir, run_id),
        poll_interval_seconds=org_config_mod.integration_policy(
            runtime.settings.org
        ).queue_poll_interval_seconds,
        enum_values=store.enum_values(run_id),
    )


def queue_descriptor(runtime, run_id, *, capabilities, redactor):
    """What the queue is and how to drive it, for the caller holding these capabilities."""
    store = _store_for_existing_run(runtime, run_id, redactor=redactor)
    store.require_run(run_id)
    return _queue_descriptor(runtime, run_id, store, capabilities)


def control_queue(runtime, run_id, command, *, actor, redactor):
    """CLI and gateway share exactly the same operator mutation and concurrency semantics."""
    store = _store_for_existing_run(runtime, run_id, redactor=redactor)
    receipt = store.control_queue(run_id, command, actor=actor)
    check_backlog.offer_carried(runtime.history_db(), store, run_id)
    return receipt


def _event(store, run_id, operation, message, *, level=EventLevel.INFO, phase=RunPhase.SPEC, duration_ms=0):
    store.record_event(run_id, operation, message, level=level, phase=phase, duration_ms=duration_ms)


class _EventStream(io.TextIOBase):
    """A suppressed protocol stream whose completed lines are durably visible immediately."""

    def __init__(self, emit):
        super().__init__()
        self._emit = emit
        self._pending = ""

    def writable(self):
        return True

    def write(self, value):
        text = str(value).replace("\r", "\n")
        self._pending += text
        while "\n" in self._pending:
            line, self._pending = self._pending.split("\n", 1)
            if line.strip():
                self._emit(line.strip())
        return len(value)

    def flush(self):
        if self._pending.strip():
            self._emit(self._pending.strip())
        self._pending = ""


def run_operator(store, run_id, phase, name, function):
    """Run one existing mechanical operator without creating a machine-local log source.

    Existing operators still contain useful human progress in ``print`` calls. Until each accepts an
    event sink directly, capture both streams, suppress them from CLI stdout/stderr and preserve every
    non-empty line in the run's durable operator log. The store redacts before writing.
    """
    stdout = _EventStream(
        lambda line: _event(store, run_id, WorkflowOperation.STAGE_PROGRESS, f"{name}: {line}", phase=phase)
    )
    stderr = _EventStream(
        lambda line: _event(
            store,
            run_id,
            WorkflowOperation.STAGE_PROGRESS,
            f"{name}: {line}",
            level=EventLevel.WARN,
            phase=phase,
        )
    )
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            return function()
    finally:
        stdout.flush()
        stderr.flush()


# These aliases are monkeypatch seams used by application-level callers and tests.
_terminal_stage = finalization_mod.terminal_stage
_recover_terminal_publication = finalization_mod.recover_terminal_publication
_superseded_outcomes = finalization_mod.superseded_outcomes
_the_run_has_outgrown_its_verdict = finalization_mod.run_has_outgrown_verdict


def finalize_run(runtime, run_id, *, callables, facts, stopped=False):
    """Finalize a run through the terminal-publication component."""
    services = finalization_mod.FinalizationServices(
        store_factory=_store,
        run_operator=run_operator,
        event=_event,
        refused=BootstrapRefused,
    )
    return finalization_mod.finalize_run(
        runtime,
        run_id,
        callables=callables,
        facts=facts,
        stopped=stopped,
        services=services,
    )


def _scenario_context(runtime, run_id, integration_context, store, phase):
    return scenario_services_mod.command_context(
        runtime, run_id=run_id, integration_context=integration_context,
        event=lambda operation, message, level=EventLevel.INFO: _event(
            store, run_id, operation, message, level=level, phase=phase
        ),
    )


def _load_context(runtime, request):
    if not request.run_id:
        return {}
    payload = kernel_mod.json_file_or_default(
        run_folder.integration_context_file(runtime.layout.runs_dir, request.run_id), None
    )
    return payload if isinstance(payload, dict) else {}


def _load_launch(runtime, run_id):
    if not run_id:
        return {}
    payload = kernel_mod.json_file_or_default(run_folder.workflow_launch_file(runtime.layout.runs_dir, run_id), None)
    return payload if isinstance(payload, dict) else {}


def _validated_launch_spec(runtime, target, run_id):
    """The launch's target spec; one the registry does not hold, or holds invalid, refuses the launch."""
    try:
        spec = _frozen_launch_spec(runtime, target, run_id)
    except targets_mod.TargetSpecInvalid as invalid:
        raise BootstrapRefused(str(invalid), exit_code=3) from invalid
    if spec is None:
        raise BootstrapRefused(f"target {target!r} not found", exit_code=3)
    return spec


def _frozen_launch_spec(runtime, target, run_id):
    """The target model frozen for this launch, checked against the current registry but never replaced by it."""
    runtime = runtime.for_run(run_id)
    if not run_id:
        return runtime.load_valid_spec(target)
    try:
        frozen = targets_mod.launch_spec(runtime.layout.runs_dir, run_id)
    except targets_mod.LaunchSpecUnavailable:
        return runtime.load_valid_spec(target)
    payload = frozen.to_dict()
    current = runtime.load_valid_spec(target)
    try:
        launch_authority_mod.require_spec_authority(
            runtime.layout.runs_dir,
            run_id,
            target,
            load_spec=runtime.load_valid_spec,
            moment="after launch resolution",
            database_path=runtime.layout.database_path,
        )
    except launch_authority_mod.SpecAuthorityDrift as drift:
        raise BootstrapRefused(str(drift), exit_code=3) from drift
    try:
        model = scenarios_registry_mod.resolve_spec_model(scenarios_registry_mod.scenario_type_for(payload))
    except scenarios_registry_mod.UnknownScenario:
        # An extension scenario may own a model not registered in the three shipped packages. Returning
        # the current object is safe because its authorising facts match the frozen copy; what it may
        # carry beyond them is documentation a run is free to write.
        return current
    try:
        model.model_validate(payload)
    except ValueError as refusal:
        raise BootstrapRefused(f"immutable workflow target spec is invalid: {refusal}", exit_code=3) from refusal
    # Validated through the scenario's model, returned as the registry spec: every consumer of this
    # function calls `to_dict`, `resolve_environment`, `capabilities` or `scannable_stand_ids`, which
    # the model does not carry. Built from the frozen payload rather than from `current`, so the object
    # is the spec this launch was armed with.
    return replace(frozen, directory=current.directory, bundle=current.bundle)


def _resolve_dynamic_stand(runtime, target, context, run_id, *, spec, recorded=None, stand=""):
    """What this run resolved about its host, or `{}` when it resolved nothing."""
    if isinstance(recorded, dict) and recorded.get("selected_stand"):
        return dict(recorded)
    selected = context.get("selected_stand") or {}
    if not isinstance(selected, dict) or selected.get("mode") != targets_mod.StandInventorySource.DYNAMIC:
        return normalised_resolution(
            {
                "selected_stand": selected if isinstance(selected, dict) else {},
                "trigger_resolution": context.get("trigger_resolution"),
                "source_commits": dict(context.get("source_commits") or {}),
            }
        )
    del target, run_id
    try:
        scenario = scenarios_registry_mod.scenario_for(spec)
        resolver = getattr(scenario, "resolve_dynamic_stand", None)
        if not callable(resolver):
            raise scenarios_base.ScenarioLaunchRefused(
                f"scenario {scenario.scenario_type!r} does not accept dynamic stand selection"
            )
        return resolver(
            spec,
            context=context,
            project_root=runtime.layout.instance_root,
            repos=runtime.settings.repos,
            services=scenario_services_mod.build(),
            recorded=recorded,
            stand=stand,
        )
    except (scenarios_registry_mod.UnknownScenario, scenarios_base.ScenarioLaunchRefused) as refusal:
        raise BootstrapRefused(str(refusal)) from refusal


def _initialise_run(
    runtime, run_id, prepared, spec, *, context, mode, connection="", invocation=None, host_resolution=None
):
    store = _store(runtime, run_id)
    runs_dir = runtime.layout.runs_dir
    os.makedirs(os.path.dirname(run_folder.workflow_launch_spec_file(runs_dir, run_id)), exist_ok=True)
    if not os.path.exists(run_folder.workflow_launch_spec_file(runs_dir, run_id)):
        kernel_mod.jdump(run_folder.workflow_launch_spec_file(runs_dir, run_id), spec.to_dict())
    # Sealed here, where it is written, because from here on it is the baseline every authority gate
    # measures against and it lives where a run can edit it.
    launch_authority_mod.seal_spec(
        runs_dir, run_id, spec.to_dict(), database_path=runtime.layout.database_path,
        bundle=getattr(spec, "bundle", None),
    )
    launch = _load_launch(runtime, run_id)
    if not launch:
        launch = {
            "version": 1,
            "run_id": run_id,
            "target": prepared["target"],
            "scenario_type": prepared["scenario_type"],
            "mode": mode,
            "prepared": prepared,
            "connection": connection,
            # Values supplied before the first gate must survive the thin adapter resuming with only the
            # run id. In particular, losing an explicit perimeter scope would silently turn it into a
            # discovery run after the operator answered the connection gate.
            "invocation": dict(invocation or {}),
            "host_resolution": dict(host_resolution or {}),
            "note": str((invocation or {}).get("note") or ""),
            "hosts": [],
            "scoped_assets_path": "",
            "phase_0_prepared": False,
            "created_at": kernel_mod.now_iso(),
        }
        kernel_mod.jdump(run_folder.workflow_launch_file(runs_dir, run_id), launch)
    plan_state_mod.initialise_workflow_artifacts(
        runs_dir,
        run_id,
        target=prepared["target"],
        run_type=prepared["run_type"],
        tier=prepared["tier"],
        target_host=prepared["target_host"],
        env_rules=prepared["env_rules"],
    )
    if context and not os.path.exists(run_folder.integration_context_file(runs_dir, run_id)):
        kernel_mod.jdump(run_folder.integration_context_file(runs_dir, run_id), context)
    return store, launch


def _admitted_value(name, incoming, recorded, *, empty=""):
    """One immutable invocation value, accepting a repeat only when it agrees."""
    incoming = empty if incoming is None else incoming
    recorded = empty if recorded is None else recorded
    if incoming != empty and recorded != empty and incoming != recorded:
        raise BootstrapRefused(
            f"{name} cannot change after run creation ({recorded!r} != {incoming!r})",
            exit_code=3,
        )
    return incoming if incoming != empty else recorded


def _scenario_inputs(scenario, incoming, recorded):
    """Parse opaque plugin inputs while keeping their names out of the shared workflow."""
    accepted = set(getattr(scenario, "launch_inputs", lambda: ())())
    parsed = {}
    for item in incoming:
        key, separator, value = str(item).partition("=")
        if not separator or not key or key not in accepted:
            raise BootstrapRefused(
                f"scenario {scenario.scenario_type!r} does not accept launch input {key or item!r}",
                exit_code=3,
            )
        if key in parsed and parsed[key] != value:
            raise BootstrapRefused(f"scenario launch input {key!r} was supplied twice", exit_code=3)
        parsed[key] = value
    recorded = dict(recorded or {}) if isinstance(recorded, dict) else {}
    if parsed and recorded and parsed != recorded:
        raise BootstrapRefused("scenario launch inputs cannot change after run creation", exit_code=3)
    return parsed or recorded


def _stand_options(scenario, spec, prepared, context):
    """One plugin-owned mechanical description of the attended stand menu."""
    describe = getattr(scenario, "describe_stands", None)
    if callable(describe):
        rows = describe(spec, prepared=prepared, context=context)
    else:
        rows = [stand_models_mod.StandOption.of(stand) for stand in prepared.get("stands") or ()]
    return [row for row in rows if row.stand]


def _intent_row(prefix, objective):
    objective = str(objective or "").strip()
    if not objective:
        return None
    digest = hashlib.sha256(objective.encode("utf-8")).hexdigest()[:16]
    return {"id": f"{prefix}-{digest}", "objective": objective, "required": True}


def _merge_operator_intent(runtime, request, run_id, launch, *, mode):
    """Persist attended free-form intent before a gate can make the adapter return.

    A resumed bootstrap therefore does not depend on the skill remembering prose across a human answer.
    The same text has the same id, so retries are additive and idempotent rather than duplicate work.
    """
    incoming_objectives = [
        row for row in (_intent_row("operator-objective", value) for value in request.objectives) if row
    ]
    incoming_requirements = [
        row for row in (_intent_row("operator-validation", value) for value in request.validation_requirements) if row
    ]
    if mode != LaunchMode.ATTENDED and (incoming_objectives or incoming_requirements):
        raise BootstrapRefused(
            "unattended requests cannot supply free-form agent objectives or validation instructions",
            exit_code=3,
        )
    changed = False
    for key, incoming in (
        ("operator_objectives", incoming_objectives),
        ("operator_validation_requirements", incoming_requirements),
    ):
        stored = [row for row in launch.get(key, []) if isinstance(row, dict) and row.get("id")]
        known = {str(row["id"]) for row in stored}
        additions = []
        for row in incoming:
            if row["id"] not in known:
                additions.append(row)
                known.add(row["id"])
        if additions:
            launch[key] = [*stored, *additions]
            changed = True
        elif key not in launch:
            launch[key] = stored
            changed = True
    if changed:
        kernel_mod.jdump(run_folder.workflow_launch_file(runtime.layout.runs_dir, run_id), launch)
    return launch


def _record_declared_accesses(runtime, store, run_id):
    """State each declared external access at the start of the run, working or not.

    Not a gate: an unavailable access costs the sources that need it, and which sources those are is
    the scenario's own affair — the gate for one is raised by the work that needs it. What this owes
    the operator is the fact, before a smaller pool can be mistaken for the whole estate.

    A preflight that itself fails is recorded and does not stop the run: it proves nothing about the
    accesses, and a run refused by its own diagnostic tests nothing at all.
    """
    try:
        accesses = run_operator(
            store,
            run_id,
            RunPhase.SPEC,
            "declared access preflight",
            lambda: access_preflight_mod.check(runtime.settings.org),
        )
    except Exception as error:  # noqa: BLE001 - recorded below; a diagnostic may not end a run
        _event(
            store,
            run_id,
            WorkflowOperation.STAGE_DEGRADED,
            f"declared access preflight did not complete: {type(error).__name__}: {error}",
            level=EventLevel.WARN,
        )
        return
    unavailable = [access.name for access in accesses or () if not access.ok]
    if unavailable:
        # The fact, not a consequence: which of this run's sources need a given access is the scenario's
        # to know, and a run needing none of them is not degraded by one being down.
        _event(
            store,
            run_id,
            WorkflowOperation.STAGE_DEGRADED,
            "declared access unavailable: "
            + ", ".join(unavailable)
            + " — any source of this run that needs one contributes nothing",
            level=EventLevel.WARN,
        )


def _record_unprovisionable_accounts(store, run_id, prepared):
    """State at run start, while a person can still act, which declared accounts have no credential.

    Those this run cannot provision (admin-managed, 2FA, an SSO cookie the operator captures) leave their
    checks inconclusive, and production's leave a re-test `not-tested`. Not a gate: the run proceeds.
    """
    auth = LaunchAuthentication.model_validate(prepared.get("auth") if isinstance(prepared, dict) else {})
    for absent, what, settles in (
        (auth.unprovisionable_account_refs, "accounts the run will not provision (operator-supplied, key absent)",
         "authenticated checks needing one settle inconclusive"),
        (auth.absent_production_account_refs, "production accounts without a stored credential",
         "add one before Phase 7b, or a finding whose production re-test needs it is recorded not-tested"),
    ):
        refs = [ref for ref in absent if ref.strip()]
        if refs:
            _event(store, run_id, WorkflowOperation.STAGE_DEGRADED, f"{what}: {', '.join(refs)} — {settles}",
                   level=EventLevel.WARN)


def _probe_callback_channel(runtime, store, run_id):
    """Answer once, at the start, whether a callback channel can be registered from this host.

    A probe, not the working channel: each check job registers its own at packet build, because a channel
    shared between concurrent job sessions loses interactions to whichever poll truncates last. What this
    owes the operator is the fact — recorded before a run's blind checks all report nothing arrived and the
    reason has to be reconstructed afterwards.

    Not a gate: a run whose work is all direct-response tests is not degraded by having no channel. A probe
    that itself fails is recorded and does not stop the run, for the reason the access preflight beside it
    states.

    Idempotent, so the Phase-0 gates a bootstrap re-enters do not re-register it.
    """
    org = org_config_mod.load_org_config(runtime.layout.project_root)

    def probe():
        try:
            token = org_config_mod.oob_token(org)
        except org_config_mod.CredentialsUnavailable as error:
            # Recorded as the run's channel, so the plan and every job read one answer.
            return oob_mod.record_unavailable(
                oob_mod.ChannelAddress(runtime.layout.runs_dir, run_id, oob_mod.PROBE_JOB_ID),
                f"the server's token cannot be read: {error}")
        return oob_mod.probe(
            runtime.layout.runs_dir,
            run_id,
            server=org_config_mod.oob_server(org),
            token=token,
            redactor=secret_scrub_mod.project_redactor(runtime.layout.project_root, runtime.layout.database_path),
        )

    try:
        channel = run_operator(
            store,
            run_id,
            RunPhase.SPEC,
            "out-of-band callback channel",
            probe,
        )
    except Exception as error:  # noqa: BLE001 - recorded below; a diagnostic may not end a run
        _event(
            store,
            run_id,
            WorkflowOperation.STAGE_DEGRADED,
            f"the callback channel could not be probed: {type(error).__name__}: {error}",
            level=EventLevel.WARN,
        )
        return
    if channel is not None and channel.usable:
        _event(
            store,
            run_id,
            WorkflowOperation.STAGE_PROGRESS,
            f"Phase 0 · callback channel reachable: {channel.domain.split('.', 1)[-1]}",
            level=EventLevel.INFO,
        )
        return
    _event(
        store,
        run_id,
        WorkflowOperation.STAGE_DEGRADED,
        "no out-of-band callback channel: "
        + (channel.detail if channel is not None else "the operator returned nothing")
        + f" — a blind check settles `{plan_models_mod.PlanRowStatus.CANNOT_PERFORM}` rather than reading a"
        " missing callback as safe",
        level=EventLevel.WARN,
    )


def _wait(run_id, target, gate, reason, *, options=(), preparation=None):
    return BootstrapOutcome(
        kind=BootstrapKind.WAIT_GATE,
        run_id=run_id,
        target=target,
        gate=gate,
        reasons=(reason,),
        options=tuple(options),
        preparation=preparation or {},
    )


def _release_failed_bootstrap(store, run_id, connection, reason):
    """Best-effort lease release for every Phase-0 path that does not return READY."""
    try:
        released = run_operator(
            store,
            run_id,
            RunPhase.SPEC,
            "connection release after non-ready bootstrap",
            lambda: connection_mod.drop_connection(connection),
        )
        if not released.ok:
            raise RuntimeError(f"connection release returned unsuccessful: {released.detail}")
    except BaseException as release_error:
        # Preserve the launch refusal while making the failed release visible to the only operator log.
        with contextlib.suppress(BaseException):
            _event(
                store,
                run_id,
                WorkflowOperation.BOOTSTRAP_RELEASE_FAILED,
                f"Phase 0 could not release {connection} after {reason}: {release_error}",
                level=EventLevel.ERROR,
            )


def bootstrap(runtime, request: BootstrapRequest):
    """Resolve Phase 0 through the bootstrap coordinator."""
    services = bootstrap_coordinator_mod.BootstrapServices(
        load_context=_load_context,
        load_launch=_load_launch,
        admitted_value=_admitted_value,
        validated_launch_spec=_validated_launch_spec,
        resolve_dynamic_stand=_resolve_dynamic_stand,
        initialise_run=_initialise_run,
        merge_operator_intent=_merge_operator_intent,
        scenario_inputs=_scenario_inputs,
        event=_event,
        run_operator=run_operator,
        scenario_context=_scenario_context,
        record_declared_accesses=_record_declared_accesses,
        record_unprovisionable_accounts=_record_unprovisionable_accounts,
        probe_callback_channel=_probe_callback_channel,
        stand_options=_stand_options,
        release_failed_bootstrap=_release_failed_bootstrap,
        wait=_wait,
        outcome=BootstrapOutcome,
        refused=BootstrapRefused,
    )
    return bootstrap_coordinator_mod.bootstrap(runtime, request, services=services)


def restore_and_prepare(runtime, run_id):
    """Phase 1 mechanical handler: restore, then the scenario's one post-restore operation."""
    runtime = runtime.for_run(run_id)
    runs_dir = runtime.layout.runs_dir
    checkpoint = run_folder.workflow_checkpoint_file(runs_dir, run_id, run_folder.Checkpoint.PHASE_1_PREPARED)
    restore_checkpoint = run_folder.workflow_checkpoint_file(runs_dir, run_id, run_folder.Checkpoint.PHASE_1_RESTORED)
    with lifecycle_mod.transaction(runs_dir, run_id):
        if isinstance(lifecycle_mod.load_json(checkpoint, None), dict):
            return 0
        restored = lifecycle_mod.load_json(restore_checkpoint, None)
    restore = sync_restore_mod.RestoreResult.model_validate(restored) if isinstance(restored, dict) else None
    # Refuses a launch Phase 0 has not finished preparing, so Phase 1 cannot begin before it.
    launch = launch_authority_mod.validate(runs_dir, run_id, database_path=runtime.layout.database_path)
    store = _store(runtime, run_id)
    if restore is None or not restore.ok:
        _event(
            store, run_id, WorkflowOperation.STAGE_STARTED, "Phase 1 · canonical history restore started",
            phase=RunPhase.AUTH,
        )
        restore = run_operator(
            store,
            run_id,
            RunPhase.AUTH,
            "canonical restore",
            lambda: sync_runtime_mod.cmd_restore(
                argparse.Namespace(force=False, run="", hydrate_run=""),
                settings=runtime.settings,
                history_db=runtime.history_db(),
            ),
        )
        if not isinstance(restore, sync_restore_mod.RestoreResult) or not restore.ok:
            raise BootstrapRefused("canonical restore returned no successful postcondition")
        _event(
            store,
            run_id,
            WorkflowOperation.STAGE_DEGRADED if restore.degraded else WorkflowOperation.STAGE_COMPLETED,
            f"Phase 1 · canonical history restore {restore.status}" + (f": {restore.detail}" if restore.detail else ""),
            level=EventLevel.WARN if restore.degraded else EventLevel.INFO,
            phase=RunPhase.AUTH,
        )
        with lifecycle_mod.transaction(runs_dir, run_id):
            lifecycle_mod.atomic_store(restore_checkpoint, restore.model_dump(mode="json"))
    scenario = scenarios_registry_mod.resolve(launch.scenario_type)
    context = dict(_load_context(runtime, BootstrapRequest(run_id=run_id)))
    context[scenarios_base.SCENARIO_INPUTS_KEY] = dict(launch.scenario_inputs)
    result = run_operator(
        store,
        run_id,
        RunPhase.AUTH,
        f"{launch.scenario_type or 'scenario'} post-restore preparation",
        lambda: scenario.prepare_restored(
            _validated_launch_spec(runtime, launch.target, run_id),
            context=_scenario_context(runtime, run_id, context, store, RunPhase.AUTH),
            launch=scenarios_base.LaunchPreparation(
                hosts=tuple(launch.hosts),
                addresses=dict(launch.addresses),
                scoped_assets_path=launch.scoped_assets_path,
                engagement_assets=tuple(launch.engagement_assets),
            ),
        ),
    )
    with lifecycle_mod.transaction(runs_dir, run_id):
        lifecycle_mod.atomic_store(
            checkpoint,
            {
                "version": 1,
                "run_id": run_id,
                "hosts": list(result.hosts),
                "scoped_assets_path": result.scoped_assets_path,
                "engagement_assets": list(result.engagement_assets),
                "restore": restore.model_dump(mode="json"),
                "completed_at": kernel_mod.now_iso(),
            },
        )
    return 0


def arm_snapshot(runtime, run_id):
    """Phase 2 mechanical handler: validate launch-spec stability and create the existing snapshot."""
    runtime = runtime.for_run(run_id)
    launch = launch_authority_mod.validate(runtime.layout.runs_dir, run_id, database_path=runtime.layout.database_path)
    target = launch.target
    try:
        launch_authority_mod.require_spec_authority(
            runtime.layout.runs_dir,
            run_id,
            target,
            load_spec=runtime.load_valid_spec,
            moment="before snapshot",
            database_path=runtime.layout.database_path,
        )
    except launch_authority_mod.SpecAuthorityDrift as drift:
        raise BootstrapRefused(str(drift)) from drift
    prepared = launch.prepared
    store = _store(runtime, run_id)
    status = run_operator(
        store,
        run_id,
        RunPhase.SNAPSHOT,
        "snapshot",
        lambda: snapshot_runtime_mod.cmd_snapshot(
            argparse.Namespace(
                stand=prepared.stand,
                type=prepared.run_type,
                hosts=host_scope_mod.scope_naming(launch.hosts),
                connection=launch.connection,
                findings="",
                note=launch.note,
                target=target,
                tier=prepared.tier,
                env_rules=prepared.env_rules,
                run_id=run_id,
            ),
            settings=runtime.settings,
            history_db=runtime.history_db(),
            load_spec=runtime.load_spec,
            load_valid_spec=runtime.load_valid_spec,
        ),
    )
    return 0 if status == run_id else 4
