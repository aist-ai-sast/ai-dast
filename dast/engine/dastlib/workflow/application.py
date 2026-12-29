"""Application service shared by interactive and gateway workflow adapters.

The CLI and the gateway pass typed launch intent here.  This module owns composition of deterministic
mechanics; scenario plugins receive one call for their complete Phase 0 preparation and one call after
Phase 1 restore.  It never returns a command recipe for an agent to replay.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass

from dastlib import (
    kernel as kernel_mod,
    org_config as org_config_mod,
    run_folder,
)
from dastlib.domain.queue_control_models import QueuePage
from dastlib.domain.retest_models import RetestSubject
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import EventLevel, LaunchMode, WorkflowOperation
from dastlib.run import (
    check_backlog,
    lifecycle as lifecycle_mod,
    snapshot_runtime as snapshot_runtime_mod,
)
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry_mod
from dastlib.store import sync_restore as sync_restore_mod, sync_runtime as sync_runtime_mod
from dastlib.workflow import (
    bootstrap_coordinator as bootstrap_coordinator_mod,
    facts as facts_mod,
    finalization as finalization_mod,
    launch_authority as launch_authority_mod,
    launch_document,
    queue_descriptor as queue_descriptor_mod,
    run_operations,
)
from dastlib.workflow.engine_models import BootstrapRefused

# These module names are test and integration seams used by existing callers.
aist_export_mod = finalization_mod.aist_export_mod
operator_actions_mod = finalization_mod.operator_actions_mod
handlers_mod = finalization_mod.handlers_mod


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
    hosts: tuple[str, ...] = ()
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


def query_queue(runtime, run_id, *, redactor, **query) -> QueuePage:
    """Read the operator queue through its single owner, without creating missing runs."""
    store = run_operations.existing_run_store(runtime, run_id, redactor=redactor)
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
    store = run_operations.existing_run_store(runtime, run_id, redactor=redactor)
    store.require_run(run_id)
    return _queue_descriptor(runtime, run_id, store, capabilities)


def control_queue(runtime, run_id, command, *, actor, redactor):
    """CLI and gateway share exactly the same operator mutation and concurrency semantics."""
    store = run_operations.existing_run_store(runtime, run_id, redactor=redactor)
    receipt = store.control_queue(run_id, command, actor=actor)
    check_backlog.offer_carried(runtime.history_db(), store, run_id)
    return receipt


# These aliases are monkeypatch seams used by application-level callers and tests.
_terminal_stage = finalization_mod.terminal_stage
_recover_terminal_publication = finalization_mod.recover_terminal_publication
_superseded_outcomes = finalization_mod.superseded_outcomes
_the_run_has_outgrown_its_verdict = finalization_mod.run_has_outgrown_verdict


def finalize_run(runtime, run_id, *, callables, facts, stopped=False):
    """Finalize a run through the terminal-publication component."""
    services = finalization_mod.FinalizationServices(
        store_factory=run_operations.open_store,
        run_operator=run_operations.run_operator,
        event=run_operations.record_event,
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


def bootstrap(runtime, request: BootstrapRequest):
    """Resolve and persist Phase 0 mechanics, or return the outstanding gate."""
    return bootstrap_coordinator_mod.BootstrapCoordinator(runtime, request).bootstrap()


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
    store = run_operations.open_store(runtime, run_id)
    if restore is None or not restore.ok:
        run_operations.record_event(
            store, run_id, WorkflowOperation.STAGE_STARTED, "Canonical history restore started",
            phase=RunPhase.AUTH,
        )
        restore = run_operations.run_operator(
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
        run_operations.record_event(
            store,
            run_id,
            WorkflowOperation.STAGE_DEGRADED if restore.degraded else WorkflowOperation.STAGE_COMPLETED,
            f"Canonical history restore {restore.status}" + (f": {restore.detail}" if restore.detail else ""),
            level=EventLevel.WARN if restore.degraded else EventLevel.INFO,
            phase=RunPhase.AUTH,
        )
        with lifecycle_mod.transaction(runs_dir, run_id):
            lifecycle_mod.atomic_store(restore_checkpoint, restore.model_dump(mode="json"))
    scenario = scenarios_registry_mod.resolve(launch.scenario_type)
    context = run_operations.load_context(runtime, run_id)
    result = run_operations.run_operator(
        store,
        run_id,
        RunPhase.AUTH,
        f"{launch.scenario_type or 'scenario'} post-restore preparation",
        lambda: scenario.prepare_restored(
            launch_document.validated_launch_spec(runtime, launch.target, run_id),
            context=run_operations.scenario_context(
                runtime, run_id, context, store, RunPhase.AUTH, dict(launch.scenario_inputs)),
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
    store = run_operations.open_store(runtime, run_id)
    status = run_operations.run_operator(
        store,
        run_id,
        RunPhase.SNAPSHOT,
        "snapshot",
        lambda: snapshot_runtime_mod.cmd_snapshot(
            argparse.Namespace(
                stand=prepared.stand,
                type=prepared.run_type,
                hosts=tuple(launch.hosts),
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
