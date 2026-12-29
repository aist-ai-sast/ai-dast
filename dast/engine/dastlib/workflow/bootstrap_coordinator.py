"""Phase-0 launch coordination for the workflow application service."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from typing import Any

from dastlib import kernel as kernel_mod
from dastlib.domain import policy as policy_mod
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.launch_models import (
    HostResolution,
    LaunchInvocation,
    RunPreparation,
    WorkflowLaunch,
)
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import EventLevel, LaunchMode, WorkflowOperation
from dastlib.run import (
    connection as connection_mod,
    run_prep as run_prep_mod,
    scoped_assets as scoped_assets_mod,
    snapshot_runtime as snapshot_runtime_mod,
)
from dastlib.run.retest_admission import RetestRefused
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow import (
    gates as gates_mod,
    launch_authority as launch_authority_mod,
    launch_document,
    launch_preflight,
    run_operations,
)
from dastlib.workflow.engine_models import BootstrapKind, BootstrapOutcome, BootstrapRefused
from dastlib.workflow.retest_launch import RetestLaunch


@dataclass(frozen=True, slots=True)
class LaunchInputs:
    """Immutable invocation values admitted for one bootstrap attempt."""

    context: IntegrationContext | None
    existing: WorkflowLaunch
    mode: str
    target: str
    parameters: dict[str, Any]
    scope: str
    hosts_override: tuple[str, ...]
    env_rules_override: str
    note: str
    limit: int
    scope_is_file: bool
    invocation: LaunchInvocation
    spec: Any
    host_resolution: HostResolution


@dataclass(slots=True)
class PreparedRun:
    """Resolved scenario and durable launch state used by Phase 0."""

    inputs: LaunchInputs
    prepared: RunPreparation
    scenario: Any
    run_id: str
    store: Any
    launch: WorkflowLaunch
    scenario_inputs: dict[str, str]

    @property
    def preparation(self) -> dict[str, Any]:
        """The preparation as the launch protocol answers with it."""
        return self.prepared.model_dump(by_alias=True, exclude_unset=True)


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
        released = run_operations.run_operator(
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
            run_operations.record_event(
                store,
                run_id,
                WorkflowOperation.BOOTSTRAP_RELEASE_FAILED,
                f"Preparation could not release {connection} after {reason}: {release_error}",
                level=EventLevel.ERROR,
            )


class BootstrapCoordinator:
    """Resolve, prepare, and seal one Phase-0 launch."""

    def __init__(self, runtime, request):
        self.runtime = runtime
        self.request = request

    def bootstrap(self):
        context = run_operations.load_context(self.runtime, self.request.run_id)
        existing = WorkflowLaunch.model_validate(launch_document.load_launch(self.runtime, self.request.run_id))
        self.request = self._with_retest_environment(context, existing)
        inputs = self._resolve_inputs(context, existing)
        run = self._prepare_run(inputs)
        connection = self._connection_for(run)
        if not connection:
            return _wait(
                run.run_id,
                inputs.target,
                gates_mod.CONNECTION_GATE.name,
                f"the operator must choose {', '.join(policy_mod.CONNECTION_MODES)} before Phase 0 reaches "
                "the target",
                options=policy_mod.CONNECTION_MODES,
                preparation=run.preparation,
            )
        if run.launch.phase_0_prepared:
            return self._resume(run, connection)

        waiting = self._establish_connection(run, connection)
        if waiting is not None:
            return waiting
        prepared_launch = self._prepare_scenario_launch(run, connection)
        if not hasattr(prepared_launch, "hosts"):
            return prepared_launch
        return self._seal_ready(run, connection, prepared_launch)

    def _with_retest_environment(self, context, existing):
        """The request with what its re-test needs filled in, so the launch proceeds as any other."""
        launch = RetestLaunch(self.runtime, launch_document.validated_launch_spec)
        try:
            return launch.complete(self.request, context=context, recorded=existing.invocation)
        except RetestRefused as refusal:
            raise BootstrapRefused(refusal, exit_code=3) from refusal

    def _resolve_inputs(self, context, existing):
        mode = self.request.mode or existing.mode
        if mode not in gates_mod.MODES:
            raise BootstrapRefused(f"launch mode must be one of {gates_mod.MODES}", exit_code=3)
        target = self.request.target or existing.target or (context.target if context else "")
        self._validate_target(target, existing, context)
        parameters = context.parameters if context else {}
        recorded = existing.invocation
        scope = launch_document.admitted_value("scope", self.request.scope, recorded.scope)
        hosts_override = launch_document.admitted_value(
            "hosts override", self.request.hosts, tuple(recorded.hosts), empty=())
        env_rules_override = launch_document.admitted_value(
            "environment rules override", self.request.env_rules, recorded.env_rules
        )
        note = launch_document.admitted_value("launch note", self.request.note, recorded.note)
        limit = int(
            launch_document.admitted_value(
                "scope limit",
                int(self.request.limit or 0),
                int(recorded.limit or 0),
                empty=0,
            )
        )
        scope_is_file = self._scope_kind(recorded)
        invocation = LaunchInvocation.model_validate(
            {
                "scope": scope,
                "scope_is_file": scope_is_file,
                "limit": limit,
                "hosts": list(hosts_override),
                "env_rules": env_rules_override,
                "note": note,
                **({"retest": list(self.request.retest)} if self.request.retest else {}),
            }
        )
        spec = launch_document.validated_launch_spec(self.runtime, target, self.request.run_id)
        host_resolution = launch_document.resolve_dynamic_stand(
            self.runtime,
            context,
            spec=spec,
            recorded=HostResolution.recorded(existing.host_resolution),
            stand=self.request.stand,
        )
        return LaunchInputs(
            context=context,
            existing=existing,
            mode=mode,
            target=target,
            parameters=parameters,
            scope=scope,
            hosts_override=hosts_override,
            env_rules_override=env_rules_override,
            note=note,
            limit=limit,
            scope_is_file=scope_is_file,
            invocation=invocation,
            spec=spec,
            host_resolution=host_resolution,
        )

    def _validate_target(self, target, existing, context):
        if not target:
            raise BootstrapRefused("target is required", exit_code=3)
        if self.request.target and existing.target and self.request.target != existing.target:
            raise BootstrapRefused("requested target differs from this run's durable launch target", exit_code=3)
        admitted_target = context.target if context else ""
        if admitted_target and target != admitted_target:
            raise BootstrapRefused(
                f"requested target {target!r} differs from admitted target {admitted_target!r}",
                exit_code=3,
            )

    def _scope_kind(self, recorded):
        recorded_scope_is_file = recorded.scope_is_file
        if recorded.model_fields_set and self.request.scope_is_file and not recorded_scope_is_file:
            raise BootstrapRefused("scope kind cannot change after run creation ('inline' != 'file')", exit_code=3)
        return recorded_scope_is_file or self.request.scope_is_file

    def _prepare_run(self, inputs):
        selected = inputs.host_resolution.selected_stand
        existing_prepared = inputs.existing.prepared
        stand = launch_document.admitted_value("stand", self.request.stand, existing_prepared.stand)
        if not stand and isinstance(selected, dict):
            stand = str(selected.get("stand_id") or "")
        tier = launch_document.admitted_value("tier", self.request.tier, existing_prepared.tier)
        run_type = launch_document.admitted_value("run type", self.request.run_type, existing_prepared.run_type) or str(
            inputs.parameters.get("depth") or ""
        )
        try:
            prepared = run_prep_mod.prepare(
                inputs.target,
                tier=tier,
                run_type=run_type,
                stand=stand,
                scope_hosts=inputs.hosts_override,
                settings=self.runtime.settings,
                history_db=self.runtime.history_db(),
                load_valid_spec=lambda name: inputs.spec if name == inputs.target else None,
            )
            scenario = scenarios_registry_mod.resolve(prepared.scenario_type)
        except (run_prep_mod.RunPrepRefused, scenarios_registry_mod.UnknownScenario) as refusal:
            raise BootstrapRefused(refusal, exit_code=3) from refusal
        if inputs.env_rules_override:
            prepared = prepared.model_copy(update={"env_rules": inputs.env_rules_override})
        run_id = self.request.run_id or snapshot_runtime_mod.resolve_run_id(
            "",
            stand=prepared.stand or "select",
            run_type=prepared.run_type,
            target_name=inputs.target,
        )
        store, launch = launch_document.initialise_run(
            self.runtime,
            run_id,
            prepared,
            inputs.spec,
            mode=inputs.mode,
            connection=self.request.connection or inputs.existing.connection,
            invocation=inputs.invocation.model_dump(by_alias=True, exclude_unset=True),
            host_resolution=inputs.host_resolution,
        )
        launch = self._validate_durable_launch(run_id, launch, inputs)
        launch = launch_document.merge_operator_intent(self.runtime, self.request, run_id, launch, mode=inputs.mode)
        scenario_inputs = launch_document.scenario_inputs(
            scenario, self.request.scenario_inputs, launch.scenario_inputs)
        if scenario_inputs and not launch.scenario_inputs:
            launch = launch.model_copy(update={"scenario_inputs": scenario_inputs})
            launch_document.write_launch(self.runtime, run_id, launch)
        run_operations.record_event(
            store,
            run_id,
            WorkflowOperation.BOOTSTRAP_RESOLVED,
            f"Launch resolved: target={inputs.target}, scenario={prepared.scenario_type}, "
            f"tier={prepared.tier}, depth={prepared.run_type}",
        )
        return PreparedRun(
            inputs=inputs,
            prepared=prepared,
            scenario=scenario,
            run_id=run_id,
            store=store,
            launch=launch,
            scenario_inputs=scenario_inputs,
        )

    def _validate_durable_launch(self, run_id, launch, inputs):
        if launch.phase_0_prepared:
            try:
                launch = launch_authority_mod.validate(
                    self.runtime.layout.runs_dir,
                    run_id,
                    database_path=self.runtime.layout.database_path,
                )
            except launch_authority_mod.LaunchAuthorityDrift as drift:
                raise BootstrapRefused(str(drift), exit_code=3) from drift
        recorded_mode = launch.mode
        if recorded_mode and recorded_mode != inputs.mode:
            raise BootstrapRefused(
                f"launch mode cannot change after run creation ({str(recorded_mode)!r} != {str(inputs.mode)!r})",
                exit_code=3,
            )
        if not recorded_mode:
            launch = launch.model_copy(update={"mode": inputs.mode})
            launch_document.write_launch(self.runtime, run_id, launch)
        self._validate_host_resolution(launch, inputs.host_resolution)
        if list(launch.invocation.retest) != list(inputs.invocation.retest):
            raise BootstrapRefused("the findings to re-test cannot change after run creation", exit_code=3)
        invocation = inputs.invocation.model_dump(by_alias=True, exclude_unset=True)
        if (
            launch.invocation.model_dump(by_alias=True, exclude_unset=True) != invocation
            or str(launch.note or "") != inputs.note
        ):
            launch = launch.model_copy(
                update={
                    "invocation": inputs.invocation,
                    "note": inputs.note,
                }
            )
            launch_document.write_launch(self.runtime, run_id, launch)
        return launch

    @staticmethod
    def _validate_host_resolution(launch, host_resolution):
        if "host_resolution" not in launch.model_fields_set:
            if host_resolution.resolved:
                raise BootstrapRefused(
                    "this run's launch document records no host_resolution and this run resolves one; "
                    "relaunch the run rather than resuming it",
                    exit_code=3,
                )
            return
        recorded = HostResolution.recorded(launch.host_resolution)
        if recorded is None or not recorded.agrees_with(host_resolution):
            raise BootstrapRefused("host resolution cannot change after run creation", exit_code=3)

    def _connection_for(self, run):
        connection = launch_document.admitted_value(
            "connection",
            self.request.connection,
            str(run.launch.connection or ""),
        )
        if not connection:
            connection = gates_mod.answer_for(
                self.runtime.layout.runs_dir, run.run_id, gates_mod.CONNECTION_GATE.name
            )
        if not connection and run.inputs.mode == LaunchMode.UNATTENDED:
            registered, _carried = self._policy(run).answer(gates_mod.CONNECTION_GATE)
            connection = str(registered or "")
        return connection

    @staticmethod
    def _policy(run):
        return policy_mod.RunPolicy.from_context(run.inputs.context)

    def _resume(self, run, connection):
        recorded = str(run.launch.connection or "")
        if recorded and recorded != connection:
            raise BootstrapRefused(
                f"connection cannot change after Phase 0 preparation ({recorded!r} != {connection!r})",
                exit_code=3,
            )
        try:
            raised = run_operations.run_operator(
                run.store,
                run.run_id,
                RunPhase.SPEC,
                "connection resume",
                lambda: connection_mod.raise_connection(recorded or connection),
            )
            if not raised.ok:
                raise BootstrapRefused(f"connection did not resume: {raised.detail}")
            return BootstrapOutcome(
                kind=BootstrapKind.READY,
                run_id=run.run_id,
                target=run.inputs.target,
                resumed=True,
                preparation=run.preparation,
            )
        except BaseException:
            _release_failed_bootstrap(run.store, run.run_id, recorded or connection, "resume refusal")
            raise

    def _establish_connection(self, run, connection):
        try:
            raised = run_operations.run_operator(
                run.store,
                run.run_id,
                RunPhase.SPEC,
                "connection raise",
                lambda: connection_mod.raise_connection(connection),
            )
            if not raised.ok:
                raise BootstrapRefused(f"connection did not come up: {raised.detail}")
            # The mode decides who answered: an attended gateway run carries a registered policy too,
            # and crediting that policy would attribute the operator's own answer to an integrator
            # that never gave it.
            gates_mod.record_answer(
                self.runtime.layout.runs_dir,
                run.run_id,
                gates_mod.CONNECTION_GATE.name,
                answer=connection,
                source=policy_mod.answer_source(
                    self._policy(run),
                    gates_mod.CONNECTION_GATE,
                    attended=run.inputs.mode == LaunchMode.ATTENDED,
                ),
                detail=f"raised for Phase 0: {raised.detail}",
            )
            run_operations.record_event(
                run.store,
                run.run_id,
                WorkflowOperation.CONNECTION_READY,
                f"Connection ready: {connection}",
            )
            launch_preflight.record_declared_accesses(self.runtime, run.store, run.run_id)
            launch_preflight.record_unprovisionable_accounts(
                run.store, run.run_id, run.prepared.auth)
            launch_preflight.probe_callback_channel(self.runtime, run.store, run.run_id)
            return self._stand_wait(run, connection)
        except connection_mod.UnknownConnectionMode as refusal:
            _release_failed_bootstrap(run.store, run.run_id, connection, "unknown connection mode")
            raise BootstrapRefused(refusal, exit_code=3) from refusal
        except BaseException:
            _release_failed_bootstrap(run.store, run.run_id, connection, "connection setup refusal")
            raise

    def _stand_wait(self, run, connection):
        if run.prepared.stand or not run.prepared.stands:
            return None
        stand_options = run.launch.stand_options
        attempts = 0
        while not isinstance(stand_options, list) or not stand_options:
            try:
                stand_options = run_operations.run_operator(
                    run.store,
                    run.run_id,
                    RunPhase.SPEC,
                    f"{run.scenario.scenario_type} stand menu",
                    lambda: launch_document.stand_options(
                        run.scenario,
                        run.inputs.spec,
                        run.prepared,
                        run_operations.scenario_context(
                            self.runtime,
                            run.run_id,
                            run.inputs.context,
                            run.store,
                            RunPhase.SPEC,
                        ),
                    ),
                )
            except gates_mod.GateRequest as gate_request:
                waiting = self._settle_gate(run, connection, gate_request, waiting_for="AWS session gate wait")
                if waiting is not None:
                    return waiting
                attempts += 1
                if attempts > len(run.scenario.gates()):
                    raise BootstrapRefused(
                        "stand discovery repeatedly requested an already-settled AWS session gate"
                    ) from gate_request
                continue
            run.launch = run.launch.model_copy(update={"stand_options": stand_options})
        run.prepared = run.prepared.model_copy(update={"stand_options": stand_options})
        run.launch = run.launch.model_copy(
            update={
                "prepared": run.prepared,
                "connection": connection,
            }
        )
        launch_document.write_launch(self.runtime, run.run_id, run.launch)
        _release_failed_bootstrap(run.store, run.run_id, connection, "stand selection wait")
        return _wait(
            run.run_id,
            run.inputs.target,
            "stand-selection",
            "the operator must choose the stand this run tests",
            options=run.prepared.stands,
            preparation=run.preparation,
        )

    def _settle_gate(self, run, connection, gate_request, *, waiting_for):
        """Settle a gate Phase 0 met, or release the connection and return the wait it leaves.

        A gate this run cannot answer is a wait, not a refusal. Any other failure is announced and
        refused here; releasing the connection on that path is the caller's, whose own fault path
        already releases it.
        """
        try:
            gates_mod.settle(
                self.runtime.layout.runs_dir,
                run.run_id,
                gate_request,
                mode=run.inputs.mode,
                load_spec=self.runtime.load_spec,
                event=lambda operation, message: run_operations.record_event(
                    run.store, run.run_id, operation, message, level=EventLevel.WARN
                ),
            )
        except gates_mod.GateUnanswerable as unanswered:
            _release_failed_bootstrap(run.store, run.run_id, connection, waiting_for)
            run_operations.record_event(
                run.store,
                run.run_id,
                WorkflowOperation.GATE_WAITING,
                f"Preparation waits for {gate_request.gate_name}: {gate_request.detail}",
                level=EventLevel.WARN,
            )
            return _wait(
                run.run_id,
                run.inputs.target,
                gate_request.gate_name,
                str(unanswered),
                preparation=run.preparation,
            )
        except BaseException as refusal:
            run_operations.record_event(
                run.store,
                run.run_id,
                WorkflowOperation.BOOTSTRAP_FAILED,
                f"Preparation could not persist gate {gate_request.gate_name}: {refusal}",
                level=EventLevel.ERROR,
            )
            raise BootstrapRefused(f"Gate outcome could not be persisted: {refusal}") from refusal
        return None

    def _prepare_scenario_launch(self, run, connection):
        scope = run.inputs.scope or str(run.inputs.parameters.get("scope") or "")
        limit = run.inputs.limit or int(run.inputs.parameters.get("endpoint_limit") or 0)
        attempts = 0
        while True:
            try:
                prepared_launch = run_operations.run_operator(
                    run.store,
                    run.run_id,
                    RunPhase.SPEC,
                    f"{run.prepared.scenario_type} preparation",
                    lambda: run.scenario.prepare_launch(
                        run.inputs.spec,
                        context=run_operations.scenario_context(
                            self.runtime,
                            run.run_id,
                            run.inputs.context,
                            run.store,
                            RunPhase.SPEC,
                        ),
                        prepared=run.prepared,
                        invocation=LaunchInvocation(
                            scope=scope, scope_is_file=run.inputs.scope_is_file, limit=limit),
                    ),
                )
                if prepared_launch.scoped_assets_path:
                    scoped_assets_mod.freeze_or_validate(
                        runs_dir=self.runtime.layout.runs_dir,
                        run_id=run.run_id,
                        source_file=prepared_launch.scoped_assets_path,
                    )
                return prepared_launch
            except gates_mod.GateRequest as gate_request:
                try:
                    waiting = self._settle_gate(run, connection, gate_request, waiting_for="gate wait")
                except BaseException:
                    _release_failed_bootstrap(
                        run.store, run.run_id, connection, "gate outcome write failure"
                    )
                    raise
                if waiting is not None:
                    return waiting
                attempts += 1
                if attempts > len(run.scenario.gates()):
                    _release_failed_bootstrap(run.store, run.run_id, connection, "repeated gate refusal")
                    raise BootstrapRefused(
                        "scenario Phase 0 repeatedly requested already-settled gates"
                    ) from gate_request
            except BaseException as refusal:
                _release_failed_bootstrap(
                    run.store, run.run_id, connection, "scenario preparation failure"
                )
                detail = refusal.code if isinstance(refusal, SystemExit) else refusal
                run_operations.record_event(
                    run.store,
                    run.run_id,
                    WorkflowOperation.BOOTSTRAP_FAILED,
                    f"Preparation failed: {detail}",
                    level=EventLevel.ERROR,
                )
                raise BootstrapRefused(f"preparation failed: {detail}") from refusal


    def _seal_ready(self, run, connection, prepared_launch):
        try:
            run.launch = run.launch.model_copy(
                update={
                    "prepared": run.prepared,
                    "connection": connection,
                    "hosts": list(prepared_launch.hosts),
                    "addresses": dict(prepared_launch.addresses),
                    "scoped_assets_path": prepared_launch.scoped_assets_path,
                    "engagement_assets": list(prepared_launch.engagement_assets),
                    "phase_0_prepared": True,
                    "phase_0_prepared_at": kernel_mod.now_iso(),
                    "scenario_inputs": run.scenario_inputs,
                    "invocation": run.inputs.invocation,
                    "note": run.inputs.note,
                }
            )
            launch_document.write_launch(self.runtime, run.run_id, run.launch)
            launch_authority_mod.seal(
                self.runtime.layout.runs_dir,
                run.run_id,
                run.launch.model_dump(by_alias=True, exclude_unset=True),
                database_path=self.runtime.layout.database_path,
            )
            run_operations.record_event(
                run.store,
                run.run_id,
                WorkflowOperation.BOOTSTRAP_READY,
                f"Deterministic preparation complete: {len(prepared_launch.hosts)} "
                "scoped host(s); research may now be dispatched",
            )
            return BootstrapOutcome(
                kind=BootstrapKind.READY,
                run_id=run.run_id,
                target=run.inputs.target,
                preparation=run.preparation,
            )
        except BaseException:
            _release_failed_bootstrap(run.store, run.run_id, connection, "launch finalisation failure")
            raise
