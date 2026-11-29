"""Phase-0 launch coordination for the workflow application service."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from dastlib import dispatch as dispatch_mod, kernel as kernel_mod, run_folder
from dastlib.domain import host_scope as host_scope_mod, policy as policy_mod
from dastlib.domain.launch_models import (
    LaunchInvocation,
    RunPreparation,
    WorkflowLaunch,
    normalised_resolution,
)
from dastlib.domain.workflow_models import LaunchMode
from dastlib.run import (
    connection as connection_mod,
    run_prep as run_prep_mod,
    scoped_assets as scoped_assets_mod,
    snapshot_runtime as snapshot_runtime_mod,
)
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow import gates as gates_mod, launch_authority as launch_authority_mod


@dataclass(frozen=True, slots=True)
class BootstrapServices:
    """Application seams required to prepare one launch."""

    load_context: Callable[..., dict[str, Any]]
    load_launch: Callable[..., dict[str, Any]]
    admitted_value: Callable[..., Any]
    validated_launch_spec: Callable[..., Any]
    resolve_dynamic_stand: Callable[..., Any]
    initialise_run: Callable[..., Any]
    merge_operator_intent: Callable[..., Any]
    scenario_inputs: Callable[..., dict[str, str]]
    event: Callable[..., None]
    run_operator: Callable[..., Any]
    scenario_context: Callable[..., Any]
    record_declared_accesses: Callable[..., None]
    record_unprovisionable_accounts: Callable[..., None]
    probe_callback_channel: Callable[..., None]
    stand_options: Callable[..., list[dict[str, Any]]]
    release_failed_bootstrap: Callable[..., None]
    wait: Callable[..., Any]
    outcome: type
    refused: type[RuntimeError]


@dataclass(frozen=True, slots=True)
class LaunchInputs:
    """Immutable invocation values admitted for one bootstrap attempt."""

    context: dict[str, Any]
    existing: WorkflowLaunch
    mode: str
    target: str
    parameters: dict[str, Any]
    scope: str
    hosts_override: str
    env_rules_override: str
    note: str
    limit: int
    scope_is_file: bool
    invocation: LaunchInvocation
    spec: Any
    host_resolution: Any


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


class BootstrapCoordinator:
    """Resolve, prepare, and seal one Phase-0 launch."""

    def __init__(self, runtime, request, services):
        self.runtime = runtime
        self.request = request
        self.services = services

    def bootstrap(self):
        inputs = self._resolve_inputs()
        run = self._prepare_run(inputs)
        connection = self._connection_for(run)
        if not connection:
            return self.services.wait(
                run.run_id,
                inputs.target,
                "connection",
                "the operator must choose direct, protonvpn or tor before Phase 0 reaches the target",
                options=("direct", "protonvpn", "tor"),
                preparation=run.prepared.model_dump(by_alias=True, exclude_unset=True),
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

    def _resolve_inputs(self):
        context = self.services.load_context(self.runtime, self.request)
        existing = WorkflowLaunch.model_validate(self.services.load_launch(self.runtime, self.request.run_id))
        mode = self.request.mode or existing.mode
        if mode not in gates_mod.MODES:
            raise self.services.refused(f"launch mode must be one of {gates_mod.MODES}", exit_code=3)
        target = self.request.target or existing.target or str(context.get("target") or "")
        self._validate_target(target, existing, context)
        parameters = context.get("parameters") if isinstance(context.get("parameters"), dict) else {}
        recorded = existing.invocation
        scope = self.services.admitted_value("scope", self.request.scope, recorded.scope)
        hosts_override = self.services.admitted_value("hosts override", self.request.hosts, recorded.hosts)
        env_rules_override = self.services.admitted_value(
            "environment rules override", self.request.env_rules, recorded.env_rules
        )
        note = self.services.admitted_value("launch note", self.request.note, recorded.note)
        limit = int(
            self.services.admitted_value(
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
                "hosts": hosts_override,
                "env_rules": env_rules_override,
                "note": note,
            }
        )
        spec = self.services.validated_launch_spec(self.runtime, target, self.request.run_id)
        host_resolution = self.services.resolve_dynamic_stand(
            self.runtime,
            target,
            context,
            self.request.run_id,
            spec=spec,
            recorded=existing.host_resolution,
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
            raise self.services.refused("target is required", exit_code=3)
        if self.request.target and existing.target and self.request.target != existing.target:
            raise self.services.refused("requested target differs from this run's durable launch target", exit_code=3)
        admitted_target = str(context.get("target") or "")
        if admitted_target and target != admitted_target:
            raise self.services.refused(
                f"requested target {target!r} differs from admitted target {admitted_target!r}",
                exit_code=3,
            )

    def _scope_kind(self, recorded):
        recorded_scope_is_file = recorded.scope_is_file
        if recorded.model_fields_set and self.request.scope_is_file and not recorded_scope_is_file:
            raise self.services.refused("scope kind cannot change after run creation ('inline' != 'file')", exit_code=3)
        return recorded_scope_is_file or self.request.scope_is_file

    def _prepare_run(self, inputs):
        selected = inputs.host_resolution.get("selected_stand") if isinstance(inputs.host_resolution, dict) else {}
        existing_prepared = inputs.existing.prepared
        stand = self.services.admitted_value("stand", self.request.stand, existing_prepared.stand)
        if not stand and isinstance(selected, dict):
            stand = str(selected.get("stand_id") or "")
        tier = self.services.admitted_value("tier", self.request.tier, existing_prepared.tier)
        run_type = self.services.admitted_value("run type", self.request.run_type, existing_prepared.run_type) or str(
            inputs.parameters.get("depth") or ""
        )
        try:
            prepared = RunPreparation.model_validate(
                run_prep_mod.prepare(
                    inputs.target,
                    tier=tier,
                    run_type=run_type,
                    stand=stand,
                    target_scope=inputs.hosts_override,
                    settings=self.runtime.settings,
                    history_db=self.runtime.history_db(),
                    load_valid_spec=lambda name: inputs.spec if name == inputs.target else None,
                )
            )
            scenario = scenarios_registry_mod.resolve(prepared.scenario_type)
        except (run_prep_mod.RunPrepRefused, scenarios_registry_mod.UnknownScenario) as refusal:
            raise self.services.refused(refusal, exit_code=3) from refusal
        self._require_supported_mode(prepared, scenario, inputs.mode)
        if inputs.env_rules_override:
            prepared = prepared.model_copy(update={"env_rules": inputs.env_rules_override})
        # `prepared.target_host` is the one host the packet falls back to, and `run_prep` has already
        # resolved it under the operator's scope. What is left is the refusal: a scope naming an estate
        # pins no host, so the declared one would reach every job as this run's single asset. The
        # scenario's own `prepare_launch` still receives the whole scope.
        try:
            host_scope_mod.run_host(inputs.hosts_override, prepared.target_host)
        except host_scope_mod.ScopeNamesNoSingleHost as refusal:
            raise self.services.refused(refusal, exit_code=3) from refusal
        run_id = self.request.run_id or snapshot_runtime_mod.resolve_run_id(
            "",
            stand=prepared.stand or "select",
            run_type=prepared.run_type,
            target_name=inputs.target,
        )
        store, launch = self.services.initialise_run(
            self.runtime,
            run_id,
            prepared.model_dump(by_alias=True, exclude_unset=True),
            inputs.spec,
            context=inputs.context,
            mode=inputs.mode,
            connection=self.request.connection or inputs.existing.connection,
            invocation=inputs.invocation.model_dump(by_alias=True, exclude_unset=True),
            host_resolution=inputs.host_resolution,
        )
        launch = WorkflowLaunch.model_validate(launch)
        launch = self._validate_durable_launch(run_id, launch, inputs)
        launch = WorkflowLaunch.model_validate(
            self.services.merge_operator_intent(
                self.runtime,
                self.request,
                run_id,
                launch.model_dump(by_alias=True, exclude_unset=True),
                mode=inputs.mode,
            )
        )
        scenario_inputs = self.services.scenario_inputs(scenario, self.request.scenario_inputs, launch.scenario_inputs)
        if scenario_inputs and not launch.scenario_inputs:
            launch = launch.model_copy(update={"scenario_inputs": scenario_inputs})
            self._write_launch(run_id, launch)
        self.services.event(
            store,
            run_id,
            "bootstrap-resolved",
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

    def _require_supported_mode(self, prepared, scenario, mode):
        dispatch = dispatch_mod.mode_for_scenario(scenario, mode)
        if dispatch.supported:
            return
        raise self.services.refused(
            f"{prepared.scenario_type} does not support {mode}: {dispatch.blocked_by}",
            exit_code=3,
        )

    def _validate_durable_launch(self, run_id, launch, inputs):
        if launch.phase_0_prepared:
            try:
                launch = WorkflowLaunch.model_validate(
                    launch_authority_mod.validate(
                        self.runtime.layout.runs_dir,
                        run_id,
                        database_path=self.runtime.layout.database_path,
                    )
                )
            except launch_authority_mod.LaunchAuthorityDrift as drift:
                raise self.services.refused(str(drift), exit_code=3) from drift
        recorded_mode = str(launch.mode or "")
        if recorded_mode and recorded_mode != inputs.mode:
            raise self.services.refused(
                f"launch mode cannot change after run creation ({recorded_mode!r} != {inputs.mode!r})",
                exit_code=3,
            )
        if not recorded_mode:
            launch = launch.model_copy(update={"mode": inputs.mode})
            self._write_launch(run_id, launch)
        self._validate_host_resolution(launch, inputs.host_resolution)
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
            self._write_launch(run_id, launch)
        return launch

    def _validate_host_resolution(self, launch, host_resolution):
        normalise = normalised_resolution
        if "host_resolution" not in launch.model_fields_set:
            if normalise(host_resolution):
                raise self.services.refused(
                    "this run's launch document records no host_resolution and this run resolves one; "
                    "relaunch the run rather than resuming it",
                    exit_code=3,
                )
            return
        if normalise(launch.host_resolution) != normalise(host_resolution):
            raise self.services.refused("host resolution cannot change after run creation", exit_code=3)

    def _write_launch(self, run_id, launch):
        kernel_mod.jdump(
            run_folder.workflow_launch_file(self.runtime.layout.runs_dir, run_id),
            launch.model_dump(by_alias=True, exclude_unset=True),
        )

    def _connection_for(self, run):
        connection = self.services.admitted_value(
            "connection",
            self.request.connection,
            str(run.launch.connection or ""),
        )
        if not connection:
            connection = gates_mod.answer_for(self.runtime.layout.runs_dir, run.run_id, "connection")
        if not connection and run.inputs.mode == "unattended":
            policy = run.inputs.context.get("autonomous_policy") or {}
            connection = str((policy.get("connection") or {}).get("mode") or "")
        return connection

    def _resume(self, run, connection):
        recorded = str(run.launch.connection or "")
        if recorded and recorded != connection:
            raise self.services.refused(
                f"connection cannot change after Phase 0 preparation ({recorded!r} != {connection!r})",
                exit_code=3,
            )
        try:
            raised = self.services.run_operator(
                run.store,
                run.run_id,
                "0",
                "connection resume",
                lambda: connection_mod.raise_connection(recorded or connection),
            )
            if not raised.get("ok"):
                raise self.services.refused(f"connection did not resume: {raised.get('detail')}")
            return self.services.outcome(
                kind="READY",
                run_id=run.run_id,
                target=run.inputs.target,
                resumed=True,
                preparation=run.prepared.model_dump(by_alias=True, exclude_unset=True),
            )
        except BaseException:
            self.services.release_failed_bootstrap(run.store, run.run_id, recorded or connection, "resume refusal")
            raise

    def _establish_connection(self, run, connection):
        try:
            raised = self.services.run_operator(
                run.store,
                run.run_id,
                "0",
                "connection raise",
                lambda: connection_mod.raise_connection(connection),
            )
            if not raised.get("ok"):
                raise self.services.refused(f"connection did not come up: {raised.get('detail')}")
            # The mode decides who answered: an attended gateway run carries a registered policy too,
            # and crediting that policy would attribute the operator's own answer to an integrator
            # that never gave it.
            connection_gate = gates_mod.declared_gate(
                gates_mod.for_run(self.runtime.layout.runs_dir, run.run_id), "connection"
            )
            gates_mod.record_answer(
                self.runtime.layout.runs_dir,
                run.run_id,
                "connection",
                answer=connection,
                source=policy_mod.answer_source(
                    policy_mod.RunPolicy.from_context(run.inputs.context),
                    connection_gate,
                    attended=run.inputs.mode == LaunchMode.ATTENDED,
                ),
                detail=f"raised for Phase 0: {raised.get('detail')}",
            )
            self.services.event(
                run.store,
                run.run_id,
                "connection-ready",
                f"Phase 0 connection ready: {connection}",
            )
            self.services.record_declared_accesses(self.runtime, run.store, run.run_id)
            self.services.record_unprovisionable_accounts(
                run.store, run.run_id, run.prepared.model_dump(by_alias=True, exclude_unset=True)
            )
            self.services.probe_callback_channel(self.runtime, run.store, run.run_id)
            return self._stand_wait(run, connection)
        except connection_mod.UnknownConnectionMode as refusal:
            self.services.release_failed_bootstrap(run.store, run.run_id, connection, "unknown connection mode")
            raise self.services.refused(refusal, exit_code=3) from refusal
        except BaseException:
            self.services.release_failed_bootstrap(run.store, run.run_id, connection, "connection setup refusal")
            raise

    def _stand_wait(self, run, connection):
        if run.prepared.stand or not run.prepared.stands:
            return None
        stand_options = run.launch.stand_options
        attempts = 0
        while not isinstance(stand_options, list) or not stand_options:
            try:
                stand_options = self.services.run_operator(
                    run.store,
                    run.run_id,
                    "0",
                    f"{run.scenario.scenario_type} stand menu",
                    lambda: self.services.stand_options(
                        run.scenario,
                        run.inputs.spec,
                        run.prepared.model_dump(by_alias=True, exclude_unset=True),
                        self.services.scenario_context(
                            self.runtime,
                            run.run_id,
                            run.inputs.context,
                            run.store,
                            "0",
                        ),
                    ),
                )
            except gates_mod.GateRequest as gate_request:
                waiting = self._resolve_stand_gate(run, connection, gate_request)
                if waiting is not None:
                    return waiting
                attempts += 1
                if attempts > len(run.scenario.gates()):
                    raise self.services.refused(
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
        self._write_launch(run.run_id, run.launch)
        self.services.release_failed_bootstrap(run.store, run.run_id, connection, "stand selection wait")
        return self.services.wait(
            run.run_id,
            run.inputs.target,
            "stand-selection",
            "the operator must choose the stand this run tests",
            options=run.prepared.stands,
            preparation=run.prepared.model_dump(by_alias=True, exclude_unset=True),
        )

    def _resolve_stand_gate(self, run, connection, gate_request):
        try:
            gate, answer = gates_mod.resolve(
                self.runtime.layout.runs_dir,
                run.run_id,
                gate_request,
                mode=run.inputs.mode,
                load_spec=self.runtime.load_spec,
            )
        except gates_mod.GateUnanswerable as unanswered:
            self.services.release_failed_bootstrap(run.store, run.run_id, connection, "AWS session gate wait")
            self.services.event(
                run.store,
                run.run_id,
                "gate-waiting",
                f"Phase 0 waits for {gate_request.gate_name}: {gate_request.detail}",
                level="WARN",
            )
            return self.services.wait(
                run.run_id,
                run.inputs.target,
                gate_request.gate_name,
                str(unanswered),
                preparation=run.prepared.model_dump(by_alias=True, exclude_unset=True),
            )
        gates_mod.record_degradation(
            self.runtime.layout.runs_dir,
            run.run_id,
            gate,
            answer=answer,
            detail=gate_request.detail,
            event=lambda operation, message: self.services.event(
                run.store, run.run_id, operation, message, level="WARN"
            ),
        )
        return None

    def _prepare_scenario_launch(self, run, connection):
        scope = run.inputs.scope or str(run.inputs.parameters.get("scope") or "")
        limit = run.inputs.limit or int(run.inputs.parameters.get("endpoint_limit") or 0)
        attempts = 0
        while True:
            try:
                prepared_launch = self.services.run_operator(
                    run.store,
                    run.run_id,
                    "0",
                    f"{run.prepared.scenario_type} preparation",
                    lambda: run.scenario.prepare_launch(
                        run.inputs.spec,
                        context=self.services.scenario_context(
                            self.runtime,
                            run.run_id,
                            run.inputs.context,
                            run.store,
                            "0",
                        ),
                        target_host=run.prepared.target_host,
                        invocation_scope=scope,
                        scope_is_a_file=run.inputs.scope_is_file,
                        limit=limit,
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
                waiting = self._resolve_scenario_gate(run, connection, gate_request)
                if waiting is not None:
                    return waiting
                attempts += 1
                if attempts > len(run.scenario.gates()):
                    self.services.release_failed_bootstrap(run.store, run.run_id, connection, "repeated gate refusal")
                    raise self.services.refused(
                        "scenario Phase 0 repeatedly requested already-settled gates"
                    ) from gate_request
            except BaseException as refusal:
                self.services.release_failed_bootstrap(
                    run.store, run.run_id, connection, "scenario preparation failure"
                )
                detail = refusal.code if isinstance(refusal, SystemExit) else refusal
                self.services.event(
                    run.store,
                    run.run_id,
                    "bootstrap-failed",
                    f"Phase 0 preparation failed: {detail}",
                    level="ERROR",
                )
                raise self.services.refused(f"scenario Phase 0 preparation failed: {detail}") from refusal

    def _resolve_scenario_gate(self, run, connection, gate_request):
        try:
            gate, answer = gates_mod.resolve(
                self.runtime.layout.runs_dir,
                run.run_id,
                gate_request,
                mode=run.inputs.mode,
                load_spec=self.runtime.load_spec,
            )
        except gates_mod.GateUnanswerable as unanswered:
            self.services.release_failed_bootstrap(run.store, run.run_id, connection, "gate wait")
            self.services.event(
                run.store,
                run.run_id,
                "gate-waiting",
                f"Phase 0 waits for {gate_request.gate_name}: {gate_request.detail}",
                level="WARN",
            )
            return self.services.wait(
                run.run_id,
                run.inputs.target,
                gate_request.gate_name,
                str(unanswered),
                preparation=run.prepared.model_dump(by_alias=True, exclude_unset=True),
            )
        try:
            if gate.takes_value:
                gates_mod.record_answer(
                    self.runtime.layout.runs_dir,
                    run.run_id,
                    gate.name,
                    answer=answer,
                    source="registered",
                    detail=gate_request.detail,
                )
            else:
                gates_mod.record_degradation(
                    self.runtime.layout.runs_dir,
                    run.run_id,
                    gate,
                    answer=answer,
                    detail=gate_request.detail,
                    event=lambda operation, message: self.services.event(
                        run.store, run.run_id, operation, message, level="WARN"
                    ),
                )
        except BaseException as refusal:
            self.services.release_failed_bootstrap(run.store, run.run_id, connection, "gate outcome write failure")
            self.services.event(
                run.store,
                run.run_id,
                "bootstrap-failed",
                f"Phase 0 could not persist gate {gate_request.gate_name}: {refusal}",
                level="ERROR",
            )
            raise self.services.refused(f"scenario Phase 0 gate outcome could not be persisted: {refusal}") from refusal
        return None

    def _seal_ready(self, run, connection, prepared_launch):
        try:
            run.launch = run.launch.model_copy(
                update={
                    "prepared": run.prepared,
                    "connection": connection,
                    "hosts": list(prepared_launch.hosts),
                    "scoped_assets_path": prepared_launch.scoped_assets_path,
                    "engagement_assets": list(prepared_launch.engagement_assets),
                    "phase_0_prepared": True,
                    "phase_0_prepared_at": kernel_mod.now_iso(),
                    "scenario_inputs": run.scenario_inputs,
                    "invocation": run.inputs.invocation,
                    "note": run.inputs.note,
                }
            )
            self._write_launch(run.run_id, run.launch)
            launch_authority_mod.seal(
                self.runtime.layout.runs_dir,
                run.run_id,
                run.launch.model_dump(by_alias=True, exclude_unset=True),
                database_path=self.runtime.layout.database_path,
            )
            self.services.event(
                run.store,
                run.run_id,
                "bootstrap-ready",
                f"Phase 0 deterministic preparation complete: {len(prepared_launch.hosts)} "
                "scoped host(s); research may now be dispatched",
            )
            return self.services.outcome(
                kind="READY",
                run_id=run.run_id,
                target=run.inputs.target,
                preparation=run.prepared.model_dump(by_alias=True, exclude_unset=True),
            )
        except BaseException:
            self.services.release_failed_bootstrap(run.store, run.run_id, connection, "launch finalisation failure")
            raise


def bootstrap(runtime, request, *, services):
    """Resolve and persist Phase 0 mechanics or return the outstanding gate."""
    return BootstrapCoordinator(runtime, request, services).bootstrap()
