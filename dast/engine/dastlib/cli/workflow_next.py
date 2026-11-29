"""CLI application service for advancing one workflow dispatch."""

from __future__ import annotations

import dataclasses
import json
import os
from collections.abc import Callable

from dastlib import dispatch as dispatch_mod, kernel as kernel_mod, run_folder, secret_scrub as secret_scrub_mod
from dastlib.domain.workflow_models import AgentContractName
from dastlib.registry import targets as targets_mod
from dastlib.run import repair as repair_mod
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow import (
    agent_input as agent_input_mod,
    engine as workflow_engine_mod,
    launch_authority as launch_authority_mod,
    store as workflow_store_mod,
)
from dastlib.workflow.engine_models import DecisionKind


@dataclasses.dataclass(frozen=True, slots=True)
class WorkflowNextServices:
    """Registry-owned seams used by the workflow-next application service."""

    require_driver_authority: Callable
    workflow_store: Callable
    stage_callables: Callable
    record_dispatch_refusal: Callable
    workflow_refusal: Callable
    record_dead_job: Callable
    record_decision: Callable
    refusal_types: tuple[type[BaseException], ...]


@dataclasses.dataclass(frozen=True, slots=True)
class PreparedDispatch:
    """An engine decision with the immutable launch context that constrains it."""

    decision: object
    spec: object
    scenario: object


def run_workflow_next(args, runtime, *, services):
    """Advance the run and print the single action its caller must take."""
    return WorkflowNext(args, runtime, services).run()


class WorkflowNext:
    def __init__(self, args, runtime, services):
        self.args = args
        self.runtime = runtime
        self.services = services
        self.store = None

    def run(self):
        self.services.require_driver_authority(self.args, self.runtime)
        self.store = self.services.workflow_store(self.runtime, writes=True)
        try:
            prepared = self._advance()
        except self.services.refusal_types as error:
            self.services.record_dispatch_refusal(self.store, self.args.run_id, error)
            return self.services.workflow_refusal("workflow-next", self.args.run_id, error)

        decision = prepared.decision.model_copy(
            update={"session_read_boundary": (
                *prepared.scenario.read_boundary(self.runtime.layout), self.runtime.layout.preparation_dir,
            )}
        )
        if decision.kind == DecisionKind.RUN_AGENT:
            decision, refused = self._prepare_agent(decision, prepared)
            if refused is not None:
                return refused
        self.services.record_decision(self.store, self.args.run_id, decision)
        self._print(decision)
        return None

    def _advance(self):
        self.store.status(self.args.run_id)
        launch = launch_authority_mod.validate(
            self.runtime.layout.runs_dir,
            self.args.run_id,
            database_path=self.runtime.layout.database_path,
        )
        target_name = str(launch.get("target") or "")
        self._validate_target_and_mode(launch, target_name)
        if getattr(self.args, "recover_operations", False):
            self.store.recover_operations(self.args.run_id)
        spec_payload = kernel_mod.json_file_or_default(
            run_folder.workflow_launch_spec_file(self.runtime.layout.runs_dir, self.args.run_id),
            None,
        )
        if not isinstance(spec_payload, dict) or not spec_payload:
            raise workflow_store_mod.WorkflowRunInvalid(
                f"run {self.args.run_id!r} has no immutable workflow target spec"
            )
        spec = targets_mod.TargetSpec.from_mapping(spec_payload)
        bundle = launch_authority_mod.bundle_for_run(
            self.runtime.layout.runs_dir, self.args.run_id, database_path=self.runtime.layout.database_path,
        )
        if bundle is not None:
            bundle.verify()
        spec = dataclasses.replace(
            spec, bundle=bundle,
            directory=bundle.directory if bundle else os.path.join(self.runtime.layout.target_specs_dir, target_name),
        )
        scenario = self._scenario(spec_payload)
        callables, facts = self.services.stage_callables(
            self.runtime,
            self.args.run_id,
            target_name,
            spec=spec,
        )

        def load_run_spec(name):
            return spec if name == target_name else None

        decision = workflow_engine_mod.advance(
            self.store,
            self.args.run_id,
            callables=callables,
            facts=facts,
            mode=self.args.mode,
            load_spec=load_run_spec,
            closing=self.args.closing,
            operations_only=getattr(self.args, "operations_only", False),
        )
        return PreparedDispatch(decision=decision, spec=spec, scenario=scenario)

    def _validate_target_and_mode(self, launch, target_name):
        if self.args.target and self.args.target != target_name:
            raise workflow_store_mod.JobInvalid(
                f"workflow-next target {self.args.target!r} differs from run target {target_name!r}"
            )
        admitted_mode = str(launch.get("mode") or "")
        if not admitted_mode:
            raise workflow_store_mod.WorkflowRunInvalid(
                f"run {self.args.run_id!r} has no immutable workflow launch mode"
            )
        if self.args.mode != admitted_mode:
            raise workflow_store_mod.WorkflowRunInvalid(
                f"workflow-next mode {self.args.mode!r} differs from immutable launch mode {admitted_mode!r}"
            )

    def _scenario(self, spec_payload):
        try:
            scenario = scenarios_registry_mod.resolve(scenarios_registry_mod.scenario_type_for(spec_payload))
        except scenarios_registry_mod.UnknownScenario as refusal:
            raise workflow_store_mod.WorkflowRunInvalid(str(refusal)) from refusal
        mode_dispatch = dispatch_mod.mode_for_scenario(scenario, self.args.mode)
        if not mode_dispatch.supported:
            raise workflow_store_mod.WorkflowRunInvalid(
                f"{scenario.scenario_type} does not support {self.args.mode}: {mode_dispatch.blocked_by}"
            )
        return scenario

    def _prepare_agent(self, decision, prepared):
        claimed = next(
            (job for job in self.store.ledger(self.args.run_id).jobs if job.job_id == decision.job_id),
            None,
        )
        try:
            if claimed is None:
                raise agent_input_mod.AgentInputBuildError(
                    f"claimed job {decision.job_id!r} is absent from its workflow ledger"
                )
            invocation = agent_input_mod.build_agent_invocation(
                decision=decision,
                job=claimed,
                target_spec=prepared.spec,
                runs_dir=self.runtime.layout.runs_dir,
                project_root=self.runtime.layout.project_root,
                instance_root=self.runtime.layout.instance_root,
                reports_dir=self.runtime.layout.reports_dir,
                scenario=prepared.scenario,
                session_read_boundary=decision.session_read_boundary,
                redactor=secret_scrub_mod.project_redactor(
                    self.runtime.layout.project_root,
                    self.runtime.layout.database_path,
                ),
            )
        except agent_input_mod.AgentInputBuildError as error:
            return self._settle_unbuildable_agent(decision, claimed, error)
        return (
            decision.model_copy(
                update={
                    "agent_input": invocation.agent_input,
                    "agent_profile": invocation.agent_profile,
                    "result_schema": invocation.result_schema,
                }
            ),
            None,
        )

    def _settle_unbuildable_agent(self, decision, claimed, error):
        settled_this_job = False
        if claimed is not None:
            try:
                if claimed.agent_contract == AgentContractName.REPAIR:
                    self._settle_unbuildable_repair(decision, error)
                else:
                    self.store.fail(
                        self.args.run_id,
                        decision.job_id,
                        decision.claim_token,
                        {
                            "outcome": "failed",
                            "detail": f"agent input build failed: {error}",
                        },
                        retryable=False,
                    )
                    settled_this_job = True
            except (workflow_store_mod.JobConflict, workflow_store_mod.JobNotFound):
                pass
        if not settled_this_job:
            self.services.record_dispatch_refusal(self.store, self.args.run_id, error)
            return decision, self.services.workflow_refusal("workflow-next", self.args.run_id, error)
        self.services.record_dead_job(self.store, self.args.run_id, decision.job_id, error)
        return (
            workflow_engine_mod.unbuildable_job_decision(self.args.run_id, decision.job_id, decision.phase, str(error)),
            None,
        )

    def _settle_unbuildable_repair(self, decision, error):
        issue = {
            "repair_terminal_issue": {
                "classification": "engine_defect",
                "impact": "source",
                "error": f"repair input build failed: {error}",
                "action": ("Restore one unambiguous authoritative repair source before running a replacement repair"),
                "authority_boundary": ("The repair model may not guess or rebuild an authoritative source."),
            }
        }
        self.store.fail(
            self.args.run_id,
            decision.job_id,
            decision.claim_token,
            issue,
            retryable=False,
        )
        repair_mod.record_terminal_diagnosis(self.store, self.args.run_id, decision.job_id, decision.attempt)

    def _print(self, decision):
        payload = decision.wire_dump()
        if self.args.json:
            print(json.dumps(payload, sort_keys=True))
            return
        print(
            f"{self.args.run_id}: {decision.kind}" + (f" — {'; '.join(decision.reasons)}" if decision.reasons else "")
        )
