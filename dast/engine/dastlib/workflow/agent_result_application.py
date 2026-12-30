"""Transactional orchestration for applying one held agent result."""

from __future__ import annotations

import copy
import dataclasses
import logging
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import Any

from dastlib.domain import agent_execution_models, workflow_models
from dastlib.domain.agent_execution_models import AgentOutcome
from dastlib.domain.workflow_models import (
    HELD_JOB_STATUSES,
    AgentContractName,
    EventLevel,
    JobFailure,
    JobSettlement,
    JobStatus,
    WorkflowOperation,
)
from dastlib.registry.targets import load_target_spec
from dastlib.run import (
    repair_staging as repair_staging_mod,
    session_sandbox as session_sandbox_mod,
    teardown as teardown_mod,
)
from dastlib.run.check_growth import GrowthStore
from dastlib.workflow import (
    run_operations,
    store as workflow_store_mod,
)
from dastlib.workflow.agent_result_models import (
    AgentResultInvalid,
    HeldAgentDecision,
    ResultApplicationContext,
)
from dastlib.workflow.agent_result_publication import prepared_close

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AgentResultApplicationServices:
    project_redactor: Callable[[str, str], Any]
    normalize_runbook: Callable[[Any, str], tuple[Any, tuple[str, ...]]]
    normalize_withheld: Callable[..., tuple[Any, tuple[str, ...]]]
    validate_result: Callable[[HeldAgentDecision, Any], Any]
    read_job: Callable[[Any, str, str], Any]
    prepare_tool_growth: Callable[[Any, HeldAgentDecision, Any, Any], Any]
    close_tool_estate: Callable[[Any, HeldAgentDecision], Any]
    prepare_scope_and_jobs: Callable[[Any, Any, str, Any, Any], Any]
    apply_scope_and_jobs: Callable[[Any, str, Any], None]
    store_json: Callable[[str, Any, Callable[[str], str]], None]


class AgentResultApplication:
    """Validate, publish, and finally settle an exact held claim."""

    def __init__(self, layout, services: AgentResultApplicationServices, *, replayed=False):
        self.layout = layout
        self.services = services
        self.replayed = replayed

    def apply(self, decision, raw_result):
        decision = HeldAgentDecision.model_validate(decision)
        try:
            return self._apply(decision, raw_result)
        except AgentResultInvalid as refusal:
            self._announce_refusal(decision, refusal)
            raise

    def _announce_refusal(self, decision, refusal):
        """Tell the run's log why an answer went back; a log that cannot be written changes nothing for the job."""
        try:
            redactor = self.services.project_redactor(self.layout.project_root, self.layout.database_path)
            self._application_store(redactor).record_event(
                decision.run_id,
                WorkflowOperation.AGENT_RESULT_REFUSED,
                f"answer of {decision.job_id} (attempt {decision.attempt}) was refused: {refusal}",
                level=EventLevel.WARN,
                phase=decision.work_order.phase,
            )
        except (OSError, ValueError, LookupError):
            logger.exception("run %s: the refusal of %s was not recorded", decision.run_id, decision.job_id)

    def _apply(self, decision, raw_result):
        result, ignored_runbook_fields, withheld_fields, draft_fault = self._validated_result(decision, raw_result)
        redactor = self.services.project_redactor(self.layout.project_root, self.layout.database_path)
        store = self._application_store(redactor)
        job = self.services.read_job(store, result.run_id, result.job_id)
        self._announce_normalized_fields(store, job, result, withheld_fields)
        self._require_held_claim(decision, result, job)
        if result.outcome == AgentOutcome.WAITING:
            try:
                store.wait_for_operation(result.run_id, result.job_id, decision.claim_token,
                                         attempt=result.attempt, request=result.operation)
            except workflow_store_mod.JobInvalid as error:
                # The request is the agent's own answer, so refusing it is refusing the answer.
                raise AgentResultInvalid(str(error)) from error
            return JobStatus.WAITING

        prepared_tool_growth = self.services.prepare_tool_growth(self.layout, decision, job, result)
        closing_the_run = job.agent_contract == AgentContractName.CLOSE
        tool_estate = self.services.close_tool_estate(self.layout, decision) if closing_the_run else ()
        with store.held_claim(result.run_id, result.job_id, decision.claim_token, attempt=result.attempt) as held:
            self._require_held_claim(decision, result, held)
            context = ResultApplicationContext(
                self.layout,
                decision,
                store,
                held,
                redactor,
                ignored_runbook_fields,
                draft_fault,
            )
            if result.outcome == AgentOutcome.FAILED:
                return self._apply_failed(context, result, prepared_tool_growth, tool_estate)
            try:
                return self._apply_completed(context, result, prepared_tool_growth, tool_estate)
            except (OSError, ValueError, workflow_store_mod.JobConflict, workflow_store_mod.JobInvalid) as error:
                if context.store.accepted_agent_result(context.run_id, context.job_id) is None:
                    raise
                return context.store.defer_agent_publication(
                    context.run_id, context.job_id, error=str(error)
                )

    def _validated_result(self, decision, raw_result):
        normalized, ignored_runbook_fields = self.services.normalize_runbook(raw_result, decision.agent_contract)
        normalized, withheld_fields = self.services.normalize_withheld(
            normalized, decision.agent_contract, accepted=self.replayed)
        draft_fault = ""
        if not self.replayed:  # an accepted result already holds them as they were when it was accepted
            normalized, draft_fault = self._with_host_fields(decision, normalized)
        result = self.services.validate_result(decision, normalized)
        return result, ignored_runbook_fields, withheld_fields, draft_fault

    def _with_host_fields(self, decision, raw):
        """`raw` with what the host knows better than the session, and why a drafted body is not among it, or "".

        The contract names the fields the job's packet settles, and the host reads the text a session wrote from
        its draft.
        """
        from dastlib.workflow.agent_contracts import contract_for

        contract = contract_for(decision.agent_contract)
        if not isinstance(raw, dict) or not isinstance(raw.get("payload"), dict):
            return raw, ""
        if raw.get("outcome") != AgentOutcome.COMPLETED:
            return raw, ""
        filled, fault = copy.deepcopy(raw), ""
        if contract.stated_payload is not None:
            payload = filled["payload"]
            packet = agent_execution_models.AgentExecutionInput.model_validate_json(decision.agent_input)
            for name, value in contract.host_payload(packet).items():
                merges = isinstance(value, dict) and isinstance(payload.get(name), dict)
                payload[name] = {**payload[name], **value} if merges else value
        if not contract.writes_draft:
            return filled, ""
        try:
            filled["payload"]["content"] = GrowthStore(self.layout.runs_dir, decision.run_id).drafted(
                decision.job_id, decision.work_order.skill)
        except ValueError as error:
            filled["payload"]["content"], fault = "", str(error)
        return filled, fault

    def _application_store(self, redactor):
        return run_operations.workflow_store(
            self.layout, load_spec=partial(load_target_spec, self.layout.target_specs_dir), redactor=redactor,
        )

    @staticmethod
    def _announce_normalized_fields(store, job, result, withheld_fields):
        if withheld_fields:
            store.record_event(
                result.run_id,
                WorkflowOperation.AGENT_RESULT_NORMALIZED,
                "dropped fields this contract does not accept: " + ", ".join(withheld_fields),
                level=EventLevel.WARN,
                phase=job.phase,
            )

    @staticmethod
    def _require_held_claim(decision, result, job):
        if job.status == JobStatus.WAITING and result.outcome != AgentOutcome.WAITING:
            raise AgentResultInvalid("a live operation must settle before its job can publish a final result")
        if (
            job.status not in HELD_JOB_STATUSES
            or not decision.claim_token
            or job.claim_token != decision.claim_token
            or job.attempt != result.attempt
        ):
            raise AgentResultInvalid("held job attempt or claim changed before result application")
        if (
            job.agent_contract != decision.agent_contract
            or job.agent_execution_version != workflow_models.AGENT_EXECUTION_VERSION
        ):
            raise AgentResultInvalid("execution_contract_mismatch")

    def _store_prepared_tool_growth(self, prepared, redactor):
        if prepared is not None:
            self.services.store_json(
                prepared.path,
                prepared.artifact.model_dump(mode="json"),
                redactor,
            )

    def _apply_failed(self, context, result, prepared_tool_growth, tool_estate):
        if context.job.agent_contract == AgentContractName.CLOSE:
            return self._apply_failed_close(context, result, prepared_tool_growth, tool_estate)
        if context.job.agent_contract == AgentContractName.REPAIR:
            return self._apply_failed_repair(context, result, prepared_tool_growth)
        return self._apply_failed_result(context, result, prepared_tool_growth)

    def _apply_failed_close(self, context, result, prepared_tool_growth, tool_estate):
        cleanup = teardown_mod.store_close_result(context, prepared_close(context, result.payload))
        self._store_prepared_tool_growth(prepared_tool_growth, context.redactor)
        blockers = [
            row.detail or f"{row.resource}: {row.outcome}"
            for row in cleanup.resources
            if row.outcome and row.outcome.may_remain
        ]
        terminal_tool_gap = bool(prepared_tool_growth and prepared_tool_growth.repeated_missing)
        context.store.fail(
            context.run_id,
            context.job_id,
            context.job.claim_token,
            JobFailure(
                outcome=AgentOutcome.FAILED,
                detail=context.redactor(result.detail),
                outputs=list(context.job.required_outputs),
                blockers=blockers,
                tool_growth=list(tool_estate),
            ),
            cause=self._failure_cause(result, tool_gap=terminal_tool_gap),
        )
        return JobStatus.FAILED

    def _apply_failed_result(self, context, result, prepared_tool_growth):
        from dastlib.workflow.agent_contracts import contract_for

        partial_domain_published = False
        contract = contract_for(context.job.agent_contract)
        if contract.applicator.prepare_failed is not None and not isinstance(
            result.payload, agent_execution_models.EmptyPayload
        ):
            prepared_contract = contract.applicator.prepare_failed(context, result.payload, ())
            contract.applicator.apply(context, result.payload, prepared_contract)
            partial_domain_published = True
        failed = JobFailure(
            outcome=AgentOutcome.FAILED,
            detail=context.redactor(result.detail),
            host_packages=list(result.host_packages) or None,
            partial_domain_published=partial_domain_published,
        )
        return self._fail(context, result, failed, prepared_tool_growth)

    def _apply_failed_repair(self, context, result, prepared_tool_growth):
        repair_result = result.payload.repair_result
        if isinstance(repair_result, agent_execution_models.EmptyPayload):
            failed = JobFailure(
                outcome=AgentOutcome.FAILED,
                detail=context.redactor(result.detail),
                host_tool_unavailable=True,
            )
            return self._fail(context, result, failed, prepared_tool_growth, tool_gap=True)
        try:
            _success_path, error_path = repair_staging_mod.submission_paths(
                context.layout.runs_dir,
                context.run_id,
                context.job_id,
                context.job.session_attempts.start,
            )
        except session_sandbox_mod.SandboxUnavailable as error:
            raise AgentResultInvalid(str(error)) from error
        self.services.store_json(error_path, repair_result.model_dump(mode="json"), context.redactor)
        failed = JobFailure(repair_terminal_issue=repair_result.repair_terminal_issue)
        return self._fail(context, result, failed, prepared_tool_growth)

    def _fail(self, context, result, failed, prepared_tool_growth, *, tool_gap=False):
        self._store_prepared_tool_growth(prepared_tool_growth, context.redactor)
        terminal_tool_gap = bool(
            prepared_tool_growth and prepared_tool_growth.repeated_missing and not result.host_packages
        )
        context.store.fail(
            context.run_id,
            context.job_id,
            context.job.claim_token,
            failed,
            cause=self._failure_cause(result, tool_gap=tool_gap or terminal_tool_gap),
        )
        return JobStatus.FAILED

    def _apply_completed(self, context, result, prepared_tool_growth, tool_estate):
        from dastlib.workflow.agent_contracts import contract_for

        payload = result.payload
        contract = contract_for(context.job.agent_contract)
        common = self.services.prepare_scope_and_jobs(
            context.store,
            context.layout,
            context.run_id,
            context.job,
            result,
        )
        additional_scope = tuple(row.asset for row in common.relations)
        prepared_contract = contract.applicator.prepare(context, payload, additional_scope)
        # A replayed result is the record itself, so there is nothing to retain and nothing it could conflict with.
        if context.job.agent_contract != AgentContractName.REPAIR and not self.replayed:
            context.store.begin_agent_publication(
                context.run_id, context.job_id, context.job.claim_token,
                result=result.publication_payload(), input_digest=context.decision.input_digest,
            )
        applied = contract.applicator.apply(context, payload, prepared_contract)
        if applied.status == JobStatus.PUBLICATION_PENDING:
            return applied.status

        common = dataclasses.replace(
            common,
            jobs=(*common.jobs, *getattr(prepared_contract, "jobs", ())),
            rejected=(*common.rejected, *getattr(prepared_contract, "rejected", ())),
        )
        self.services.apply_scope_and_jobs(context.store, context.run_id, common)
        self._store_prepared_tool_growth(prepared_tool_growth, context.redactor)
        settlement = JobSettlement(
            outcome=AgentOutcome.COMPLETED,
            detail=context.redactor(result.detail),
            validation_requirements=[row.model_dump(mode="json") for row in result.validation_requirements],
            outputs=list(context.job.required_outputs),
            domain_refs=list(context.job.required_outputs),
            **({"tool_growth": list(tool_estate)} if tool_estate else {}),
        ).model_copy(update={name: getattr(applied.settlement, name) for name in applied.settlement.model_fields_set})
        context.store.complete(
            context.run_id,
            context.job_id,
            context.job.claim_token,
            settlement,
        )
        return JobStatus.COMPLETED

    @staticmethod
    def _failure_cause(result, *, tool_gap):
        """How a failed agent result ended. A tool the host already failed to supply is a terminal gap in
        the execution rather than in the work; asking the host for a package is what a repeat would change."""
        return workflow_models.FailureCause(
            futile=not result.host_packages,
            terminal=tool_gap,
            execution=workflow_models.ExecutionFailure() if tool_gap else None,
            answered=True,
        )
