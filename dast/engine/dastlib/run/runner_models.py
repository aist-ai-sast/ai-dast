"""Typed protocol records exchanged by the host runner and workflow engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationInfo, model_validator

from dastlib.domain.agent_execution_models import AgentExecutionInput
from dastlib.domain.workflow_models import REPAIR_SCOPE, JobExecutor, JobStatus, WorkflowJob
from dastlib.workflow import agent_contracts as agent_contracts_mod, agent_result as agent_result_mod
from dastlib.workflow.agent_input_models import RepairContext


class RunnerProtocolModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")


class RecoveredJobClaim(RunnerProtocolModel):
    run_id: str = ""
    job_id: str = ""
    attempt: int = 0
    claim_token: str = ""
    agent_contract: str = ""
    phase: str = ""
    work_order: WorkflowJob

    @model_validator(mode="before")
    @classmethod
    def _work_order_is_the_recovered_job(cls, value):
        if isinstance(value, dict) and "work_order" not in value:
            return {**value, "work_order": value}
        return value

    @model_validator(mode="after")
    def _matches_registered_session(self, info: ValidationInfo):
        expected = (info.context or {}).get("expected")
        if expected:
            expected_run_id, expected_job_id, expected_attempt = expected
            actual = (self.run_id or expected_run_id, self.job_id, self.attempt)
            if actual != expected:
                raise ValueError("recovered job identity differs from the registered session")
            if not self.run_id:
                object.__setattr__(self, "run_id", expected_run_id)
        if not self.claim_token:
            raise ValueError("recovered running job has no held claim token")
        return self

    @classmethod
    def from_job(cls, run_id: str, job) -> RecoveredJobClaim:
        if job.status != JobStatus.RUNNING or job.executor != JobExecutor.AGENT:
            raise ValueError("recovered job is not a running agent claim")
        return cls(
            run_id=run_id,
            job_id=job.job_id,
            attempt=job.attempt,
            claim_token=job.claim_token,
            agent_contract=job.agent_contract,
            phase=job.phase,
            work_order=job.model_copy(deep=True),
        )


@dataclass(frozen=True)
class SessionOutcome:
    """The single terminal response produced by a one-shot job session."""

    exit_status: int
    structured_output: dict | None
    detail: str = ""
    process_started: bool = True
    #: The session's last word was a wait that ended unanswered; set from `OneShotStream.wait_unanswered`.
    wait_unanswered: bool = False

    #: The session stated a cause and never spoke the protocol; set from `OneShotStream.launch_refused`.
    launch_refused: bool = False

    #: The job's owner stopped the session at work; set from `OneShotStream.interrupted`.
    interrupted: bool = False

    #: The session ended before the model took a turn, as one does whose conversation cannot be resumed.
    took_no_turn: bool = False

    @property
    def repeat_is_futile(self) -> bool:
        """Whether another attempt would reproduce this outcome, for `RetryPolicy`'s bound.

        One expression, so the settling site asks rather than re-assembles: a caller that ORs the
        causes itself becomes a second place the rule lives, and the two drift as causes are added.

        An interruption is told from a refusal by what the session said, not by how it exited:
        `WorkflowJob.futile_attempts` keeps an interruption out of the same-way bound, and a killed session
        leaves both channels empty whatever status its sandbox reports.
        """
        return self.launch_refused


class PreparedJobDecision(RunnerProtocolModel):
    run_id: str
    job_id: str
    attempt: int
    session_attempt: int = 0
    claim_token: str
    phase: str = ""
    stage: str = ""
    agent_contract: str
    agent_profile: str
    agent_input: str
    result_schema: dict[str, Any]
    session_read_boundary: tuple[str, ...] = ()
    work_order: WorkflowJob

    @property
    def boundary_declared(self) -> bool:
        return "session_read_boundary" in self.model_fields_set

    @property
    def opening_attempt(self) -> int:
        """The attempt whose handout opened the session this one continues, or this attempt itself."""
        return self.session_attempt or self.attempt

    @property
    def watches_stop(self) -> bool:
        return agent_contracts_mod.contract_for(self.agent_contract).watches_stop

    @property
    def starts_services(self) -> bool:
        return agent_contracts_mod.contract_for(self.agent_contract).starts_services(self.work_order.launch_mode)

    @property
    def result_repair(self) -> str:
        return agent_contracts_mod.contract_for(self.agent_contract).result_repair

    @model_validator(mode="after")
    def _valid_prepared_claim(self, info: ValidationInfo):
        expected_run_id = (info.context or {}).get("expected_run_id")
        if expected_run_id and self.run_id != expected_run_id:
            raise ValueError("prepared job decision names a different run")
        if not self.job_id or self.attempt < 1 or not self.claim_token:
            raise ValueError("prepared job decision needs job, positive attempt and held claim")
        if not self.agent_contract or not self.agent_profile:
            raise ValueError("prepared job decision needs an explicit contract and named profile")
        if not self.agent_input or not self.result_schema:
            raise ValueError("prepared job decision needs its inline input and result schema")
        contract = agent_contracts_mod.contract_for(self.agent_contract)
        if contract.profile != self.agent_profile:
            raise ValueError("prepared job profile does not match its closed agent contract")
        return self

    @property
    def is_repair(self) -> bool:
        return self.work_order.repair_scope == REPAIR_SCOPE

    def reports_to_repair(self) -> dict[str, dict]:
        """The finding reports a repair starts from, by the file name it edits each one under; none for other jobs."""
        if not self.is_repair:
            return {}
        packet = AgentExecutionInput.model_validate_json(self.agent_input)
        source = RepairContext.handed(packet, "authoritative_source")
        if source is None:
            raise ValueError("the repair's packet carries no authoritative source")
        return source.reports()

    def result_decision(self):
        return agent_result_mod.HeldAgentDecision(
            run_id=self.run_id,
            job_id=self.job_id,
            attempt=self.attempt,
            claim_token=self.claim_token,
            agent_contract=self.agent_contract,
            agent_input=self.agent_input,
            work_order=self.work_order,
        )


class RepairFinalizationDecision(RunnerProtocolModel):
    job_id: str
    attempt: int
    phase: str = ""
    stage: str = ""

    @model_validator(mode="after")
    def _valid_identity(self):
        if not self.job_id or self.attempt < 1:
            raise ValueError("repair finalization needs a job and positive attempt")
        return self
