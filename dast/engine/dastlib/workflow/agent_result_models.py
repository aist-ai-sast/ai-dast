"""Typed values shared by agent-result validation and publication."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ConfigDict

from dastlib.domain import (
    agent_execution_models,
    artifact_models,
    check_result_models,
    verify_artifact_models,
)
from dastlib.domain.workflow_models import JobSettlement, JobStatus, RejectedProposal, ScopeRelation, WorkflowJob
from dastlib.run import check_backlog as check_backlog_mod


class AgentResultInvalid(ValueError):
    """A terminal model result cannot be applied to its held claim."""


class AgentResultRejected(AgentResultInvalid):
    """A deterministic, pre-write rejection of an agent-authored result."""


class HeldAgentDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore")

    run_id: str
    job_id: str
    attempt: int
    claim_token: str
    agent_contract: str
    agent_input: str
    work_order: WorkflowJob

    @property
    def input_digest(self):
        """Bind publication to the exact retained handout, including legacy packets."""
        return hashlib.sha256(self.agent_input.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PreparedCommonPublications:
    relations: tuple[ScopeRelation, ...] = ()
    jobs: tuple[WorkflowJob, ...] = ()
    rejected: tuple[RejectedProposal, ...] = ()


@dataclass(frozen=True)
class PreparedDiscovery:
    artifact: artifact_models.DiscoveryArtifact
    jobs: tuple[WorkflowJob, ...]
    backlog: tuple[check_backlog_mod.BacklogRow, ...] = ()
    dropped_fields: tuple[str, ...] = ()
    rejected: tuple[RejectedProposal, ...] = ()


@dataclass(frozen=True)
class PreparedVerification:
    artifact_path: str
    artifact: verify_artifact_models.VerificationArtifact
    updated_verdict: check_result_models.RecordedCheckResult
    expected_revision: int
    source_verdict_id: str


@dataclass(frozen=True)
class PreparedToolGrowth:
    artifact: agent_execution_models.AgentToolGrowthArtifact
    path: str
    repeated_missing: bool = False


@dataclass(frozen=True)
class PreparedToolHistory:
    rows: tuple[Any, ...]
    by_identity: Mapping[tuple[str, str], Any]


@dataclass(frozen=True)
class ResultApplicationContext:
    layout: Any
    decision: HeldAgentDecision
    store: Any
    job: WorkflowJob
    redactor: Callable[[str], str]
    ignored_runbook_fields: tuple[str, ...] = ()

    @property
    def run_id(self):
        return self.decision.run_id

    @property
    def job_id(self):
        return self.decision.job_id


@dataclass(frozen=True)
class AppliedContractResult:
    """What a contract's applicator settled: the job's status, and the settlement fields only it states,
    which the application adds to the fields every completed agent job records."""

    status: JobStatus = JobStatus.COMPLETED
    settlement: JobSettlement = field(default_factory=JobSettlement)


@dataclass(frozen=True)
class AgentResultApplicator:
    """Success strategy selected by the agent-contract registry."""

    prepare: Callable[[ResultApplicationContext, Any, tuple[str, ...]], Any]
    apply: Callable[[ResultApplicationContext, Any, Any], AppliedContractResult]
    prepare_failed: Callable[[ResultApplicationContext, Any, tuple[str, ...]], Any] | None = None


@dataclass(frozen=True)
class PreparedRunbookPublication:
    payload: Mapping[str, Any]
    ignored_fields: tuple[str, ...] = ()
