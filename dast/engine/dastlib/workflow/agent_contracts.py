"""The sole registry joining each agent input, transport result and owner applicator."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from dastlib.domain import agent_execution_models as execution_models
from dastlib.domain.answer_schema import closed_json_schema
from dastlib.domain.authorship import withheld_fields
from dastlib.domain.finding_models import FINDING_BY_KIND, ReportKind
from dastlib.domain.operation_models import SessionWait
from dastlib.domain.workflow_models import AgentContractName, LaunchMode
from dastlib.scan_launch import CANDIDATE_REPAIR, DRAFT_REPAIR, RESULT_REPAIR
from dastlib.workflow import (
    agent_input_models as input_models,
    agent_input_projection as input_projection_mod,
    agent_result_publication as result_publication_mod,
)
from dastlib.workflow.agent_result_models import AgentResultApplicator


@dataclass(frozen=True)
class AgentContract:
    """Which owner artifacts one contract's packet is built from, and what its result may carry."""

    profile: str
    projector: Callable
    context_model: type[input_models.AgentContextModel]
    result_model: type | None
    applicator: AgentResultApplicator
    mandatory: tuple[str, ...]
    optional: tuple[str, ...] = ()
    resolved_fields: tuple[str, ...] = ()
    methodology_required: bool = False

    #: Whether this contract's methodology reaches its session as a skill invocation rather than as text
    #: inlined in the packet. Invoked, the runtime substitutes the skill's declared arguments, and a
    #: value the run cannot supply refuses the job instead of expanding to an empty string.
    methodology_invoked: bool = False

    allow_new_jobs: bool = False
    allow_scope_relations: bool = False
    allow_host_packages: bool = True
    allow_operation: bool = True
    #: Closing continues after research stops so it can release the run's owned resources.
    watches_stop: bool = True

    #: Whether a job under this contract prepares what the run needs until its teardown; see `starts_services`.
    prepares_services: bool = False

    #: Whether a job under this contract gets its own out-of-band callback channel registered before its
    #: packet is projected. Declared here rather than performed by the projector, which reads prepared
    #: artifacts and must stay free of side effects; `build_agent_invocation` does the registering.
    needs_callback_channel: bool = False

    #: Whether a job under this contract works on the text of the check it names. The same caller then opens
    #: the job's draft of it, for the same reason, and hands the projector the file.
    needs_draft: bool = False

    #: Whether that draft is the answer: the host reads the payload's `content` from it, and the session is not
    #: offered the field.
    writes_draft: bool = False

    #: The payload fields the host states from the job's prepared context, or None. They fill the answer before it
    #: is validated.
    stated_payload: Callable[[execution_models.AgentExecutionInput], Mapping[str, Any]] | None = None

    #: The answer's class by the `kind` the host states in its payload, where the packet decides it. Such a contract
    #: names no `result_model`.
    result_kinds: Mapping[str, type] = field(default_factory=dict)

    #: Payload fields this contract does not accept, read from the marks its result model's fields carry
    #: (`authorship.stated_by`) when the registry is built. The schema the agent is given and the applicator
    #: that drops them read this one answer. A result carrying one is settled by dropping the field and
    #: announcing the drop.
    withheld_payload_fields: tuple[str, ...] = ()

    #: Where a session corrects a refused answer: the result itself, or the files it left beside it.
    result_repair: str = RESULT_REPAIR

    def delegates_operations(self, launch_mode) -> bool:
        """Both adapters attach the same host driver after accepting an interim result."""
        del launch_mode
        return self.allow_operation

    def waits_in_session(self, launch_mode) -> bool:
        """Whether a job may wait on its own background work: only a session the runner spawned is kept
        alive and supervised for it; an attended session's result is applied, never waited on."""
        return self.delegates_operations(launch_mode) and launch_mode == LaunchMode.UNATTENDED

    def starts_services(self, launch_mode) -> bool:
        """Whether the host keeps a server for what this job starts. What an attended session
        itself starts outlives it anyway, because it is not confined, and is a resource the run created."""
        return self.prepares_services and launch_mode == LaunchMode.UNATTENDED

    def host_payload(self, packet) -> Mapping[str, Any]:
        """What the host states in the payload of the job `packet` was built for."""
        return self.stated_payload(packet) if self.stated_payload and packet is not None else {}

    def answer_model(self, packet) -> type:
        """The one class that states and judges the answer to the job `packet` was built for."""
        return self.result_model or self.result_kinds[self.host_payload(packet)["kind"]]

    def result_schema(self, launch_mode=LaunchMode.UNATTENDED, packet=None):
        """The exact schema an agent under this contract is handed with `packet`, in a run launched this way.

        One expression, because what the agent is offered and what the applicator keeps are one claim:
        composed at the call site instead, the schema could quietly stop withholding a field while every
        check that built its own copy still agreed with itself.
        """
        delegating = self.delegates_operations(launch_mode)
        return closed_json_schema(
            self.answer_model(packet),
            self.withheld_result_fields(launch_mode),
            self.withheld_payload_fields,
            outcomes=() if delegating else execution_models.SETTLING_OUTCOMES,
            withhold_models=() if self.waits_in_session(launch_mode) else (SessionWait,),
            assignment=packet.assignment if packet is not None else None,
            stated=self.host_payload(packet),
        )

    def withheld_result_fields(self, launch_mode=LaunchMode.UNATTENDED) -> tuple[str, ...]:
        """Envelope fields this contract does not accept. One answer serves the schema that withholds them and the
        reader that drops them.
        """
        return tuple(
            field
            for field, permitted in (
                ("new_jobs", self.allow_new_jobs),
                ("scope_relations", self.allow_scope_relations),
                ("host_packages", self.allow_host_packages),
                ("operation", self.delegates_operations(launch_mode)),
            )
            if not permitted
        )


def _stated_report(packet):
    """What the verdict already settled about its report: which kind it is, its grade and its item."""
    kind, severity = (input_models.ReportContext.handed(packet, name) for name in ("report_kind", "severity"))
    if kind is None or severity is None:
        raise ValueError("the report's prepared context states no kind or no severity")
    model = FINDING_BY_KIND[kind]
    graded = model.model_construct(**model.graded(severity))
    verdict = input_models.ReportContext.handed(packet, "verdict")
    return {"kind": kind.value, "finding": {
        **graded.model_dump(mode="json", exclude_unset=True), "source_item": verdict.item}}


AGENT_CONTRACTS = {
    AgentContractName.RECON.value: AgentContract(
        profile="dast-recon",
        projector=input_projection_mod.project_recon,
        context_model=input_models.ReconContext,
        result_model=execution_models.ReconResult,
        applicator=result_publication_mod.RECON_APPLICATOR,
        mandatory=("recon_collection",),
        optional=("auth_refs",),
        methodology_required=True,
        allow_new_jobs=True,
        allow_scope_relations=True,
    ),
    AgentContractName.ACCOUNT_PROVISION.value: AgentContract(
        profile="dast-runbook",
        projector=input_projection_mod.project_account,
        context_model=input_models.AccountContext,
        result_model=execution_models.AccountProvisionResultEnvelope,
        applicator=result_publication_mod.ACCOUNT_APPLICATOR,
        mandatory=("missing_account_refs", "provisioning_instructions"),
        optional=("prepared_resources",),
        allow_new_jobs=True,
    ),
    AgentContractName.ENVIRONMENT_PREPARATION.value: AgentContract(
        profile="dast-runbook",
        projector=input_projection_mod.project_environment,
        context_model=input_models.EnvironmentContext,
        result_model=execution_models.EnvironmentPreparationResult,
        applicator=result_publication_mod.ENVIRONMENT_APPLICATOR,
        mandatory=(
            "unmet_dependencies",
            "setup_fixture_instructions",
            "prepared_resources",
            "auth_refs",
        ),
        optional=("recon",),
        resolved_fields=(
            "stand",
            "run_type",
            "target_host",
            "env_rules",
            "component_type",
            "depends_on",
            "account_refs",
            "capabilities",
        ),
        allow_new_jobs=True,
        prepares_services=True,
    ),
    AgentContractName.CHANGE_ANALYSIS.value: AgentContract(
        profile="dast-change-analyst",
        projector=input_projection_mod.project_change,
        context_model=input_models.ChangeContext,
        result_model=execution_models.ChangeAnalysisResult,
        applicator=result_publication_mod.CHANGE_APPLICATOR,
        mandatory=("source_pin", "change_intelligence", "bounded_diff"),
        optional=("recon",),
        resolved_fields=("target_host", "product_family", "component_type", "sources", "source_pin"),
        allow_new_jobs=True,
    ),
    AgentContractName.CHECK.value: AgentContract(
        profile="dast-check-runner",
        projector=input_projection_mod.project_check,
        context_model=input_models.CheckContext,
        result_model=execution_models.CheckResult,
        applicator=result_publication_mod.CHECK_APPLICATOR,
        mandatory=(
            "exact_assignment",
            "prepared_resources",
        ),
        # `callback` is optional rather than mandatory on purpose: a mandatory section refuses the packet
        # when it is unusable, which would stop every check of a run whose work needs no callback at all.
        # It is always present in the context; its `status` is what a blind check branches on.
        optional=("callback", "recon", "change", "discovery"),
        resolved_fields=(
            "stand",
            "run_type",
            "target_host",
            "env_rules",
            "component_type",
            "auth_methods",
            "account_refs",
            "sources",
            "source_pin",
            "depends_on",
            "capabilities",
        ),
        methodology_invoked=True,
        allow_new_jobs=True,
        allow_scope_relations=True,
        needs_callback_channel=True,
    ),
    AgentContractName.DISCOVERY.value: AgentContract(
        profile="dast-discovery",
        projector=input_projection_mod.project_discovery,
        context_model=input_models.DiscoveryContext,
        result_model=execution_models.DiscoveryResult,
        applicator=result_publication_mod.DISCOVERY_APPLICATOR,
        mandatory=(
            "worklist",
            "prepared_resources",
            "skill_catalog",
        ),
        optional=("recon", "change", "recorded_results"),
        resolved_fields=(
            "stand",
            "run_type",
            "target_host",
            "component_type",
            "auth_methods",
            "account_refs",
            "sources",
            "source_pin",
            "depends_on",
            "capabilities",
        ),
        allow_scope_relations=True,
    ),
    AgentContractName.VERIFY.value: AgentContract(
        profile="dast-verify",
        projector=input_projection_mod.project_verify,
        context_model=input_models.VerifyContext,
        result_model=execution_models.VerifyResult,
        applicator=result_publication_mod.VERIFY_APPLICATOR,
        mandatory=("candidate", "decision_evidence"),
        optional=("prepared_resources", "tracker", "discovery_origin"),
        resolved_fields=(
            "stand",
            "target_host",
            "env_rules",
            "auth_methods",
            "account_refs",
            "capabilities",
        ),
        allow_new_jobs=True,
    ),
    AgentContractName.PRODVAL.value: AgentContract(
        profile="dast-check-runner",
        projector=input_projection_mod.project_prodval,
        context_model=input_models.ProdvalContext,
        result_model=execution_models.ProdvalResult,
        applicator=result_publication_mod.PRODVAL_APPLICATOR,
        mandatory=("source_verdict_evidence", "validation_asset"),
        resolved_fields=("stand", "target_host", "env_rules", "auth_methods", "account_refs", "capabilities"),
        allow_new_jobs=True,
    ),
    AgentContractName.RETEST.value: AgentContract(
        profile="dast-retest",
        projector=input_projection_mod.project_retest,
        context_model=input_models.RetestContext,
        result_model=execution_models.RetestResult,
        applicator=result_publication_mod.RETEST_APPLICATOR,
        mandatory=("finding", "addresses", "prepared_resources"),
        optional=("original", "callback", "production"),
        resolved_fields=(
            "stand", "target_host", "env_rules", "component_type", "auth_methods", "account_refs", "sources",
            "source_pin", "depends_on", "capabilities",
        ),
        needs_callback_channel=True,
    ),
    AgentContractName.REPORT.value: AgentContract(
        profile="dast-report-writer",
        projector=input_projection_mod.project_report,
        context_model=input_models.ReportContext,
        result_model=None,
        result_kinds={
            ReportKind.CURATED.value: execution_models.CuratedReportResult,
            ReportKind.INCONCLUSIVE.value: execution_models.InconclusiveReportResult,
        },
        applicator=result_publication_mod.REPORT_APPLICATOR,
        stated_payload=_stated_report,
        allow_new_jobs=True,
        allow_operation=False,
        mandatory=(
            "report_kind",
            "verdict",
            "verification",
            "decision_trace",
            "cited_evidence",
            "production",
        ),
        optional=("tracker",),
        resolved_fields=(
            "stand",
            "target_host",
            "product_family",
            "component_type",
            "source_pin",
            "capabilities",
        ),
    ),
    AgentContractName.CLOSE.value: AgentContract(
        watches_stop=False,
        profile="dast-closer",
        projector=input_projection_mod.project_close,
        context_model=input_models.CloseContext,
        result_model=execution_models.CloseResult,
        applicator=result_publication_mod.CLOSE_APPLICATOR,
        mandatory=(
            "resources",
            "discovery_tool_growth",
            "current_findings",
        ),
        optional=("skill_proposals",),
    ),
    AgentContractName.SKILL_AUDIT.value: AgentContract(
        profile="dast-skill-auditor",
        projector=input_projection_mod.project_skill_audit,
        context_model=input_models.SkillAuditContext,
        result_model=execution_models.SkillAuditResult,
        applicator=result_publication_mod.SKILL_AUDIT_APPLICATOR,
        mandatory=("skill", "lesson", "draft_file", "changes"),
        optional=("source_verdict", "changes_since_ruling", "techniques", "previous_ruling"),
        needs_draft=True,
    ),
    AgentContractName.SKILL_REVISION.value: AgentContract(
        profile="dast-skill-reviser",
        projector=input_projection_mod.project_skill_revision,
        context_model=input_models.SkillRevisionContext,
        result_model=execution_models.SkillRevisionResult,
        applicator=result_publication_mod.SKILL_REVISION_APPLICATOR,
        writes_draft=True,
        result_repair=DRAFT_REPAIR,
        mandatory=("skill", "lesson", "draft_file"),
        optional=("source_verdict", "changes", "ruling", "conflicted"),
        needs_draft=True,
    ),
    AgentContractName.QUEUE_REVIEW.value: AgentContract(
        profile="dast-queue-review",
        projector=input_projection_mod.project_queue_review,
        context_model=input_models.QueueReviewContext,
        result_model=execution_models.QueueReviewResult,
        applicator=result_publication_mod.QUEUE_REVIEW_APPLICATOR,
        mandatory=("questions", "verdicts", "earlier_verdicts"),
        allow_operation=False,
        allow_host_packages=False,
    ),
    AgentContractName.REPAIR.value: AgentContract(
        allow_operation=False,
        profile="dast-repair",
        projector=input_projection_mod.project_repair,
        context_model=input_models.RepairContext,
        result_model=execution_models.RepairResult,
        applicator=result_publication_mod.REPAIR_APPLICATOR,
        mandatory=(
            "validation_failures",
            "authoritative_source",
            "authorized_staged_destinations",
        ),
        optional=("existing_evidence", "repairable_fields"),
        result_repair=CANDIDATE_REPAIR,
        allow_host_packages=False,
    ),
    AgentContractName.RESEARCH.value: AgentContract(
        profile="dast-research",
        projector=input_projection_mod.project_research,
        context_model=input_models.ResearchContext,
        result_model=execution_models.ResearchResult,
        applicator=result_publication_mod.RESEARCH_APPLICATOR,
        mandatory=(),
        optional=("recon", "change", "prepared_resources"),
        resolved_fields=(
            "stand",
            "run_type",
            "target_host",
            "env_rules",
            "component_type",
            "auth_methods",
            "account_refs",
            "sources",
            "source_pin",
            "depends_on",
            "capabilities",
        ),
        allow_new_jobs=True,
        allow_scope_relations=True,
    ),
}

AGENT_CONTRACTS = {
    name: replace(contract, withheld_payload_fields=tuple(dict.fromkeys(
        withheld for model in (contract.result_model, *contract.result_kinds.values()) if model is not None
        for withheld in withheld_fields(model, AgentContractName(name)))))
    for name, contract in AGENT_CONTRACTS.items()
}

if set(AGENT_CONTRACTS) != {name.value for name in AgentContractName}:
    raise RuntimeError("agent contract registry must cover the canonical domain names in order")


def contract_for(name: str) -> AgentContract:
    try:
        return AGENT_CONTRACTS[name]
    except KeyError:
        raise input_projection_mod.AgentInputBuildError(f"unknown agent_contract {name!r}") from None
