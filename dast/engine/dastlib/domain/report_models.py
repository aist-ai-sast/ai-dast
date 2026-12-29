"""Typed payloads published to the run report and hub."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from dastlib.domain import analysis_models as analysis_models_mod
from dastlib.domain.check_result_models import VerdictStatus


class ReportModel(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class ActivityEntry(ReportModel):
    seq: int
    ts: str
    command: str
    label: str
    clean: str
    exit: Any
    failed: bool = False
    sha1: str
    bytes: int
    evidence_file: str
    response: str
    agent: str
    agent_label: str


class VerdictEntry(ReportModel):
    target: str
    item: str
    #: The verdict's assigned identity; blank for one recorded before identities existed.
    verdict_id: str = ""
    status: str
    hypothesis: str
    reasoning: str
    kind: str
    steps: list[ActivityEntry] = Field(default_factory=list)
    agent: str = ""
    agent_label: str = ""
    report_href: str = ""
    #: The production status this verdict's published finding carries.
    prod_status: analysis_models_mod.ProdStatus = ""
    decision: analysis_models_mod.DecisionTrace | None = None

    @field_serializer("decision")
    def _serialize_decision(self, decision):
        return decision.shown() if decision is not None else None


class FindingDisplayStatus(StrEnum):
    """How the history index shows a finding in one run: a verdict other than these shows as itself."""

    @classmethod
    def of(cls, status, *, fixed_part="", after=None):
        """How a verdict shows, given how the finding showed in the run before it."""
        if status == VerdictStatus.SAFE:
            return cls.FIXED
        if status != VerdictStatus.VULN:
            return status
        if fixed_part.strip():
            return cls.PARTLY_FIXED
        return cls.REGRESSED if after == cls.FIXED else cls.OPEN

    OPEN = "open"
    FIXED = "fixed"
    REGRESSED = "regressed"
    #: A re-test found part of the defect closed and part still working.
    PARTLY_FIXED = "partly-fixed"


#: The display statuses that count a finding as still open in that run.
OPEN_DISPLAY_STATUSES = (
    FindingDisplayStatus.OPEN, FindingDisplayStatus.REGRESSED, FindingDisplayStatus.PARTLY_FIXED,
)


class FindingLink(ReportModel):
    title: str
    severity: str
    status: str
    href: str


class IntegritySummary(ReportModel):
    pass_value: bool = Field(serialization_alias="pass")
    log_entries: int
    seq_gaps: int


class CoverageSummary(ReportModel):
    done: int
    total: int
    not_tested: int


class RunStatusSummary(ReportModel):
    counts: dict[str, Any] = Field(default_factory=dict)
    findings: list[FindingLink] = Field(default_factory=list)
    distinct_findings: int = 0
    coverage: CoverageSummary = Field(default_factory=lambda: CoverageSummary(done=0, total=0, not_tested=0))
    integrity: IntegritySummary = Field(
        default_factory=lambda: IntegritySummary(pass_value=False, log_entries=0, seq_gaps=0)
    )


class SourceHeadDelta(ReportModel):
    repo: str
    prev: str
    cur: str
    changed: bool


class GitChange(ReportModel):
    repo: str
    prev: str
    cur: str
    commits: list[str] = Field(default_factory=list)
    files: list[str] = Field(default_factory=list)
    affected_targets: list[str] = Field(default_factory=list)


class ChangeSummary(ReportModel):
    has_prev: bool
    prev_run: str
    source_heads: list[SourceHeadDelta] = Field(default_factory=list)
    endpoints_added: list[str] = Field(default_factory=list)
    endpoints_removed: list[str] = Field(default_factory=list)
    mitigations: list[str] = Field(default_factory=list)
    sources_changed: bool = False
    endpoints_captured: bool = False
    notes: list[str] = Field(default_factory=list)
    git_changes: list[GitChange] = Field(default_factory=list)
    analysis: analysis_models_mod.ChangeAnalysis = Field(default_factory=analysis_models_mod.ChangeAnalysis)

    @field_serializer("analysis")
    def _serialize_analysis(self, analysis):
        return analysis.model_dump(by_alias=True, exclude_unset=True)


class RegressionEntry(ReportModel):
    finding: str
    status: str


class NamedHref(ReportModel):
    label: str
    href: str


class FloorCoverage(ReportModel):
    done: int
    total: int
    #: False for a run that never built its plan: the floor it owed is unknown, not empty.
    planned: bool


class MenuCoverage(ReportModel):
    done: int
    total: int
    untouched: list[str] = Field(default_factory=list)


class QuestionOutcomes(ReportModel):
    """How the proposed checks of one kind of grounds ended, against which the queue's order is judged."""

    grounds: str
    asked: int
    checked: int
    #: Verdicts of those checks by status.
    verdicts: dict[str, int] = Field(default_factory=dict)


class ExplorationMetrics(ReportModel):
    """How much of its floor and menu a run worked, and what it raised beyond them."""

    floor: FloorCoverage
    explore: MenuCoverage
    #: Verdicts on work an agent raised rather than the plan, discovery's leads included.
    novel: int
    #: Whether discovery recorded a CVE sweep at all (informational).
    cve_swept: bool
    #: The audit's stricter bar: a sweep that pinned a version, or a reasoned n/a for a component-less target.
    cve_research_evidenced: bool
    questions: list[QuestionOutcomes] = Field(default_factory=list)


class RunReportData(ReportModel):
    #: The production statuses, in the order the page's cross-validation summary counts them.
    prod_statuses: list[str] = Field(default_factory=lambda: list(analysis_models_mod.PROD_STATUSES))
    run_id: str
    type: str
    stand: str
    target_ctx: dict[str, Any]
    connection: str
    date: str
    source_heads: dict[str, Any]
    status: RunStatusSummary
    exploration: ExplorationMetrics
    prod_validation: dict[str, Any]
    agents: list[dict[str, Any]]
    changed: ChangeSummary
    regression: list[RegressionEntry] = Field(default_factory=list)
    verdicts: list[VerdictEntry] = Field(default_factory=list)
    activities: list[ActivityEntry] = Field(default_factory=list)
    findings_links: list[NamedHref] = Field(default_factory=list)
    hub_href: str = "../../index.html"


class HubRunStatus(ReportModel):
    vuln: int
    safe: int
    not_tested: int


class HubRunEntry(ReportModel):
    run_id: str
    date: str
    stand: str
    type: str
    status: HubRunStatus
    href: str


class ProgramReportLink(ReportModel):
    label: str
    href: str
    severity: str


class MatrixFinding(ReportModel):
    id: str
    title: str
    severity: str


class MatrixData(ReportModel):
    findings: list[MatrixFinding] = Field(default_factory=list)
    runs: list[str] = Field(default_factory=list)
    cells: dict[str, Any] = Field(default_factory=dict)


class HubData(ReportModel):
    engagement: str
    runs: list[HubRunEntry] = Field(default_factory=list)
    programs: dict[str, list[ProgramReportLink]] = Field(default_factory=dict)
    matrix: MatrixData = Field(default_factory=MatrixData)
