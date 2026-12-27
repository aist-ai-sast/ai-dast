"""Typed triage board and import/export payloads."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from dastlib.domain.analysis_models import DecisionTrace, ProdStatus


class SeedStatus(StrEnum):
    """The triage statuses every board is seeded with. The vocabulary is open — `status-add` extends
    it — so a stored status is text; these are the ones the engine itself writes or reads."""

    NOT_REVIEWED = "not_reviewed"
    DUPLICATE = "duplicate"
    FALSE_POSITIVE = "false_positive"
    RISK_ACCEPTED = "risk_accepted"
    ACTION_ITEM = "action_item"


class StatusKind(StrEnum):
    """What a triage status carries beyond its label: nothing, a tracker issue, or a duplicate's original."""

    PLAIN = "plain"
    JIRA = "jira"
    DUPLICATE = "duplicate"


class TriageModel(BaseModel):
    model_config = ConfigDict(extra="ignore")


class TriageStatus(TriageModel):
    key: str
    label: str
    color: str = "#888"
    ord: int = 0
    open: bool = True
    kind: str = StatusKind.PLAIN

    @classmethod
    def from_db_row(cls, row):
        return cls(key=row[0], label=row[1], color=row[2], ord=int(row[3]), open=bool(row[4]), kind=row[5])


class TriageDecision(TriageModel):
    status: str = SeedStatus.NOT_REVIEWED
    jira: str = ""
    dup_of: str = ""
    note: str = ""
    updated_by: str = ""
    updated_at: str = ""

    @classmethod
    def from_db_row(cls, row):
        if not row:
            return cls()
        return cls(
            status=str(row[0] or SeedStatus.NOT_REVIEWED),
            jira=str(row[1] or ""),
            dup_of=str(row[2] or ""),
            note=str(row[3] or ""),
            updated_by=str(row[4] or ""),
            updated_at=str(row[5] or ""),
        )


class TriageWhiteboxContext(TriageModel):
    """Where and on what the shown run reached its verdict."""

    severity: str = ""
    program: str = ""
    target: str = ""
    tier: str = ""
    host: str = ""
    stand: str = ""
    build: str = ""
    run_id: str = ""
    date: str = ""
    verdict: str = ""


class TriageWhitebox(TriageModel):
    """How one run decided the finding: every field is that run's, but the severity, which is the board row's."""

    context: TriageWhiteboxContext
    decision: DecisionTrace | None = None
    hypothesis: str = ""
    reasoning: str = ""
    item: str = ""
    #: The production status that run's published finding carries.
    prod_status: ProdStatus = ""
    run_report: str = ""

    @field_serializer("decision")
    def _serialize_decision(self, decision):
        return decision.shown() if decision is not None else None


class TriageFinding(TriageModel):
    fid: str
    title: str
    program: str
    severity: str
    report: str
    runs: list[str] = Field(default_factory=list)
    verdict: str = ""
    wb: TriageWhitebox | None = None
    status: str = SeedStatus.NOT_REVIEWED
    jira: str = ""
    dup_of: str = ""
    note: str = ""
    updated_by: str = ""
    updated_at: str = ""


class TriageRun(TriageModel):
    run_id: str
    date: str
    stand: str
    run_type: str
    target: str
    program: str
    vuln: int = 0
    safe: int = 0
    nottested: int = 0
    unverified: int = 0
    inconclusive: int = 0
    report: str = ""
    verdicts: str = ""
    change: str = ""
    archive: str = ""


class TriageBoardPayload(TriageModel):
    statuses: list[TriageStatus] = Field(default_factory=list)
    findings: list[TriageFinding] = Field(default_factory=list)
    runs: list[TriageRun] = Field(default_factory=list)
    edit: bool = False
    user: str = ""
