"""Typed triage board and import/export payloads."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from dastlib.domain.analysis_models import PROD_STATUSES


class TriageModel(BaseModel):
    model_config = ConfigDict(extra="ignore")


class TriageStatus(TriageModel):
    key: str
    label: str
    color: str = "#888"
    ord: int = 0
    open: bool = True
    kind: str = "plain"

    @classmethod
    def from_db_row(cls, row):
        return cls(key=row[0], label=row[1], color=row[2], ord=int(row[3]), open=bool(row[4]), kind=row[5])


class TriageDecision(TriageModel):
    status: str = "not_reviewed"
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
            status=str(row[0] or "not_reviewed"),
            jira=str(row[1] or ""),
            dup_of=str(row[2] or ""),
            note=str(row[3] or ""),
            updated_by=str(row[4] or ""),
            updated_at=str(row[5] or ""),
        )


class TriageFinding(TriageModel):
    fid: str
    title: str
    program: str
    severity: str
    report: str
    runs: list[str] = Field(default_factory=list)
    verdict: str = ""
    wb: dict[str, Any] | None = None
    status: str = "not_reviewed"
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
    #: The production vocabulary, delivered to the page the way its triage statuses already are, so the
    #: board cannot draw a pill for a value this engine never publishes.
    prod_statuses: list[str] = Field(default_factory=lambda: list(PROD_STATUSES))
    statuses: list[TriageStatus] = Field(default_factory=list)
    findings: list[TriageFinding] = Field(default_factory=list)
    runs: list[TriageRun] = Field(default_factory=list)
    edit: bool = False
    user: str = ""
