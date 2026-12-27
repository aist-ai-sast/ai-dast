"""The production gate: which confirmed findings still owe the run a production answer."""

from __future__ import annotations

import collections
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from dastlib.domain.analysis_models import PROD_STATUSES, ProdStatusValue
from dastlib.domain.check_result_models import (
    IS_PRODUCTION_VALIDATION_SQL,
    NOT_DERIVED_VERDICT_SQL,
    RecordedCheckResult,
    VerdictStatus,
    production_answer,
)

#: What this panel says about a finding this run settled no production verdict for — no row speaks for
#: it, or several disagree. The one answer that is not a production verdict, which is why it is spelled
#: here and not in the finding's vocabulary.
PENDING = "pending"

#: Every answer this panel counts, in the order it presents them: the production vocabulary, then the
#: one answer that is not a production verdict.
PROD_ANSWERS = (*PROD_STATUSES, PENDING)


class ProdValidationItem(BaseModel):
    """One confirmed finding's production standing, and whether the gate still counts it as a gap."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    finding: str
    prod: ProdStatusValue | Literal[PENDING]
    gap: bool
    #: Why production is not settled, where no recorded re-test says it.
    reason: str = ""


class ProdValidationAssessment(BaseModel):
    """The PROD-VALIDATION panel, declared where it is produced.

    Declared as a model because the audit's gate and its summary line read its members by name; the run
    report's page receives it dumped, which is the one place it becomes a mapping again. Read back out
    of a mapping by all three, a member renamed here reached them as a defaulted `0` rather than as an
    error.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    findings: int = 0
    #: One entry per `PROD_ANSWERS` member, keyed by the vocabulary rather than one field per member,
    #: so adding or renaming a production status costs nothing in the three readers.
    counts: dict[str, int] = Field(default_factory=dict)
    gaps: list[str] = Field(default_factory=list)
    items: list[ProdValidationItem] = Field(default_factory=list)


def _verdict_rows(db_connection, run_id, predicate, *values):
    """A run's indexed verdicts matching `predicate`, as the audit left them."""
    fields = ("check_id", "item", "target", "status", "reasoning")
    return [
        RecordedCheckResult(**dict(zip(fields, row, strict=True)))
        for row in db_connection.execute(
            f"SELECT {','.join(fields)} FROM check_results WHERE run_id=? AND {predicate}",  # noqa: S608
            (run_id, *values),
        )
    ]


def prod_validation(db_connection, run_id, *, production=None):
    """Each confirmed finding's production standing, and which of them the audit's hard gate still counts.

    A finding established on a production address already IS a production verdict and is excluded.
    One production has nothing to re-test on is settled by that reason. Every other one answers the gate with
    a `PRODVAL-<check-id>` verdict at its asset's exact controlled-write production address — any status, or
    `not-tested` carrying a reason. A bare
    `not-tested`, a row on another address, and several rows at one address each answer nothing, and a
    finding whose production standing the engine will not state is a gap.
    """
    validations = _verdict_rows(db_connection, run_id, IS_PRODUCTION_VALIDATION_SQL)
    items = []
    for source in _verdict_rows(db_connection, run_id, f"status=? AND {NOT_DERIVED_VERDICT_SQL}", VerdictStatus.VULN):
        if production and production.holds(source.target):
            # This finding was established on production already; validating it again on the same asset is
            # neither a second environment nor additional evidence, and would collide with source identity.
            continue
        answer = production_answer(validations, source, production)
        # Whether a settled answer SATISFIES the gate is a further question: a bare `not-tested` is a stub
        # rather than a documented escape.
        stub = any(
            row.status == VerdictStatus.NOT_TESTED and not row.reasoning.strip() for row in answer.validations
        )
        items.append(ProdValidationItem(
            finding=source.item, prod=answer.status or PENDING, gap=not answer.status or stub,
            reason=answer.reason,
        ))
    counted = collections.Counter(entry.prod for entry in items)
    return ProdValidationAssessment(
        findings=len(items),
        counts={answer: counted[answer] for answer in PROD_ANSWERS},
        gaps=[entry.finding for entry in items if entry.gap],
        items=items,
    )
