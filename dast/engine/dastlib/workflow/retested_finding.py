"""What is known about each finding a re-test run answers for."""

from __future__ import annotations

import json
from dataclasses import dataclass

from dastlib import finding_sidecar as finding_sidecar_mod
from dastlib.domain.check_result_models import PublishedCheckResult
from dastlib.domain.plan_models import PlanRow
from dastlib.domain.retest_models import RetestSubject
from dastlib.findings import check_publication as check_publication_mod
from dastlib.run import (
    artifact_facts as artifact_facts_mod,
    plan_persistence as plan_persistence_mod,
    retest_planning as retest_planning_mod,
)


def recorded_verdict(runs_dir, row) -> PublishedCheckResult | None:
    """The verdict a planned re-test's finding was recorded by, when this host's run history holds it."""
    if not row.source_run:
        return None
    return check_publication_mod.recorded_results(runs_dir, row.source_run).select(verdict_id=row.source_verdict_id)


def with_its_report(subject, row, *, runs_dir, reports_dir) -> RetestSubject:
    """`subject` carrying the finding as this host reported it, unless the requester sent the text itself.

    Taken when the run is created, so every process of the run reads one frozen text whatever happens to the
    report file later.
    """
    verdict = None if subject.finding else recorded_verdict(runs_dir, row)
    if verdict is None:
        return subject
    stored = finding_sidecar_mod.for_result_identity(
        finding_sidecar_mod.for_run(reports_dir, row.source_run),
        item=verdict.item, target=verdict.target, verdict_id=verdict.identity,
        results=check_publication_mod.recorded_results(runs_dir, row.source_run),
    )
    if len(stored) != 1:
        return subject
    with open(stored[0].path, encoding="utf-8") as handle:
        return subject.model_copy(update={"finding": json.load(handle)})


@dataclass(frozen=True)
class RetestedFinding:
    """One finding a run was asked to re-test, with the plan row that re-tests it."""

    subject: RetestSubject
    #: `None` when the run ended before it planned the re-test.
    row: PlanRow | None

    @property
    def address(self) -> str:
        return self.row.target if self.row else self.subject.address


class RetestedFindings:
    """The findings one run was launched to re-test, in the order asked."""

    def __init__(self, runs_dir, run_id):
        subjects = artifact_facts_mod.launch(runs_dir, run_id).invocation.retest
        rows = plan_persistence_mod.load_plan(runs_dir, run_id).retest if subjects else ()
        self._findings = tuple(
            RetestedFinding(subject, retest_planning_mod.planned_row(subject, rows)) for subject in subjects)

    def __iter__(self):
        return iter(self._findings)

    def of(self, row_id) -> RetestedFinding | None:
        """The finding re-tested by the plan row `row_id`."""
        return next((finding for finding in self if finding.row and finding.row.id == row_id), None)
