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


@dataclass(frozen=True)
class RetestedFinding:
    """One finding a run was asked to re-test, with the plan row that re-tests it."""

    subject: RetestSubject
    #: `None` when the run ended before it planned the re-test.
    row: PlanRow | None

    @property
    def addresses(self) -> tuple[str, ...]:
        """Where it is re-tested: at the addresses the requester named, else where it was recorded."""
        return tuple(self.subject.addresses) or ((self.row.target,) if self.row and self.row.target else ())

    def verdict(self, runs_dir) -> PublishedCheckResult | None:
        """The verdict it was recorded by, when this host's run history holds it."""
        if self.row is None or not self.row.source_run:
            return None
        return check_publication_mod.recorded_results(runs_dir, self.row.source_run).select(
            verdict_id=self.row.source_verdict_id)

    def report(self, runs_dir, reports_dir) -> dict:
        """It as this host reported it; empty for one it recorded and never wrote up."""
        verdict = self.verdict(runs_dir)
        if verdict is None:
            return {}
        stored = finding_sidecar_mod.for_result_identity(
            finding_sidecar_mod.for_run(reports_dir, self.row.source_run),
            item=verdict.item, target=verdict.target, verdict_id=verdict.identity,
            results=check_publication_mod.recorded_results(runs_dir, self.row.source_run),
        )
        if len(stored) != 1:
            return {}
        with open(stored[0].path, encoding="utf-8") as handle:
            return json.load(handle)


class RetestedFindings:
    """The findings one run was launched to re-test, in the order asked."""

    def __init__(self, runs_dir, run_id):
        subjects = artifact_facts_mod.launch(runs_dir, run_id).invocation.retest
        rows = plan_persistence_mod.load_plan(runs_dir, run_id).retest if subjects else ()
        planned = {row.id: row for row in rows}
        self._by_row = {row_id: RetestedFinding(subject, planned.get(row_id))
                        for subject in subjects for row_id in (retest_planning_mod.row_id(subject),)}

    def __iter__(self):
        return iter(self._by_row.values())

    def of(self, row_id) -> RetestedFinding | None:
        """The finding re-tested by the plan row `row_id`."""
        return self._by_row.get(row_id)
