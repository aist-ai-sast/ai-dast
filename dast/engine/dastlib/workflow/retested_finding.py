"""What is known about each finding a re-test run answers for."""

from __future__ import annotations

import json
from dataclasses import dataclass

from dastlib import finding_sidecar as finding_sidecar_mod, prepared_runbook
from dastlib.domain.check_result_models import PublishedCheckResult
from dastlib.domain.plan_models import PlanRow
from dastlib.domain.retest_models import RetestSubject
from dastlib.findings import check_publication as check_publication_mod
from dastlib.run import (
    artifact_facts as artifact_facts_mod,
    plan_persistence as plan_persistence_mod,
    resolved_target as resolved_target_mod,
    retest_planning as retest_planning_mod,
)


@dataclass(frozen=True)
class RetestedFinding:
    """One finding a run was asked to re-test, with the plan row that re-tests it."""

    subject: RetestSubject
    #: `None` when the run ended before it planned the re-test.
    row: PlanRow | None
    #: Where what it is about is served in this run; empty for a dependency the run has not brought up.
    served_at: str

    @property
    def addresses(self) -> tuple[str, ...]:
        """Where it is re-tested: at the addresses the requester named, else where its asset is served."""
        return tuple(self.subject.addresses) or ((self.served_at,) if self.served_at else ())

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
        served = self._dependencies(runs_dir, run_id) if rows else {}
        self._by_row = {}
        for subject in subjects:
            row_id = retest_planning_mod.row_id(subject)
            row = planned.get(row_id)
            self._by_row[row_id] = RetestedFinding(subject, row, served.get(row.asset, row.target) if row else "")

    @staticmethod
    def _dependencies(runs_dir, run_id):
        """Where each dependency of the target is, which only its preparation knows; "" for one not brought up."""
        target = resolved_target_mod.of_run(runs_dir, run_id)
        prepared = {row.resource: row.address for row in prepared_runbook.read(runs_dir, run_id).in_use()}
        return {name: prepared.get(name, "") for name in target.dependency_names}

    def __iter__(self):
        return iter(self._by_row.values())

    def of(self, row_id) -> RetestedFinding | None:
        """The finding re-tested by the plan row `row_id`."""
        return self._by_row.get(row_id)
