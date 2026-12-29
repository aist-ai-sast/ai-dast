"""What a re-test run answers about each finding it was asked about, for the platform that asked."""

from __future__ import annotations

from dataclasses import dataclass

from dastlib.domain.check_result_models import RecordedCheckResults, VerdictStatus
from dastlib.domain.production_surface import ProductionSurface
from dastlib.domain.report_models import FindingDisplayStatus
from dastlib.domain.retest_models import RetestAnswer
from dastlib.domain.workflow_models import JobLedger
from dastlib.findings import check_publication as check_publication_mod
from dastlib.ledger_view import projected_ledger
from dastlib.registry import targets as targets_mod
from dastlib.workflow.retested_finding import RetestedFinding, recorded_verdict


@dataclass(frozen=True)
class RetestAnswers:
    """One answer per re-tested finding, addressed by the id the requester sent."""

    runs_dir: str
    #: The production the run was launched with, mapped against the addresses it tested.
    production: ProductionSurface
    results: RecordedCheckResults
    ledger: JobLedger

    @classmethod
    def of_run(cls, runs_dir, run_id) -> RetestAnswers:
        return cls(
            runs_dir,
            targets_mod.production_surface(
                targets_mod.launch_spec(runs_dir, run_id), targets_mod.tested_addresses(runs_dir, run_id)),
            check_publication_mod.recorded_results(runs_dir, run_id),
            projected_ledger(runs_dir, run_id),
        )

    def to_wire(self, findings) -> list[dict]:
        return [self._answer(finding).model_dump(mode="json") for finding in findings]

    def _answer(self, finding: RetestedFinding):
        verdict = self._verdict(finding.row)
        status = verdict.status if verdict else VerdictStatus.NOT_TESTED
        fixed_part = verdict.fixed_part if verdict else ""
        found_at = self._found_at(finding)
        return RetestAnswer(
            finding_id=finding.subject.finding_id,
            address=finding.address,
            found_at=found_at,
            awaits_production=self._awaits_production(found_at, finding.address),
            status=str(FindingDisplayStatus.of(status, fixed_part=fixed_part)),
            reasoning=verdict.reasoning if verdict else self._unanswered(finding.row),
            fixed_part=fixed_part,
        )

    def _verdict(self, row):
        rows = self.results.source_verdicts().rows if row else ()
        return next((result for result in rows if result.check_id == row.id), None)

    def _unanswered(self, row):
        if row and row.rationale:
            return row.rationale
        attempts = next((job.attempt for job in self.ledger.jobs if row and row.id in job.plan_rows), 0)
        if attempts:
            return f"the agent did not finish this re-test, attempts made: {attempts}"
        return "the run ended before this re-test"

    def _found_at(self, finding):
        original = recorded_verdict(self.runs_dir, finding.row) if finding.row else None
        return finding.subject.found_at or (original.target if original else "")

    def _awaits_production(self, found_at, address):
        """Whether the finding was on production and this re-test was not, so production is still unanswered."""
        return self.production.holds(found_at) and not self.production.holds(address)
