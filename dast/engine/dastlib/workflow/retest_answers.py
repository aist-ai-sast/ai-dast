"""What a re-test run answers about each finding it was asked about, for the platform that asked."""

from __future__ import annotations

from dataclasses import dataclass

from dastlib.domain.check_result_models import RecordedCheckResults, VerdictStatus
from dastlib.domain.report_models import FindingDisplayStatus
from dastlib.domain.retest_models import AddressAnswer, RetestAnswer
from dastlib.domain.workflow_models import JobLedger
from dastlib.findings import check_publication as check_publication_mod
from dastlib.ledger_view import projected_ledger
from dastlib.workflow.retested_finding import RetestedFinding


@dataclass(frozen=True)
class RetestAnswers:
    """One answer per re-tested finding, addressed by the id the requester sent."""

    results: RecordedCheckResults
    ledger: JobLedger

    @classmethod
    def of_run(cls, runs_dir, run_id) -> RetestAnswers:
        return cls(
            check_publication_mod.recorded_results(runs_dir, run_id),
            projected_ledger(runs_dir, run_id),
        )

    def to_wire(self, findings) -> list[dict]:
        return [self._answer(finding).model_dump(mode="json") for finding in findings]

    def _answer(self, finding: RetestedFinding):
        verdict = self._verdict(finding.row)
        status = verdict.status if verdict else VerdictStatus.NOT_TESTED
        fixed_part = verdict.fixed_part if verdict else ""
        return RetestAnswer(
            finding_id=finding.subject.finding_id,
            addresses=[AddressAnswer(address=row.address, status=str(FindingDisplayStatus.of(row.status)))
                       for row in (verdict.retested_addresses if verdict else ())],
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
