"""Which verdicts one queue row is about, read from the run's own results and decisions.

A row names a verdict as `source_verdict_id`, or owes one against a registered slot, and neither
says anything a reader can steer by. This resolves both into the run's recorded verdict and the
one line its recorder summarised it in, so the queue can show what a check found and what the work
raised from it is working on, without storing either fact a second time.
"""

from __future__ import annotations

from typing import Literal

from dastlib import kernel as kernel_mod
from dastlib.domain.check_result_models import RecordedCheckResults, VerdictStatus
from dastlib.domain.queue_control_models import SubjectRole, WorkSubject
from dastlib.findings import check_publication
from dastlib.workflow import result_identity

#: How much of a recorder's summary the queue carries. A page is read to decide what to do with
#: a row, and the whole reasoning is published where a reader can act on it — the finding's report
#: and the decision trace.
MAX_CONCLUSION_CHARS = 400


def _status(value) -> VerdictStatus | Literal[""]:
    """The verdict's status as the descriptor's `verdict_status` vocabulary publishes it.

    `RecordedCheckResult.status` is deliberately tolerant text, and the page tells a consumer to
    render this value from a closed vocabulary. A value outside it is published as none rather than
    as an id the consumer has no entry for.
    """
    return VerdictStatus(value) if value in set(VerdictStatus) else ""


class SubjectResolver:
    """The verdicts each job of one run is about, resolved once for the whole page.

    Built per snapshot rather than per row: it reads this run's decision traces and its plan and
    ledger once, and is handed its verdicts already parsed, so no artifact is re-read per row.
    """

    def __init__(self, runs_dir, run_id, *, results: RecordedCheckResults):
        self.runs_dir = runs_dir
        self.run_id = run_id
        self.results = results
        #: Through the traces' own owner, which prefers the trace a verdict publishes with itself,
        #: migrates one recorded under the pre-identity label, and refuses a damaged file rather
        #: than reading it as a run that concluded nothing.
        self.decisions = check_publication.decisions_held(runs_dir, run_id, results.to_list())
        #: This run's plan and ledger, parsed once for the whole page rather than once per job.
        self._json = result_identity.memoizing_json_reader()

    def for_job(self, job) -> list[WorkSubject]:
        """Every verdict this job is about, in the order a reader needs them.

        The verdict it was raised from comes first, because that is what the work is for; what it
        owes or has answered follows.
        """
        subjects = [subject for subject in (self._source(job),) if subject is not None]
        return subjects + self._owned(job)

    def _source(self, job) -> WorkSubject | None:
        """The verdict this job was raised from, for work a verdict produced.

        Work that names no verdict has no source. Asking anyway would address a row by a blank
        label, which one verdict recorded without an item is enough to make resolve.
        """
        if not (job.source_verdict_id or job.queue_item):
            return None
        row = self._row(self.results.identity_of(result_identity.job_result_address(job)))
        return None if row is None else self._subject(SubjectRole.SOURCE, row)

    def _owned(self, job) -> list[WorkSubject]:
        """The result slots this job answers, each as its verdict or as the slot it still owes.

        Both the slots and their assets come from the engine's own pairing rule, so a job owing a
        verdict on each of several assets is answered per asset rather than by whichever one was
        recorded first.
        """
        subjects = []
        for check_id, asset in result_identity.owned_result_slots(
            self.runs_dir, self.run_id, job, results=self.results, load_json=self._json,
        ):
            recorded = [row for row in self.results.rows
                        if row.check_id == check_id and row.target == asset]
            if len(recorded) == 1:
                subjects.append(self._subject(SubjectRole.OUTCOME, recorded[0]))
            elif not recorded:
                subjects.append(WorkSubject(
                    role=SubjectRole.ASSIGNED, item=check_id, target=asset,
                ))
            # Several rows for one registered slot is the ownership conflict `assigned_result_slots`
            # refuses. A page an operator reads to decide what to do must still serve, so the slot
            # names no verdict here rather than naming one of them or raising the whole read.
        return subjects

    def _row(self, identity):
        """The one recorded verdict an identity names, or `None` where it names none."""
        if not identity:
            return None
        return next((row for row in self.results.rows if row.identity == identity), None)

    def _subject(self, role, row) -> WorkSubject:
        """One recorded verdict as the subject of work.

        The line carried is the decision trace's `summary`; its `conclusion` only where no summary
        was written, because a conclusion is often no more than the status word — which is what
        `DecisionTrace.conclusion_is_degenerate` exists to catch.
        """
        trace = self.decisions.get(row.identity)
        return WorkSubject(
            role=role, verdict_id=row.identity, item=row.item, target=row.target,
            status=_status(row.status),
            conclusion=kernel_mod.one_line(trace.summary or trace.conclusion, MAX_CONCLUSION_CHARS)
            if trace else "",
            blocking_precondition=row.blocking_precondition,
        )

