"""Having an inconclusive check answered again: when it is offered, what waits for it, and what is left behind."""

import json
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.domain.queue_control_models import QueueAction
from dastlib.workflow import engine as engine_mod, queue_descriptor
from dastlib.workflow.errors import JobConflict
from dastlib.workflow.handlers import AUDIT_HANDLER_ID
from dastlib.workflow.stage_facts import StageFacts

from tests.unit.test_queue_control import command
from tests.unit.test_workflow_dispatcher import (
    _advance,
    _answer_the_challenges,
    _answer_the_re_tests,
    _runs,
    _set_capacity,
    _settle_without_output,
    _settled_stage,
    _Stages,
    _store,
    _write_plan,
    _write_state,
)

CHECK = "row-floor-AUTH"


class _AnsweredRun:
    """A run whose one check answered, standing in the phase a test asks for."""

    def __init__(self, tmp_path):
        self.runs_dir, self.run_id = _runs(tmp_path)
        self._plan("pending")
        self.enter("6")
        self.store = _store(self.runs_dir)
        _settled_stage(self.store, self.run_id, "phase-2-selftest", phase="2")
        decision = _advance(self.store, self.run_id, _Stages(self.runs_dir, self.run_id))
        self.record("inconclusive")
        _settle_without_output(self.store, self.run_id, decision)
        self._plan("done")

    def _plan(self, status):
        _write_plan(self.runs_dir, self.run_id,
                    {"floor": [{"id": "AUTH", "skill": "checks:auth", "target": "h", "status": status}]})

    def enter(self, phase):
        _write_state(self.runs_dir, self.run_id, phase=phase, audit_done=True)

    def record(self, status, **stated):
        lacked = ["VPN access: every page answers 403."] if status == "inconclusive" else []
        Path(run_folder.check_results_file(self.runs_dir, self.run_id)).write_text(json.dumps([{
            "item": "auth", "status": status, "target": "h", "check_id": "AUTH", "reasoning": "seen",
            "blocking_precondition": lacked, **stated,
        }]), encoding="utf-8")

    def offered(self):
        rows = {row.item_id: row for row in self.store.queue_snapshot(self.run_id, limit=50).items}
        return rows[CHECK].allowed_actions

    def rerun(self, name=CHECK):
        self.store.control_queue(
            self.run_id, command(self.store, self.run_id, QueueAction.RERUN, item_id=name), actor="operator")

    def job(self, name=CHECK):
        return self.store.ledger(self.run_id).job(name)

    def queued(self, queue_name):
        return [job for job in self.store.ledger(self.run_id).jobs if job.queue_name == queue_name]

    def mint(self):
        engine_mod._mint_derived_queue_jobs(
            self.store, self.run_id, "8", StageFacts(), mode="unattended", load_spec=None)

    def settle(self, name):
        _settle_without_output(self.store, self.run_id, self.store.claim(self.run_id, "runner", job_id=name))

    def write_report(self):
        self.mint()
        (report,) = self.queued("report")
        self.settle(report.job_id)
        return report.job_id


@pytest.fixture
def run(tmp_path):
    return _AnsweredRun(tmp_path)


@pytest.mark.parametrize(("phase", "offered"), [("6", True), ("7", True), ("7b", True), ("8", True), ("9", False)])
def test_a_check_is_run_again_only_until_cleanup(run, phase, offered):
    run.enter(phase)

    assert run.offered() == ([QueueAction.RERUN] if offered else [])
    if not offered:
        with pytest.raises(JobConflict, match="report phase closes"):
            run.rerun()


def test_a_check_is_not_run_again_once_the_run_exports_and_audits(run):
    run.enter("8")
    _settled_stage(run.store, run.run_id, AUDIT_HANDLER_ID, phase="8")

    assert run.offered() == []
    with pytest.raises(JobConflict, match="exporting and auditing"):
        run.rerun()


@pytest.mark.parametrize("status", ["safe", "vuln"])
def test_a_settled_verdict_is_not_asked_again(run, status):
    run.record(status)

    assert QueueAction.RERUN not in run.offered()
    with pytest.raises(JobConflict, match="inconclusive"):
        run.rerun()


def test_a_check_run_again_starts_over_and_offers_nothing_until_it_is_answered(run):
    before = run.job()
    run.rerun()

    job = run.job()
    assert (job.status, job.session_attempt, job.wave, job.attempt) == ("pending", 0, 0, before.attempt)
    assert run.offered() == []
    with pytest.raises(JobConflict, match="being run again"):
        run.store.control_queue(
            run.run_id, command(run.store, run.run_id, QueueAction.CANCEL, item_id=CHECK), actor="operator")


def test_a_report_not_yet_started_is_raised_anew_from_the_new_verdict(run):
    run.enter("8")
    run.mint()
    assert run.queued("report")

    run.rerun()
    run.mint()
    assert run.queued("report") == []

    run.record("safe")
    run.settle(CHECK)
    run.mint()
    assert run.queued("report") == []


def test_a_report_handed_out_before_waits_for_the_check(run):
    run.enter("8")
    run.mint()
    _set_capacity(run.runs_dir, run.run_id, 3)
    (report,) = run.queued("report")
    claim = run.store.claim(run.run_id, "runner", job_id=report.job_id)

    assert run.offered() == []
    with pytest.raises(JobConflict, match="verdict is running"):
        run.rerun()

    run.store.requeue(run.run_id, report.job_id, claim_token=claim.claim_token)
    run.rerun()
    with pytest.raises(JobConflict, match="run again"):
        run.store.claim(run.run_id, "runner", job_id=report.job_id)
    run.settle(CHECK)
    assert run.store.claim(run.run_id, "runner", job_id=report.job_id)


def test_a_finished_report_is_written_again_once_from_the_new_verdict(run):
    run.enter("8")
    report = run.write_report()

    run.rerun()
    run.mint()
    assert run.job(report).status == "completed"

    run.record("vuln")
    run.settle(CHECK)
    run.mint()
    assert run.job(report).status == "completed"  # the new finding is challenged and re-tested first
    _answer_the_challenges(run.store, run.run_id)
    run.mint()
    _answer_the_re_tests(run.store, run.run_id)
    run.mint()
    assert run.job(report).status == "pending"

    run.settle(report)
    run.mint()
    assert run.job(report).status == "completed"


def test_a_production_re_test_run_again_renews_the_report_and_not_the_verification(run):
    """The report states what production answered; the verification of the finding was given without it."""
    run.enter("8")
    run.record("vuln")
    run.mint()
    _answer_the_challenges(run.store, run.run_id)
    run.mint()
    _answer_the_re_tests(run.store, run.run_id)
    results = Path(run_folder.check_results_file(run.runs_dir, run.run_id))
    results.write_text(results.read_text(encoding="utf-8").replace("not-tested", "inconclusive"), encoding="utf-8")
    report = run.write_report()
    (verification,), (re_test,) = run.queued("verify"), run.queued("prodval")

    run.rerun(re_test.job_id)
    run.settle(re_test.job_id)
    run.mint()

    assert (run.job(report).status, run.job(verification.job_id).status) == ("pending", "completed")


def _lose_every_attempt(run, name=CHECK, *, recording=""):
    """Spend a job's attempts; with `recording`, the check's last one stored that verdict before it failed."""
    while not run.job(name).spent_its_bound:
        if run.job(name).status == "failed":
            run.store.requeue(run.run_id, name)
        claim = run.store.claim(run.run_id, "runner", job_id=name)
        if recording:
            run.record(recording, publication={
                "author": CHECK, "attempt": claim.attempt, "revision": claim.attempt})
        run.store.fail(run.run_id, name, claim.claim_token, {"outcome": "failed", "detail": "lost"})


def test_a_report_that_failed_for_good_is_written_in_a_new_session_from_the_new_verdict(run):
    run.enter("8")
    run.mint()
    (report,) = run.queued("report")
    _lose_every_attempt(run, report.job_id)
    run.mint()
    assert run.job(report.job_id).status == "failed"

    run.rerun()
    run.settle(CHECK)
    run.mint()

    written_again = run.job(report.job_id)
    assert (written_again.status, written_again.session_attempt, written_again.failed_attempts) == ("pending", 0, 0)


def test_a_check_that_recorded_its_new_verdict_and_then_failed_counts_as_answered(run):
    run.enter("8")
    report = run.write_report()
    run.rerun()

    _lose_every_attempt(run, recording="vuln")
    run.store.settle_unanswered_reruns(run.run_id, research_over=False)
    run.mint()
    _answer_the_challenges(run.store, run.run_id)
    run.mint()
    _answer_the_re_tests(run.store, run.run_id)
    run.mint()

    assert (run.job().status, run.job(report).status) == ("completed", "pending")


def test_a_check_nobody_could_answer_again_keeps_its_verdict_and_its_report(run):
    run.enter("8")
    report = run.write_report()
    owed = run.store.required_jobs_open(run.run_id)
    run.rerun()

    _lose_every_attempt(run)
    run.store.settle_unanswered_reruns(run.run_id, research_over=False)
    run.mint()

    assert (run.job().status, run.job(report).status) == ("completed", "completed")
    assert run.store.required_jobs_open(run.run_id) == owed
    assert run.offered() == [QueueAction.RERUN]


def test_a_check_still_waiting_when_cleanup_starts_is_not_handed_out(run):
    run.rerun()
    run.store.settle_unanswered_reruns(run.run_id, research_over=True)

    assert run.job().status == "completed"


def test_the_card_leads_with_what_an_inconclusive_check_lacked(run):
    def card():
        rows = {row.item_id: row for row in run.store.queue_snapshot(run.run_id, limit=50).items}
        return {group.heading.id: group for section in rows[CHECK].presentation.sections for group in section.groups}

    lacking = card()
    assert [fact.text for entry in lacking["missing"].entries for fact in entry.facts] == [
        "VPN access: every page answers 403."]
    assert (lacking["missing"].display, lacking["conclusion"].display) == ("note", "closed")

    run.record("safe")
    settled = card()
    assert "missing" not in settled
    assert settled["conclusion"].display == "open"


def test_every_place_a_card_names_has_fields_the_descriptor_lists(run):
    listed = queue_descriptor.build(
        run_id=run.run_id, run_state="running", capabilities=(), poll_interval_seconds=5, session_capacity=1,
        enum_values={},
    ).card_fields
    named = {group.row_fields for row in run.store.queue_snapshot(run.run_id, limit=50).items
             for section in row.presentation.sections for group in section.groups if group.row_fields}

    assert named == {"attempts", "assignment"}
    assert [field.name for field in listed["attempts"]] == [
        "executor", "agent_contract", "sessions", "session_count", "tokens"]
    assert all(listed.values())
