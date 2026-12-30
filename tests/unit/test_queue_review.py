"""How a run's proposed checks and overlapping verdicts are settled between its phases."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.domain.queue_review_models import QuestionRuling
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import ScopePublication, WorkflowJob
from dastlib.findings import check_publication, run_insights
from dastlib.workflow import (
    agent_check_admission,
    agent_input_context,
    agent_input_projection,
    agent_result,
    queue_review,
)
from dastlib.workflow.agent_input_context import check_overlap

from tests.conftest import check_handout, instance_layout, register_plan_rows
from tests.unit import test_production_jobs as prepared_runs
from tests.unit.test_production_jobs import run as prepared_run  # noqa: F401 - pytest finds the run fixture here
from tests.unit.test_queue_control import ASSET, arm, queue  # noqa: F401 - pytest finds the run fixture here


def _section(row, title):
    (section,) = [section for section in row.presentation.sections if section.title == title]
    return section


@pytest.fixture
def run(queue, tmp_path):  # noqa: F811 - pytest injects the imported fixture by name
    """A Phase 6 run with no work open, room for two checks and a way to propose, record and answer."""
    store, run_id = queue
    held = store.claim(run_id, "worker", job_id="research")
    store.complete(run_id, "research", held.claim_token, {"outcome": "settled"})
    arm(store, run_id, max_per_run=2)
    return _Run(store, run_id, instance_layout(tmp_path, runs_dir=store.runs_dir))


class _Run:
    def __init__(self, store, run_id, layout):
        self.store, self.run_id, self.layout = store, run_id, layout

    def propose(self, *objectives):
        jobs = [agent_check_admission.proposed_check(
            self.store, parent_job_id="research", objective=text, skill="idor", scope=[ASSET], inputs=["account"],
        ) for text in objectives]
        self.store.add_scope_relations_and_jobs(self.run_id, ScopePublication(jobs=tuple(jobs)))
        return [job.job_id for job in jobs]

    def record(self, **statuses):
        register_plan_rows(Path(self.store.runs_dir) / self.run_id, *statuses)
        path = Path(run_folder.check_results_file(self.store.runs_dir, self.run_id))
        path.write_text(json.dumps([
            {"check_id": name, "target": ASSET, "item": name, "status": status, "reasoning": f"{name} was observed"}
            for name, status in statuses.items()
        ]), encoding="utf-8")
        return [row.identity for row in self.results().rows]

    def results(self):
        return check_publication.recorded_results(self.store.runs_dir, self.run_id)

    def advance(self, phase=RunPhase.DEPTH):
        return queue_review.advance(self.store, self.run_id, phase)

    def review(self):
        """Hand out the review the run minted."""
        job = next(job for job in self.store.ledger(self.run_id).jobs
                   if job.agent_contract == "queue-review" and job.status == "pending")
        return self.store.claim(self.run_id, "runner", job_id=job.job_id)

    def context(self, claim):
        """What the review is handed."""
        return agent_input_projection.project_queue_review(agent_input_context._Projection(
            runs_dir=self.store.runs_dir, run_id=self.run_id, project_root="", reports_dir="", boundary=(),
            target_spec=None,
        ), claim).context

    def answer(self, claim, *, questions=(), verdicts=(), context=None):
        packet = check_handout(self.store.runs_dir, self.run_id, claim).model_copy(update={
            "prepared_context": (context or self.context(claim)).model_dump(mode="json")})
        decision = agent_result.HeldAgentDecision(
            run_id=self.run_id, job_id=claim.job_id, attempt=claim.attempt, claim_token=claim.claim_token,
            agent_contract=claim.agent_contract, agent_input=packet.model_dump_json(),
            work_order=WorkflowJob(required_outputs=()),
        )
        handed_out = Path(run_folder.agent_input_file(
            self.store.runs_dir, self.run_id, claim.job_id, claim.attempt))
        handed_out.parent.mkdir(parents=True, exist_ok=True)
        handed_out.write_text(decision.agent_input, encoding="utf-8")
        return agent_result.apply_agent_result(layout=self.layout, decision=decision, raw_result={
            "run_id": self.run_id, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": "completed",
            "payload": {"questions": list(questions), "verdicts": list(verdicts)},
        })

    def waiting(self):
        return [row.proposal.job_id for row in self.store.ledger(self.run_id).waiting_questions]

    def admitted(self):
        return [job.job_id for job in self.store.ledger(self.run_id).jobs if job.origin == "agent"]


def _new(question, grounds="lead", **fields):
    return {"question": question, "title": f"title of {question}", "decision": "new", "grounds": grounds,
            "reason": "seen in the response", **fields}


def _unrelated(verdict_id):
    return {"verdict_id": verdict_id, "relations": []}


def _relation(verdict_id, *, refuted=False, remaining=""):
    return {"verdict_id": verdict_id, "subject": "the open console", "refuted": refuted, "remaining": remaining,
            "reason": "one console behind both names"}


def test_questions_are_admitted_by_what_was_seen_and_the_rest_wait(run):
    """What cannot be settled now goes last, whatever was seen; then a seen defect outranks a lead, and a lead
    untouched coverage. The check limit decides how many are admitted."""
    coverage, blocked, lead, defect = run.propose("untouched area", "needs an admin", "odd answer", "seen defect")
    assert run.advance()
    run.answer(run.review(), questions=[
        _new(coverage, "coverage"), _new(blocked, "defect", obstacle="no admin account"), _new(lead),
        _new(defect, "defect"),
    ])

    assert run.advance()

    assert run.admitted() == [defect, lead]
    assert run.waiting() == [coverage, blocked]


def test_a_repeated_or_answered_question_gets_no_check(run):
    settled, other = run.record(FLOOR="safe", ALIAS="vuln")
    arm(run.store, run.run_id, max_per_run=4)  # both recorded checks count against the limit
    kept, repeat, answered = run.propose("read another tenant's object", "the same, reworded", "is the floor safe")
    assert run.advance()
    run.answer(run.review(), questions=[
        _new(kept), {**_new(repeat), "decision": "duplicate", "refs": [kept]},
        {**_new(answered), "decision": "answered", "refs": [settled], "settled_by": "FLOOR was observed"},
    ], verdicts=[_unrelated(settled), _unrelated(other)])

    run.advance()

    assert (run.admitted(), run.waiting()) == ([kept], [])


@pytest.mark.parametrize("flaw", [
    "left out", "answered without its sentence", "answered by what settled nothing", "duplicate of nothing kept",
    "without a title"])
def test_an_unusable_review_is_returned_with_the_reason_and_changes_nothing(run, flaw):
    settled, open_ended = run.record(FLOOR="safe", ALIAS="inconclusive")
    first, second = run.propose("one", "another")
    assert run.advance()
    answers = {
        "left out": [_new(first)],
        "answered without its sentence": [_new(first), {**_new(second), "decision": "answered", "refs": [settled]}],
        "answered by what settled nothing": [_new(first), {
            **_new(second), "decision": "answered", "refs": [open_ended], "settled_by": "ALIAS was observed"}],
        "duplicate of nothing kept": [_new(first), {**_new(second), "decision": "duplicate", "refs": ["gone"]}],
        "without a title": [_new(first), {**_new(second), "title": " "}],
    }[flaw]

    with pytest.raises(agent_result.AgentResultInvalid, match=second):
        run.answer(run.review(), questions=answers, verdicts=[_unrelated(settled), _unrelated(open_ended)])

    assert run.waiting() == [first, second]


def test_a_failed_review_holds_nothing_back_and_is_not_repeated(run):
    """The questions then run in the order they were asked, and no second review of the same ones is minted."""
    asked = run.propose("one", "another", "a third")
    assert run.advance()
    claim = run.review()
    run.store.fail(run.run_id, claim.job_id, claim.claim_token, {"error": "the session died"})

    assert run.advance()

    assert run.admitted() == asked[:2]
    assert not run.advance()


def test_the_review_ends_once_everything_was_read(run):
    first, second = run.record(FLOOR="vuln", ALIAS="vuln")
    assert run.advance()
    run.answer(run.review(), verdicts=[_unrelated(first), _unrelated(second)])

    assert not run.advance()


@pytest.mark.parametrize("phase", ["4", "9"])
def test_no_review_runs_before_the_planned_checks_or_during_cleanup(run, phase):
    run.propose("one")

    assert not run.advance(phase)


def test_one_finding_of_two_verdicts_is_reported_by_the_one_the_review_names(run):
    first, second = run.record(FLOOR="vuln", ALIAS="vuln")
    assert run.advance()
    run.answer(run.review(), verdicts=[_unrelated(first), {"verdict_id": second, "relations": [_relation(first)]}])

    results = run.results()
    assert [row.identity for row in results.rows if results.owes_report(row)] == [second]


def test_a_later_weaker_verdict_is_left_to_the_one_an_earlier_review_read(run):
    """The verdict that establishes more owns the report, whichever of them was recorded first."""
    strong, other = run.record(FLOOR="vuln", ALIAS="vuln")
    assert run.advance()
    run.answer(run.review(), verdicts=[_unrelated(strong), _unrelated(other)])
    *_, weak = run.record(FLOOR="vuln", ALIAS="vuln", LATER="inconclusive")
    assert run.advance()
    claim = run.review()

    with pytest.raises(agent_result.AgentResultInvalid, match="unknown"):
        run.answer(claim, verdicts=[_unrelated(weak), {"verdict_id": strong, "relations": [_relation("unknown")]}])
    run.answer(claim, verdicts=[_unrelated(weak), {"verdict_id": strong, "relations": [_relation(weak)]}])

    results = run.results()
    assert not results.owes_report(results.select(verdict_id=weak))
    rows = {row.item_id: row for row in run.store.queue_snapshot(run.run_id, limit=50).items}
    section = _section(rows[claim.job_id], "Decisions")
    assert [group.heading.id for group in section.groups] == ["merged"]


@pytest.mark.parametrize("step", ["record_question_reviews", "complete"])
def test_a_review_cut_short_while_it_was_applied_is_finished_without_a_second_answer(run, monkeypatch, step):
    """The accepted answer is applied again from the start, over whatever part of it already holds."""
    settled, other = run.record(FLOOR="vuln", ALIAS="vuln")
    arm(run.store, run.run_id, max_per_run=4)
    kept, repeat = run.propose("read another tenant's object", "the same, reworded")
    assert run.advance()
    claim = run.review()
    with monkeypatch.context() as patched:
        def broken(*_args, **_kwargs):
            raise OSError("the disk was full")

        patched.setattr(type(run.store), step, broken)
        run.answer(claim, questions=[_new(kept), {**_new(repeat), "decision": "duplicate", "refs": [kept]}],
                   verdicts=[_unrelated(other), {"verdict_id": settled, "relations": [_relation(other)]}])

    assert agent_result.replay_agent_result(layout=run.layout, run_id=run.run_id, job_id=claim.job_id) == "completed"

    assert run.waiting() == [kept]
    assert len(run.results().select(verdict_id=other).ceded) == 1


def test_a_refuted_finding_keeps_its_report_until_verification_rules(run):
    first, second = run.record(FLOOR="inconclusive", ALIAS="safe")
    assert run.advance()
    run.answer(run.review(), verdicts=[
        _unrelated(first), {"verdict_id": second, "relations": [_relation(first, refuted=True)]},
    ])

    results = run.results()
    finding = results.select(verdict_id=first)
    assert results.owes_report(finding)
    assert [row.identity for row in results.refuted_by(finding)] == [second]


def test_a_review_cannot_leave_a_finding_with_no_report(run):
    first, second = run.record(FLOOR="vuln", ALIAS="vuln")
    assert run.advance()

    with pytest.raises(agent_result.AgentResultInvalid, match="nothing would be left to report"):
        run.answer(run.review(), verdicts=[
            {"verdict_id": first, "relations": [_relation(second)]},
            {"verdict_id": second, "relations": [_relation(first)]},
        ])


def test_the_queue_shows_every_decision_with_its_reason(run):
    """A repeat gets no check, so the review's own row is where a reader still finds it, with its full text. A
    question that has a row is linked by its short title; its text, often a page long, stays in that row."""
    first, second = run.record(FLOOR="vuln", ALIAS="vuln")
    arm(run.store, run.run_id, max_per_run=4)  # both recorded checks count against the limit
    kept, repeat = run.propose("read another tenant's object", "the same, reworded")
    assert run.advance()
    claim = run.review()
    run.answer(claim, questions=[_new(kept, refs=[second]), {**_new(repeat), "decision": "duplicate", "refs": [kept]}],
               verdicts=[_unrelated(first), {"verdict_id": second, "relations": [_relation(first)]}])
    run.advance()

    rows = {row.item_id: row for row in run.store.queue_snapshot(run.run_id, limit=50).items}

    section = _section(rows[claim.job_id], "Decisions")
    shown = {group.heading.id: [entry.title for entry in group.entries] for group in section.groups}
    assert shown == {
        "added": [f"title of {kept}"], "not-needed": [f"title of {repeat}"], "merged": ["the open console"],
    }
    texts = {group.heading.id: [fact.text for entry in group.entries for fact in entry.facts]
             for group in section.groups}
    assert "the same, reworded" in texts["not-needed"]
    assert "read another tenant's object" not in texts["added"]
    linked = [link.item_id for group in section.groups for entry in group.entries
              for fact in entry.facts for link in fact.links]
    assert linked.count(kept) == 2
    assert {link.label for group in section.groups for entry in group.entries for fact in entry.facts
            for link in fact.links if link.item_id == kept} == {f"title of {kept}"}
    assert set(linked) <= set(rows)
    (group,) = _section(rows[kept], "Why this check").groups
    assert (group.heading, [entry.title for entry in group.entries]) == (None, [""])


def test_an_admitted_check_is_handed_the_verdicts_the_review_named_on_any_host(run):
    first, _second = run.record(FLOOR="vuln", ALIAS="safe")
    arm(run.store, run.run_id, max_per_run=4)
    (kept,) = run.propose("the same code on another host")
    assert run.advance()
    run.answer(run.review(), questions=[_new(kept, refs=[first])], verdicts=[_unrelated(first), _unrelated(_second)])
    run.advance()
    ledger = run.store.ledger(run.run_id).model_dump(mode="json")

    overlap = check_overlap(run.results().to_list(), ledger, ["https://elsewhere.example"], kept)

    assert [row.verdict_id for row in overlap.related] == [first]
    assert overlap.recorded == ()


def test_the_run_shows_how_the_checks_of_each_kind_of_grounds_ended(run):
    seen, area = run.propose("seen defect", "untouched area")
    arm(run.store, run.run_id, max_per_run=1)
    assert run.advance()
    run.answer(run.review(), questions=[_new(seen, "defect"), _new(area, "coverage")])
    run.advance()
    Path(run_folder.check_results_file(run.store.runs_dir, run.run_id)).write_text(json.dumps([
        {"check_id": seen, "target": ASSET, "item": "seen defect", "status": "vuln", "reasoning": "it reproduces"},
    ]), encoding="utf-8")

    outcomes = run_insights.question_outcomes(run.store.runs_dir, run.run_id)

    assert [(row.grounds, row.asked, row.checked, row.verdicts) for row in outcomes] == [
        ("defect", 1, 1, {"vuln": 1}), ("coverage", 1, 0, {}),
    ]


def test_a_waiting_question_names_its_phase_and_is_no_job_of_it(run):
    before = run.store.queue_snapshot(run.run_id, limit=50).presentation.phases
    (asked,) = run.propose("an odd answer")

    page = run.store.queue_snapshot(run.run_id, limit=50)

    (row,) = [row for row in page.items if row.item_id == asked]
    assert (row.phase, row.status) == ("6", "question-waiting")
    assert page.presentation.phases == before
    assert {entry.id: entry.value for entry in page.presentation.collections}["proposal"] == 1


@pytest.mark.parametrize("flaw", ["itself", "an unrecorded verdict", "a disagreement on what remains"])
def test_a_relation_the_run_cannot_act_on_is_returned_with_the_verdict_it_names(run, flaw):
    first, second, third = run.record(FLOOR="vuln", ALIAS="vuln", LATER="vuln")
    assert run.advance()
    related = {
        "itself": {first: [_relation(first)]},
        "an unrecorded verdict": {first: [_relation("no-such-verdict")]},
        "a disagreement on what remains": {
            second: [_relation(first)], third: [_relation(first, remaining="the exposed version")]},
    }[flaw]

    with pytest.raises(agent_result.AgentResultInvalid, match=first):
        run.answer(run.review(), verdicts=[
            {"verdict_id": name, "relations": related.get(name, [])} for name in (first, second, third)])

    assert all(row.ceded == [] for row in run.results().rows)


def test_a_waiting_question_the_run_can_no_longer_ask_does_not_hold_the_others(run):
    lost, other = run.propose("on an asset that left the engagement", "another question")
    assert run.advance()
    run.answer(run.review(), questions=[_new(lost, "defect"), _new(other, "coverage")])
    scoped = Path(run_folder.scoped_assets_file(run.store.runs_dir, run.run_id))
    scoped.parent.mkdir(parents=True, exist_ok=True)
    scoped.write_text(json.dumps({"all": [ASSET]}), encoding="utf-8")
    with run.store._ledger_lock(run.run_id):
        ledger = run.store._load_ledger(run.run_id)
        next(row for row in ledger.rejected_proposals if row.proposal.job_id == lost).proposal.scope = ["https://gone.example"]
        run.store._write_ledger(run.run_id, ledger)

    run.advance()

    assert run.admitted() == [other]
    assert run.waiting() == []
    assert not run.advance()


def test_a_later_review_is_handed_only_what_is_new_beside_what_was_read_before(run):
    """The earlier verdicts are there to relate to, and a carried question comes with what its review learned."""
    first, second = run.record(FLOOR="vuln", ALIAS="safe")
    assert run.advance()
    run.answer(run.review(), verdicts=[_unrelated(first), _unrelated(second)])
    *_, third = run.record(FLOOR="vuln", ALIAS="safe", LATER="inconclusive")
    (asked,) = run.propose("an odd answer")
    run.store.record_question_reviews(run.run_id, [QuestionRuling(
        question=asked, title="An odd answer", decision="new", grounds="lead", obstacle="no admin account",
        reason="as observed")])
    assert run.advance()

    packet = run.context(run.review())

    assert [row.verdict_id for row in packet.verdicts] == [third]
    assert {row.verdict_id for row in packet.earlier_verdicts} == {first, second}
    assert [(row.question, row.earlier_review.obstacle) for row in packet.questions] == [(asked, "no admin account")]


def test_a_question_an_operator_admitted_meanwhile_is_not_asked_of_the_review(run):
    """The answer is judged by what the session was handed, not by what the run holds when it answers."""
    taken, asked = run.propose("the operator wants this now", "an odd answer")
    assert run.advance()
    claim = run.review()
    with run.store._ledger_lock(run.run_id):
        ledger = run.store._load_ledger(run.run_id)
        row = next(row for row in ledger.rejected_proposals if row.proposal.job_id == taken)
        ledger.rejected_proposals[ledger.rejected_proposals.index(row)] = row.admitted(taken, now=run.store.now())
        run.store._write_ledger(run.run_id, ledger)

    run.answer(claim, questions=[_new(asked)])

    assert run.waiting() == [asked]


def test_a_later_review_cannot_relate_two_verdicts_again(run):
    """The same subject in other words would have both reports written again for nothing, and another subject dropped
    without a word would be counted as reported while no report states it."""
    left, keeper = run.record(FLOOR="vuln", ALIAS="vuln")
    assert run.advance()
    run.answer(run.review(), verdicts=[
        _unrelated(left), {"verdict_id": keeper, "relations": [_relation(left, remaining="the second defect")]}])
    recorded = [row.model_dump(exclude_unset=True) for row in run.results().rows]
    register_plan_rows(Path(run.store.runs_dir) / run.run_id, "LATER")
    Path(run_folder.check_results_file(run.store.runs_dir, run.run_id)).write_text(json.dumps([
        *recorded, {"check_id": "LATER", "target": ASSET, "item": "LATER", "status": "safe", "reasoning": "closed"},
    ]), encoding="utf-8")
    later = run.results().rows[-1].identity
    assert run.advance()
    claim = run.review()

    with pytest.raises(agent_result.AgentResultInvalid, match="earlier review already left"):
        run.answer(claim, verdicts=[_unrelated(later), {
            "verdict_id": keeper, "relations": [{**_relation(left), "subject": "the second defect"}]}])
    run.answer(claim, verdicts=[_unrelated(later)])

    results = run.results()
    assert [row.subject for row in results.select(verdict_id=left).ceded] == ["the open console"]
    assert results.owes_report(results.select(verdict_id=left))


def test_a_stopped_run_starts_no_review(run):
    run.propose("one")
    Path(run_folder.stop_sentinel_file(run.store.runs_dir, run.run_id)).write_text("", encoding="utf-8")

    assert not run.advance()
    assert len(run.waiting()) == 1


def test_the_card_tells_a_waiting_question_and_a_disputed_finding_apart_from_settled_ones(run):
    finding, refuting = run.record(FLOOR="vuln", ALIAS="safe")
    (asked,) = run.propose("an odd answer")
    assert run.advance()
    claim = run.review()
    run.answer(claim, questions=[{**_new(asked), "obstacle": "no admin account"}], verdicts=[
        _unrelated(finding), {"verdict_id": refuting, "relations": [_relation(finding, refuted=True)]}])
    assert not run.advance()  # the two recorded checks took the run's whole allowance

    rows = {row.item_id: row for row in run.store.queue_snapshot(run.run_id, limit=50).items}

    section = _section(rows[claim.job_id], "Decisions")
    shown = {group.heading.id: [fact.text for entry in group.entries for fact in entry.facts]
             for group in section.groups}
    assert set(shown) == {"waiting", "disputed"}
    assert "no admin account" in shown["waiting"]


def test_a_review_settles_against_the_packet_the_host_built_for_it(prepared_run, tmp_path):  # noqa: F811
    store, run_id = prepared_run.store, prepared_runs.RUN_ID
    path = Path(run_folder.check_results_file(store.runs_dir, run_id))
    (known,) = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps([known, {**known, "item": "SECOND", "check_id": "SECOND"}]), encoding="utf-8")
    assert queue_review.advance(store, run_id, RunPhase.DEPTH)
    (review,) = [job for job in store.ledger(run_id).jobs if job.agent_contract == "queue-review"]
    with store._ledger_lock(run_id):
        ledger = store._load_ledger(run_id)
        store._job(ledger, prepared_run.claim.job_id).status = "completed"
        store._write_ledger(run_id, ledger)
    prepared_run.claim = store.claim(run_id, "runner", job_id=review.job_id)
    layout = instance_layout(tmp_path, runs_dir=store.runs_dir)
    decision = agent_result.HeldAgentDecision(
        run_id=run_id, job_id=review.job_id, attempt=prepared_run.claim.attempt,
        claim_token=prepared_run.claim.claim_token, agent_contract=review.agent_contract,
        agent_input=prepared_runs._invocation(prepared_run).agent_input, work_order=WorkflowJob(required_outputs=()),
    )

    assert agent_result.apply_agent_result(layout=layout, decision=decision, raw_result={
        "run_id": run_id, "job_id": review.job_id, "attempt": decision.attempt, "outcome": "completed",
        "payload": {"questions": [], "verdicts": [{"verdict_id": name, "relations": []} for name in review.inputs]},
    }) == "completed"
