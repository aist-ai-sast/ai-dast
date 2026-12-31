"""A run teaching the shared checks in its last phase: the real dispatcher, result path and library repository."""

import dataclasses
import datetime
import json
import os
import pathlib
import subprocess
import types

import pytest
from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import agent_execution_models as execution_models
from dastlib.domain.workflow_models import FailureCause
from dastlib.org_config import LibrarySettings
from dastlib.registry.targets import TargetSpec
from dastlib.run import operator_actions
from dastlib.run.check_growth import AUDIT_ROUNDS, GrowthStore, Outcome
from dastlib.run.check_library import CheckLibrary
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import (
    agent_input,
    agent_result as agent_result_mod,
    engine as engine_mod,
    facts as facts_mod,
    growth_jobs,
)
from dastlib.workflow.agent_result_models import AgentResultInvalid
from dastlib.workflow.handlers import StageCallable
from pydantic import ValidationError

from tests.conftest import check_handout, instance_layout, workflow_store as _store
from tests.unit.test_workflow_dispatcher import _advance, _runs, _set_capacity, _settled_stage, _Stages, _write_state

DEFECT = {"question": "Q3", "detail": "a guessed route", "quote": "/api/items",
          "required_change": "derive the route list from endpoint-discovery"}


def _git(directory, *arguments):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.test", *arguments], cwd=directory,
                          check=True, capture_output=True, text=True).stdout


@pytest.fixture(autouse=True)
def github(tmp_path, monkeypatch):
    """GitHub's client, holding whether the pull request is open: `requests` lists each one it opened."""
    requests = tmp_path / "pull-requests"
    requests.write_text("", encoding="utf-8")
    client = tmp_path / "bin" / "gh"
    client.parent.mkdir()
    client.write_text(f"""#!/bin/sh
case "$2" in
  list) wc -l < "{requests}" | tr -d ' ' ;;
  create) echo opened >> "{requests}" ;;
esac
""", encoding="utf-8")
    client.chmod(0o755)
    (tmp_path / "credentials.json").write_text(
        '{"checks-publisher": {"secret": "unused by a local remote"}}', encoding="utf-8")
    monkeypatch.setenv("PATH", f"{client.parent}:{os.environ['PATH']}")
    return requests


LIBRARY_STAGE = "phase-9-check-library"
TECHNIQUE = {"technique": "an encoded slash passes the filter", "section": "# xss", "left_out": ""}


class _GrowingRun:
    """A run whose closer handed in one lesson for each named check, beside the library they belong to."""

    def __init__(self, tmp_path, *skills):
        self.root = tmp_path
        self.runs_dir, self.run_id = _runs(tmp_path)
        _write_state(self.runs_dir, self.run_id, phase="9", audit_done=True)
        _set_capacity(self.runs_dir, self.run_id, 3)
        self.store = _store(self.runs_dir)
        _settled_stage(self.store, self.run_id, "phase-8-audit", phase="8")
        _settled_stage(self.store, self.run_id, engine_mod.SKILL_GROWTH_JOB, phase="9")
        self.stages, self.announced = _Stages(self.runs_dir, self.run_id), []
        self.stages.callables[StageCallable.EXCHANGE_CHECKS] = lambda: growth_jobs.exchange(
            self.growths, self.library,
            announce=lambda _operation, message, **_level: self.announced.append(message))
        self.stages.callables[engine_mod.REFRESH_ARTIFACT_FACTS] = lambda facts: setattr(
            facts, "checks_await_library", facts_mod.checks_await_library(str(self.runs_dir), self.run_id))
        self.remote = tmp_path / "library.git"
        _git(tmp_path, "init", "--quiet", "--bare", "--initial-branch=main", str(self.remote))
        checks = tmp_path / ".claude" / "commands" / "checks"
        _git(tmp_path, "clone", "--quiet", str(self.remote), str(checks))
        _git(checks, "checkout", "--quiet", "-B", "main")
        for skill in skills:
            (checks / f"{skill}.md").write_text(f"# {skill}\n", encoding="utf-8")
        _git(checks, "add", ".")
        _git(checks, "commit", "--quiet", "-m", "checks")
        _git(checks, "push", "--quiet", "origin", "main")
        self.library = CheckLibrary(str(checks), LibrarySettings(
            accepted_branch="main", growth_branch="growth", author_name="Growth", author_email="g@example.test",
            credential_ref="checks-publisher"),
            str(tmp_path / "credentials.json"))
        kernel_mod.jdump(run_folder.check_results_file(str(self.runs_dir), self.run_id), [
            {"target": "qa.example.test", "item": "reflected input", "status": "vuln", "check_id": "XSS-1"}])
        kernel_mod.jdump(run_folder.skill_growth_file(str(self.runs_dir), self.run_id), {
            "version": 2, "run_id": self.run_id, "lessons": [
                {"skill": skill, "check_ids": ["XSS-1"], "lesson": "an encoded slash passes the filter"}
                for skill in skills]})
        self.growths = GrowthStore(str(self.runs_dir), self.run_id)

    def next(self):
        """The next decision about the checks; what a confirmed verdict owes besides is settled here."""
        while (decision := _advance(
                self.store, self.run_id, self.stages,
                closing=run_folder.stop_requested(str(self.runs_dir), self.run_id))).kind == "RUN_AGENT" and (
                decision.agent_contract not in ("skill-revision", "skill-audit")):
            self.store.fail(self.run_id, decision.job_id, decision.claim_token,
                            {"outcome": "failed", "detail": "not verified here"}, cause=FailureCause(terminal=True))
        return decision

    def later(self):
        """Let every retry delay of this run pass."""
        moment = datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=1)
        self.store.now = lambda: moment.isoformat()

    def handouts(self):
        """Every agent job until the run is done; no check needs as many as the ceiling."""
        for _handout in range(40):
            if (decision := self.next()).kind != "RUN_AGENT":
                assert decision.kind == "DONE"
                return
            yield decision
        raise AssertionError("the same work was handed out without end")

    def write(self, decision, text, techniques=(TECHNIQUE,)):
        skill = decision.work_order.skill
        pathlib.Path(self.growths.draft(decision.job_id, skill)).write_text(text, encoding="utf-8")
        self._settle(decision, {"addressed": ["added the encoded form"], "techniques": list(techniques)})

    def rule(self, decision, verdict):
        self._settle(decision, {"verdict": verdict, "reason": "read whole",
                                "defects": [DEFECT] if verdict == "reject" else []})

    def edited_by_a_person(self, **texts):
        """Change checks on the branch a person accepts to, outside any run."""
        person = self.root / "person"
        _git(self.root, "clone", "--quiet", str(self.remote), str(person))
        for skill, text in texts.items():
            (person / f"{skill}.md").write_text(text, encoding="utf-8")
        _git(person, "commit", "--quiet", "-am", "by hand")
        _git(person, "push", "--quiet", "origin", "HEAD:main")

    def published(self, skill):
        return _git(self.remote, "show", f"growth:{skill}.md")

    def context(self, decision):
        """What the engine puts before the session this decision hands out."""
        commands = self.root / ".claude" / "commands"
        (commands / "scenario-blackbox.md").write_text("# Scenario authority\n", encoding="utf-8")
        kernel_mod.jdump(self.runs_dir / self.run_id / "work" / "launch.json", {
            "run_id": self.run_id, "target": "typed-target", "prepared": {"tier": "test", "stand": "qa"}})
        (self.runs_dir / self.run_id / "activity.jsonl").touch()
        invocation = agent_input.build_agent_invocation(
            decision=decision, job=decision.work_order,
            target_spec=TargetSpec.from_mapping({"name": "typed-target", "scenario_type": "blackbox"}),
            runs_dir=str(self.runs_dir), project_root=str(self.root),
            scenario=types.SimpleNamespace(
                scenario_type="blackbox", contract=".claude/commands/scenario-blackbox.md"),
            session_read_boundary=(), redactor=ProjectRedactor((), ()))
        return json.loads(invocation.agent_input)["prepared_context"]

    def _settle(self, decision, payload):
        packet = check_handout(
            self.runs_dir, self.run_id, decision.work_order, prepared_context=self.context(decision))
        agent_result_mod.apply_agent_result(
            layout=instance_layout(self.root, runs_dir=self.runs_dir),
            decision={**decision.wire_dump(), "agent_input": packet.model_dump_json()},
            raw_result={"schema_version": 1, "run_id": self.run_id, "job_id": decision.job_id,
                        "attempt": decision.attempt, "outcome": "completed", "detail": "", "payload": payload})


def _side(decision):
    return decision.work_order.agent_contract if decision.kind == "RUN_AGENT" else decision.kind


def test_a_lesson_is_written_audited_corrected_and_published(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    author = run.next()
    assert _side(author) == "skill-revision"
    run.write(author, "# xss\nfirst\n")
    auditor = run.next()
    assert _side(auditor) == "skill-audit"
    run.rule(auditor, "reject")

    corrected = run.next()
    assert (corrected.job_id, corrected.session_attempt) == (author.job_id, author.session_attempt), (
        "the author answers in the session that wrote the text")
    run.write(corrected, "# xss\nsecond\n")
    run.rule(run.next(), "accept")

    assert run.next().kind == "DONE"
    assert run.published("xss") == "# xss\nsecond\n"
    assert run.stages.facts.teardown_complete, "the run closes once its checks are taught"


def test_checks_grow_side_by_side_and_each_is_published_when_it_is_accepted(tmp_path):
    run = _GrowingRun(tmp_path, "idor", "xss")
    first, second = run.next(), run.next()
    assert {first.work_order.skill, second.work_order.skill} == {"idor", "xss"}

    run.write(first, "learned\n")
    run.rule(run.next(), "accept")
    waiting = run.next()

    assert waiting.job_ids == (second.job_id,)
    assert run.published(first.work_order.skill) == "learned\n"


def test_an_audit_that_never_accepts_stops_after_its_rounds_and_publishes_nothing(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    audits = 0
    for decision in run.handouts():
        if _side(decision) == "skill-audit":
            audits += 1
            run.rule(decision, "reject")
        else:
            run.write(decision, f"attempt {audits}\n")

    assert audits == AUDIT_ROUNDS
    assert run.growths.begun("xss").outcome == Outcome.REJECTED
    assert "growth" not in _git(run.remote, "branch", "--list")


def test_an_author_that_cannot_finish_leaves_its_check_and_does_not_hold_the_others(tmp_path):
    run = _GrowingRun(tmp_path, "idor", "xss")
    for decision in run.handouts():
        if decision.work_order.skill == "xss":
            run.store.fail(run.run_id, decision.job_id, decision.claim_token,
                           {"outcome": "failed", "detail": "no answer"}, cause=FailureCause(terminal=True))
        elif _side(decision) == "skill-audit":
            run.rule(decision, "accept")
        else:
            run.write(decision, "learned\n")

    assert run.growths.begun("xss").outcome == Outcome.ABANDONED
    assert run.published("idor") == "learned\n"


def test_an_unchanged_draft_goes_back_to_its_author_before_an_audit_is_spent(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    author = run.next()

    with pytest.raises(AgentResultInvalid, match="unchanged"):
        run.write(author, "# xss\n")
    run.write(author, "# xss\nlearned\n")

    assert _side(run.next()) == "skill-audit"


def test_a_stopped_run_teaches_the_checks_nothing_further(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    pathlib.Path(run_folder.stop_sentinel_file(str(run.runs_dir), run.run_id)).write_text("")

    assert run.next().kind == "DONE"
    assert run.growths.records() == ()


def test_a_run_its_own_audit_did_not_pass_teaches_the_checks_nothing(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    _write_state(run.runs_dir, run.run_id, phase="9", audit_done=False)

    assert run.next().kind == "DONE"
    assert run.growths.records() == ()


def _refuse_pushes(run):
    refuse = run.remote / "hooks" / "pre-receive"
    refuse.parent.mkdir(exist_ok=True)
    refuse.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    refuse.chmod(0o755)
    return refuse


def test_an_accepted_text_the_library_did_not_take_is_published_after_the_delay(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    refuse = _refuse_pushes(run)
    run.write(run.next(), "# xss\nlearned\n")
    run.rule(run.next(), "accept")

    assert run.next().wait_reason == "retry-backoff"
    refuse.unlink()
    # The dispatcher itself, because `next` moves the clock past every delay.
    early = engine_mod.advance(run.store, run.run_id, callables=run.stages.callables, facts=run.stages.facts)
    assert early.wait_reason == "retry-backoff", "the library is asked before the delay is over"
    run.later()

    assert run.next().kind == "DONE"
    assert run.published("xss") == "# xss\nlearned\n"


def test_a_library_that_never_takes_the_text_costs_the_run_that_text_and_not_its_end(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    _refuse_pushes(run)
    run.write(run.next(), "# xss\nlearned\n")
    run.rule(run.next(), "accept")

    waits = 0
    while (decision := run.next()).kind == "WAIT_WORK":
        waits += 1
        assert waits < 20, "the library is asked without end"
        run.later()

    assert decision.kind == "DONE"
    assert not any(action.stage == LIBRARY_STAGE for action in operator_actions.records(
        str(run.runs_dir), run.run_id)), "a run that does not depend on the library asks nothing of its operator"
    kept = run.growths.begun("xss")
    assert (kept.outcome, kept.text) == (Outcome.OPEN, "# xss\nlearned\n")


def test_a_review_request_that_failed_is_made_again_for_the_same_commit(tmp_path, github):
    run = _GrowingRun(tmp_path, "xss")
    client = tmp_path / "bin" / "gh"
    working = client.read_text(encoding="utf-8")
    client.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    run.write(run.next(), "# xss\nlearned\n")
    run.rule(run.next(), "accept")
    assert run.next().kind == "WAIT_WORK"

    client.write_text(working, encoding="utf-8")
    run.later()

    assert run.next().kind == "DONE"
    assert github.read_text(encoding="utf-8") == "opened\n"
    assert _git(run.remote, "rev-list", "--count", "main..growth").strip() == "1"


def test_a_stop_during_growth_hands_out_nothing_that_was_waiting(tmp_path):
    run = _GrowingRun(tmp_path, "idor", "xss")
    _set_capacity(run.runs_dir, run.run_id, 1)
    held = run.next()
    assert run.next().kind == "WAIT_WORK"
    pathlib.Path(run_folder.stop_sentinel_file(str(run.runs_dir), run.run_id)).write_text("")
    run.store.fail(run.run_id, held.job_id, held.claim_token, {"outcome": "failed", "detail": "the run was stopped"})

    assert run.next().kind == "DONE"


def test_a_credential_in_the_authors_text_is_not_published(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    signature = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    token = f"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.{signature}"
    run.write(run.next(), f"# xss\nSend the header `Authorization: Bearer {token}`\n")
    run.rule(run.next(), "accept")

    assert run.next().kind == "DONE"
    assert "Send the header" in run.published("xss")
    assert signature not in run.published("xss")


def test_a_later_round_is_given_the_ruling_and_what_changed_since(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    run.write(run.next(), "first\n")
    run.rule(run.next(), "reject")
    corrected = run.next()
    assert run.context(corrected)["ruling"]["defects"] == [DEFECT]
    run.write(corrected, "second\n")

    given = run.context(run.next())

    assert given["previous_ruling"]["defects"] == [DEFECT]
    assert "-first" in given["changes_since_ruling"]
    assert "+second" in given["changes_since_ruling"]


def test_a_check_the_library_no_longer_holds_does_not_hold_the_others(tmp_path):
    run = _GrowingRun(tmp_path, "idor", "xss")
    person = tmp_path / "person"
    _git(tmp_path, "clone", "--quiet", str(run.remote), str(person))
    _git(person, "rm", "--quiet", "idor.md")
    _git(person, "commit", "--quiet", "-m", "withdrawn")
    _git(person, "push", "--quiet", "origin", "HEAD:main")

    run.write(run.next(), "# xss\nlearned\n")
    run.rule(run.next(), "accept")

    assert run.next().kind == "DONE"
    assert run.published("xss") == "# xss\nlearned\n"


def test_a_lesson_whose_verdicts_teach_nothing_new_is_audited_as_it_stands(tmp_path, github):
    run = _GrowingRun(tmp_path, "xss")
    run.write(run.next(), "# xss\n", techniques=[
        {"technique": "an encoded slash passes the filter", "section": "", "left_out": "the text already says it"}])
    run.rule(run.next(), "accept")

    assert run.next().kind == "DONE"
    assert run.published("xss") == "# xss\n"
    assert github.read_text(encoding="utf-8") == "", "nothing changed, so nothing is offered"


@pytest.mark.parametrize("missing", [{**DEFECT, "required_change": ""},
                                     {k: v for k, v in DEFECT.items() if k != "required_change"}])
def test_a_rejection_that_does_not_say_what_to_change_is_not_a_ruling(missing):
    ruling = {"verdict": "reject", "reason": "guessed routes"}
    assert execution_models.SkillAuditPayload.model_validate({**ruling, "defects": [DEFECT]}).defects

    with pytest.raises(ValidationError):
        execution_models.SkillAuditPayload.model_validate({**ruling, "defects": [missing]})


def test_every_accepted_check_is_offered_in_one_pull_request(tmp_path, github):
    run = _GrowingRun(tmp_path, "idor", "xss")
    for decision in run.handouts():
        if _side(decision) == "skill-audit":
            run.rule(decision, "accept")
        else:
            run.write(decision, "learned\n")

    assert run.published("idor") == run.published("xss") == "learned\n"
    assert github.read_text(encoding="utf-8") == "opened\n"


def test_the_author_is_given_every_cited_verdict_and_its_account_of_them_reaches_the_auditor(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    kernel_mod.jdump(run_folder.check_results_file(str(run.runs_dir), run.run_id), [
        {"target": "qa.example.test", "item": item, "status": "vuln", "check_id": check_id}
        for item, check_id in (("reflected", "XSS-1"), ("stored", "XSS-2"), ("unrelated", "SQLI-1"))])
    kernel_mod.jdump(run_folder.skill_growth_file(str(run.runs_dir), run.run_id), {
        "version": 2, "run_id": run.run_id, "lessons": [
            {"skill": "xss", "check_ids": ["XSS-1", "XSS-2"], "lesson": "an encoded slash passes the filter"}]})
    author = run.next()
    given = run.context(author)
    assert [row["verdict"]["item"] for row in given["source_verdict"]] == ["reflected", "stored"]

    with pytest.raises(agent_result_mod.AgentResultInvalid):
        run.write(author, "learned\n", techniques=())
    run.write(author, "learned\n")

    ruled_on = run.context(run.next())
    assert "+learned" in ruled_on["changes"]
    assert ruled_on["techniques"] == [TECHNIQUE]


def test_checks_a_person_edited_differently_are_brought_together_even_where_no_lesson_names_them(tmp_path):
    run = _GrowingRun(tmp_path, "idor", "ssrf", "xss")
    for skill in ("idor", "ssrf"):
        origin = run.library.revision(run.library.head(), f"{skill}.md")
        run.library.publish({f"{skill}.md": dataclasses.replace(origin, text="# by an instance\n")}, "earlier")
    run.edited_by_a_person(idor="# by hand\n", ssrf="# by hand\n")
    kernel_mod.jdump(run_folder.skill_growth_file(str(run.runs_dir), run.run_id), {
        "version": 2, "run_id": run.run_id, "lessons": [
            {"skill": "xss", "check_ids": ["XSS-1"], "lesson": "an encoded slash passes the filter"}]})
    written = set()

    for decision in run.handouts():
        if _side(decision) == "skill-audit":
            run.rule(decision, "accept")
            continue
        skill = decision.work_order.skill
        written.add(skill)
        run.write(decision, f"# {skill}, both\n")

    assert written == {"idor", "ssrf", "xss"}
    assert {skill: run.published(skill) for skill in written} == {skill: f"# {skill}, both\n" for skill in written}
    assert not run.library.head().conflicts, "the person's branch is part of the growth now"


def test_an_instance_that_shares_no_checks_ends_its_run_with_the_lessons_kept(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    run.library = None

    assert run.next().kind == "DONE"
    assert run.growths.begun("xss").outcome == Outcome.ABANDONED
    assert [lesson.skill for lesson in run.growths.lessons()] == ["xss"]


def test_a_library_given_up_on_does_not_hold_the_checks_still_being_written(tmp_path):
    run = _GrowingRun(tmp_path, "idor", "xss")
    _refuse_pushes(run)
    slow, quick = run.next(), run.next()
    run.write(quick, "learned\n")
    run.rule(run.next(), "accept")
    for _attempt in range(20):
        run.next()
        if run.store.ledger(run.run_id).job(LIBRARY_STAGE).spent_its_bound:
            break
        run.later()

    run.write(slow, "learned\n")

    assert _side(run.next()) == "skill-audit"


def test_lessons_a_repeated_close_may_still_replace_are_not_taught_yet(tmp_path):
    run = _GrowingRun(tmp_path, "xss")
    assert facts_mod.checks_await_library(str(run.runs_dir), run.run_id)

    run.store.reopen(run.run_id, engine_mod.SKILL_GROWTH_JOB)

    assert not facts_mod.checks_await_library(str(run.runs_dir), run.run_id)


def test_an_answer_that_waits_for_another_conflict_does_not_ask_the_library_on_every_poll(tmp_path):
    run = _GrowingRun(tmp_path, "idor", "ssrf")
    for skill in ("idor", "ssrf"):
        origin = run.library.revision(run.library.head(), f"{skill}.md")
        run.library.publish({f"{skill}.md": dataclasses.replace(origin, text="# by an instance\n")}, "earlier")
    run.edited_by_a_person(idor="# by hand\n", ssrf="# by hand\n")
    ready, _still_written = run.next(), run.next()
    run.write(ready, "# both\n")
    run.rule(run.next(), "accept")

    def exchanges():
        return len([row for row in run.store.ledger(run.run_id).job(LIBRARY_STAGE).ended_attempts])

    asked = exchanges()
    assert [run.next().kind, run.next().kind] == ["WAIT_WORK", "WAIT_WORK"]
    assert exchanges() == asked
