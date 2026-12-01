"""The reserved result slot: what it refuses, and what the audit does when a published verdict vanishes.

Both are consequences nothing else in the suite drives. The slot exists so two sessions holding the same
place cannot both publish — reverting the revision comparison leaves every other test green. The missing
result detector exists so a verdict that disappeared from the record fails the audit instead of reading as
covered work.
"""

import json
from pathlib import Path

import pytest
from dastlib.domain import check_result_models as check_result_models_mod
from dastlib.domain.agent_execution_models import ReconResult
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.findings import check_publication, run_insights
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow.result_identity import finding_key, missing_published_results, registered_check_sources
from pydantic import ValidationError

from tests.conftest import completed_check_job, register_plan_rows, result_identity


def _run(tmp_path, run_id="2026-06-24_local_deep_fixture", *, check_id="AUTH-7", skill="", target=""):
    """A run whose plan registers the check, which is what makes its verdict publishable at all."""
    runs = tmp_path / "runs"
    (runs / run_id / "work").mkdir(parents=True)
    register_plan_rows(runs / run_id, check_id, skill=skill, target=target)
    return str(runs), run_id


def _verdict(**overrides):
    row = {
        "target": "qa.example",
        "item": "Admin login bruteforce",
        "status": "safe",
        "check_id": "AUTH-7",
        "hypothesis": "The login throttles repeated failures",
        "reasoning": "Ten failed attempts were throttled at the fourth",
        "evidence_seqs": [1],
    }
    row.update(overrides)
    return row


def _publish(runs_dir, run_id, row, *, expected_revision):
    return check_publication.record_checks(
        runs_dir,
        run_id,
        [row],
        redactor=ProjectRedactor((), ()),
        author="check",
        attempt=1,
        expected_revisions={(row["check_id"], row["target"]): expected_revision},
    )


def test_a_second_session_cannot_publish_over_the_slot_it_was_not_holding(tmp_path):
    """Two sessions prepared against revision 0; the first publishes, the second must not overwrite it.

    The second carries a different verdict, which is the case that matters: silently accepting it would
    replace a recorded `vulnerable` with a `safe` nobody can tell was lost.
    """
    runs_dir, run_id = _run(tmp_path)
    _publish(runs_dir, run_id, _verdict(status="vuln"), expected_revision=0)

    with pytest.raises(check_result_models_mod.CheckResultRevisionConflict, match="revision"):
        _publish(runs_dir, run_id, _verdict(status="safe"), expected_revision=0)

    stored = json.loads((tmp_path / "runs" / run_id / "check_results.json").read_text())
    assert [row["status"] for row in stored] == ["vuln"], "the refused publication must leave the record alone"


def test_the_holder_of_the_slot_publishes_its_own_correction(tmp_path):
    """The same guard must not block the session that actually holds the slot: it reads the revision its
    own publication produced, so a correction lands rather than being refused as a conflict."""
    runs_dir, run_id = _run(tmp_path)
    _publish(runs_dir, run_id, _verdict(status="safe"), expected_revision=0)
    _publish(runs_dir, run_id, _verdict(status="vuln"), expected_revision=1)

    stored = json.loads((tmp_path / "runs" / run_id / "check_results.json").read_text())
    assert [row["status"] for row in stored] == ["vuln"]


def test_a_verdict_that_vanished_from_the_record_is_named_rather_than_read_as_covered(tmp_path):
    """A finished check whose verdict is no longer in the record is lost work, not clean work.

    Nothing else notices: the job says completed, the plan says the row was handled, and only this
    comparison between the ledger and the stored results can tell that the answer is gone.
    """
    runs_dir, run_id = _run(tmp_path)
    _publish(runs_dir, run_id, _verdict(status="vuln"), expected_revision=0)
    completed_check_job(runs_dir, run_id, check_id="AUTH-7", asset="qa.example")
    assert missing_published_results(runs_dir, run_id) == ()

    (tmp_path / "runs" / run_id / "check_results.json").write_text("[]", encoding="utf-8")
    assert missing_published_results(runs_dir, run_id) == ("AUTH-7",)


def test_the_check_behind_a_verdict_resolves_for_both_kinds_of_registered_work(tmp_path):
    """A later run re-testing a finding has to name the check that performs it, and this is the only
    place that answers which one that is.

    A `check_id` names either a plan row or a workflow job, so an answer drawn from the plan alone is
    blank for every lead an agent raised beyond the plan. Both kinds, asked through the batch the
    planner uses.
    """
    runs_dir, run_id = _run(tmp_path, check_id="NET-app-cors", skill="cors", target="app.example")
    completed_check_job(
        runs_dir, run_id, check_id="agent-5e2b3be9", asset="app.example", skill="idor", origin="agent",
    )

    resolved = registered_check_sources(runs_dir, [
        (run_id, "NET-app-cors"),
        (run_id, "agent-5e2b3be9"),
        (run_id, "NET-app-gone"),
    ])

    assert [None if source is None else (source.skill, source.repository) for source in resolved] == [
        ("cors", ""), ("idor", ""), None,
    ]


def test_the_same_question_about_two_repositories_is_two_findings_and_one_naming_none_keeps_its_key(tmp_path):
    """The key is what carries a finding's triage across runs. Two repositories asked the same question are
    two findings, or the answer about one is filed against the other; and agent work that names no
    repository, which is every finding recorded before repositories were named, keeps the key it was
    filed under, or every prior triage decision is orphaned at once.
    """
    runs = tmp_path / "runs"
    keys = {}
    for repository in ("core", "portal", ""):
        run_id = f"run-{repository or 'unnamed'}"
        completed_check_job(
            runs, run_id, check_id="agent-5e2b3be9", asset="app.example", item="Object reference",
            skill="idor", origin="agent", repository=repository,
        )
        (source,) = registered_check_sources(str(runs), [(run_id, "agent-5e2b3be9")])
        keys[repository] = finding_key(source, "app.example")

    assert keys["core"] != keys["portal"]
    assert keys[""] == "dast-finding-81889c6c8815962ba736dff54d766dc16624ed67f5233a9e670851fd83272823"


def test_work_an_agent_raised_beyond_the_plan_is_counted_as_such(tmp_path):
    """Two operator-facing numbers are this count — the audit's beyond-floor line and the report's
    `novel` — and both answer "did this run go past what it was told to do". A count stuck at zero
    reads as "stayed at the floor; drive discovery" on a run that did the opposite, which is the one
    signal the programme steers on.
    """
    runs_dir, run_id = _run(tmp_path, check_id="NET-app-cors", skill="cors", target="app.example")
    completed_check_job(
        runs_dir, run_id, check_id="agent-5e2b3be9", asset="app.example", skill="idor", origin="agent",
    )
    Path(runs_dir, run_id, "check_results.json").write_text(json.dumps([
        _verdict(check_id="NET-app-cors", target="app.example"),
        _verdict(check_id="agent-5e2b3be9", target="app.example", item="Object reference"),
    ]), encoding="utf-8")

    assert run_insights.agent_raised_verdict_count(runs_dir, run_id) == 1


def test_a_waiting_result_may_not_also_publish_and_a_settling_one_may_not_delegate(tmp_path):
    """`waiting` parks the job with the host and `failed`/`vuln` settle it; a result doing both would
    register an experiment and publish its own answer in the same breath, so the host would supervise
    an experiment for a question already answered.

    Checked on the envelope every contract's result is validated against, which is where the refusal
    has to live: by the time a publication owner sees the payload the operation is already registered.
    """
    del tmp_path
    base = {"run_id": "r", "job_id": "j", "attempt": 1}
    experiment = {"argv": ["sleep", "5"], "deadline": "2099-01-01T00:00:00+00:00", "description": "observe"}

    with pytest.raises(ValidationError, match="waiting needs one operation"):
        ReconResult.model_validate({**base, "outcome": "waiting", "payload": {}})

    with pytest.raises(ValidationError, match="only waiting can register an operation"):
        ReconResult.model_validate({
            **base, "outcome": "failed", "detail": "the stand refused", "payload": {},
            "operation": experiment,
        })


def _report_context_for_a_ceding_verdict(tmp_path, owner_status):
    """Two verdicts of one run: one owns a subject, the other examined it too and ceded it."""
    from dastlib.workflow import (
        agent_input_context as agent_input_context_mod,
        agent_input_projection as agent_input_projection_mod,
    )

    runs_dir, run_id = _run(tmp_path)
    register_plan_rows(Path(runs_dir) / run_id, "CRYPTO", "RANDOM")
    owner = _publish(runs_dir, run_id, _verdict(
        check_id="CRYPTO", item="credential blob generator", status="inconclusive",
        reasoning="the generator is a clock-seeded process-global stream",
    ), expected_revision=0)[0].record
    _publish(runs_dir, run_id, _verdict(
        check_id="RANDOM", item="identifier randomness", status="inconclusive",
        reasoning="object identifiers are v4; the token nonce source is unreadable from here",
        ceded=[{"subject": "the credential blob generator", "owner_verdict_id": owner.identity}],
    ), expected_revision=0)
    if owner_status != "inconclusive":
        _publish(runs_dir, run_id, _verdict(check_id="CRYPTO", item="credential blob generator",
                                            status=owner_status), expected_revision=1)
    projection = agent_input_context_mod._Projection(
        runs_dir=runs_dir, run_id=run_id, project_root=str(tmp_path), reports_dir="", boundary=(),
        target_spec=None,
    )
    job = WorkflowJob(job_id="report-random", agent_contract="report", queue_name="report",
                      queue_item="identifier randomness", scope=["qa.example"])
    return agent_input_projection_mod.project_report(projection, job).context


def test_a_report_leaves_a_ceded_subject_to_the_report_of_the_verdict_that_owns_it(tmp_path):
    """The verdict that examined a subject another verdict owns says so as a field, not in prose, so its
    report does not file the same defect twice. When the owner is later cleared and no longer reported,
    the cede no longer holds and the subject stays with the verdict that examined it."""
    owned = _report_context_for_a_ceding_verdict(tmp_path / "owned", owner_status="inconclusive")
    cleared = _report_context_for_a_ceding_verdict(tmp_path / "cleared", owner_status="safe")

    assert [(row.ceded.subject, row.owner_item) for row in owned.ceded_subjects] == [
        ("the credential blob generator", "credential blob generator"),
    ]
    assert "ceded" not in owned.verdict.model_dump(mode="json")
    assert cleared.ceded_subjects == ()


def test_a_verdict_cannot_cede_a_subject_to_a_verdict_that_claims_nothing(tmp_path):
    """An owner recorded `not-tested` makes no claim about the subject, so a cede to it would leave the
    subject answered by no verdict and written up by no report."""
    runs_dir, run_id = _run(tmp_path)
    register_plan_rows(Path(runs_dir) / run_id, "CRYPTO", "RANDOM")
    owner = _publish(runs_dir, run_id, _verdict(
        check_id="CRYPTO", item="credential blob generator", status="not-tested",
        reasoning="the generator's host was unreachable",
    ), expected_revision=0)[0].record

    with pytest.raises(ValueError, match="has not recorded"):
        _publish(runs_dir, run_id, _verdict(
            check_id="RANDOM", item="identifier randomness", status="inconclusive",
            ceded=[{"subject": "the credential blob generator", "owner_verdict_id": owner.identity}],
        ), expected_revision=0)


@pytest.mark.parametrize("owner", ["no-such-verdict", "itself"])
def test_a_verdict_cedes_only_to_another_verdict_the_run_recorded(tmp_path, owner):
    """A subject ceded to no recorded verdict, or to the verdict ceding it, is a subject no report writes.

    A verdict cedes to itself only when it is revised: its earlier revision is then a recorded verdict
    under the same identity, so that is the case the self-cede rule has to hold on its own.
    """
    runs_dir, run_id = _run(tmp_path, check_id="RANDOM")
    verdict = _verdict(check_id="RANDOM")
    revision = 0
    if owner == "itself":
        _publish(runs_dir, run_id, verdict, expected_revision=0)
        owner_id, revision = result_identity(verdict), 1
    else:
        owner_id = owner

    with pytest.raises(ValueError, match="has not recorded"):
        _publish(runs_dir, run_id, {**verdict, "ceded": [{"subject": "a generator", "owner_verdict_id": owner_id}]},
                 expected_revision=revision)
