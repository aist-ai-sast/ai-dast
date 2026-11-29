"""The reserved result slot: what it refuses, and what the audit does when a published verdict vanishes.

Both are consequences nothing else in the suite drives. The slot exists so two sessions holding the same
place cannot both publish — reverting the revision comparison leaves every other test green. The missing
result detector exists so a verdict that disappeared from the record fails the audit instead of reading as
covered work.
"""

import json
from pathlib import Path

import pytest
from dastlib import run_folder
from dastlib.domain import check_result_models as check_result_models_mod
from dastlib.domain.agent_execution_models import ReconResult
from dastlib.domain.workflow_models import JobLedger, WorkflowJob
from dastlib.findings import check_publication, run_insights
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow.result_identity import missing_published_results, registered_check_sources
from pydantic import ValidationError

from tests.conftest import register_plan_rows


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


def _completed_check_job(runs_dir, run_id, *, check_id, asset, skill="", origin=""):
    """A job the run finished and recorded a verdict for — the ledger shape the detector reads."""
    ledger = JobLedger(
        run_id=run_id,
        jobs=[WorkflowJob(
            job_id=check_id, agent_contract="check", agent_execution_version=1, phase="6",
            purpose="check", scope=[asset], inputs=[check_id], status="completed",
            skill=skill, origin=origin,
        )],
    )
    path = Path(run_folder.workflow_jobs_file(runs_dir, run_id))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(ledger.model_dump_json(), encoding="utf-8")


def test_a_verdict_that_vanished_from_the_record_is_named_rather_than_read_as_covered(tmp_path):
    """A finished check whose verdict is no longer in the record is lost work, not clean work.

    Nothing else notices: the job says completed, the plan says the row was handled, and only this
    comparison between the ledger and the stored results can tell that the answer is gone.
    """
    runs_dir, run_id = _run(tmp_path)
    _publish(runs_dir, run_id, _verdict(status="vuln"), expected_revision=0)
    _completed_check_job(runs_dir, run_id, check_id="AUTH-7", asset="qa.example")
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
    _completed_check_job(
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


def test_work_an_agent_raised_beyond_the_plan_is_counted_as_such(tmp_path):
    """Two operator-facing numbers are this count — the audit's beyond-floor line and the report's
    `novel` — and both answer "did this run go past what it was told to do". A count stuck at zero
    reads as "stayed at the floor; drive discovery" on a run that did the opposite, which is the one
    signal the programme steers on.
    """
    runs_dir, run_id = _run(tmp_path, check_id="NET-app-cors", skill="cors", target="app.example")
    _completed_check_job(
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
