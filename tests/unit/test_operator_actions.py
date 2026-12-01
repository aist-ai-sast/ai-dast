"""What a person is asked to settle, one action per thing that needs settling."""

from dastlib.domain.workflow_models import CoreJob
from dastlib.run import operator_actions as operator_actions_mod
from dastlib.secret_scrub import ProjectRedactor


def test_two_resources_blocked_the_same_way_are_two_actions(tmp_path):
    """The closer describes every object in one unreachable bucket the same way; folded into one action,
    every object after the first is never handed to anyone."""
    runs_dir, run_id = str(tmp_path), "2026-08-20_qa_deep_two_objects"
    (tmp_path / run_id).mkdir()
    redactor = ProjectRedactor((), ())

    for resource in ("upload:first", "upload:second", "upload:first"):
        operator_actions_mod.record(
            runs_dir,
            run_id,
            operator_actions_mod.cleanup_handoff(
                resource, "no available credential reaches the bucket's account", CoreJob.SKILL_GROWTH
            ),
            redactor=redactor,
        )

    summaries = [row["action_summary"] for row in operator_actions_mod.records(runs_dir, run_id)]
    assert len(summaries) == 2, "recording the same resource again is the same action"
    assert any("upload:first" in text for text in summaries) and any("upload:second" in text for text in summaries)
