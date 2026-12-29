"""How one check's growth moves between its author, its auditor and the shared library."""

from pathlib import Path

import pytest
from dastlib.domain.agent_execution_models import SkillAuditPayload
from dastlib.run import check_growth
from dastlib.run.check_growth import CheckGrowth, GrowthStore, Outcome, Turn
from dastlib.run.check_library import Moved, Revision

SKILL = "ssrf"
DEFECT = {"question": "Q9", "detail": "nothing proves it", "required_change": "state the proof", "quote": ""}


def _growth():
    return CheckGrowth(skill=SKILL, origin=Revision("old\n", "base-1"))


def _ruling(verdict):
    return SkillAuditPayload.model_validate({
        "verdict": verdict, "reason": "read", "defects": [DEFECT] if verdict == "reject" else []})


def _accepted(text="new\n"):
    growth = _growth()
    growth.written(text, [])
    growth.ruled(_ruling("accept"))
    return growth


@pytest.mark.parametrize(("conflicted", "turn"), [(False, Turn.AUDITOR), (True, Turn.AUTHOR)])
def test_an_overtaken_text_is_read_again_and_a_conflict_is_the_authors(conflicted, turn):
    growth = _accepted()

    growth.answered(Moved({"ssrf.md": Revision("both\n", "base-2", conflicted)},
                          {"ssrf.md": Revision("theirs\n", "base-2")}))

    assert growth.turn() == turn
    assert growth.origin.base == "base-2"


def test_a_check_other_instances_keep_changing_is_left_with_its_text(tmp_path):
    growth = _accepted()
    for move in range(1, check_growth.MAX_MOVES + 1):
        growth.answered(Moved({"ssrf.md": Revision(f"combined {move}\n", f"base-{move + 1}")},
                              {"ssrf.md": Revision("theirs\n", f"base-{move + 1}")}))
        if growth.turn() == Turn.AUDITOR:
            growth.ruled(_ruling("accept"))
    (tmp_path / "run-1").mkdir()
    store = GrowthStore(str(tmp_path), "run-1")
    store.save(growth)

    assert growth.outcome == Outcome.OVERTAKEN
    assert store.begun(SKILL).text == f"combined {check_growth.MAX_MOVES}\n"


def test_an_answer_out_of_turn_changes_nothing():
    growth = _accepted()

    with pytest.raises(ValueError):
        growth.written("late\n", [])

    assert growth.turn() == Turn.PUBLISH


def test_a_repeated_attempt_keeps_its_edits_and_a_new_version_starts_its_own_draft(tmp_path):
    (tmp_path / "run-1").mkdir()
    store, growth = GrowthStore(str(tmp_path), "run-1"), _growth()
    store.save(growth)
    draft = Path(store.draft("job-1", SKILL))
    draft.write_text("old\nlearned\n", encoding="utf-8")

    assert Path(store.draft("job-1", SKILL)).read_text() == "old\nlearned\n"
    growth.written(store.drafted("job-1", SKILL), [])
    store.save(growth)

    assert store.draft("job-1", SKILL) != str(draft)
    assert growth.origin.base == "base-1", "the text replaces the version its author started from"
