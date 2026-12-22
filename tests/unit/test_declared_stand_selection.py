"""A run no commit caused takes the eligible stand its inventory ranks first, and says so in its record."""

import pytest
from dastlib import stand_selection
from dastlib.domain.stand_models import StandCandidate, StandEligibilityPolicy

POLICY = StandEligibilityPolicy(required_labels={"safety": "scan-ok"}, denied_labels={"tier": {"customer"}})


def _stand(stand_id, priority, **labels):
    return StandCandidate(stand_id=stand_id, priority=priority, labels={"safety": "scan-ok", **labels})


def test_the_eligible_stand_with_the_lowest_priority_wins_and_the_rule_is_recorded():
    selection = stand_selection.select_declared_stand(
        candidates=[_stand("prod", 20), _stand("stage", 10), _stand("risky", 1, tier="customer")],
        eligibility=POLICY,
    )
    assert selection.winner.stand_id == "stage"
    assert [row.stand_id for row in selection.exclusions] == ["risky"]
    assert selection.to_wire() == {
        "stand_id": "stage", "relation": None, "distance": None, "fallback": "", "rule": "declared-priority",
    }


def test_equal_priorities_are_settled_by_stand_id_not_by_declaration_order():
    selection = stand_selection.select_declared_stand(
        candidates=[_stand("zeta", 5), _stand("alpha", 5)], eligibility=POLICY)
    assert selection.winner.stand_id == "alpha"


def test_no_eligible_stand_is_a_refusal_naming_every_exclusion():
    with pytest.raises(stand_selection.StandSelectionError) as refused:
        stand_selection.select_declared_stand(candidates=[_stand("risky", 1, tier="customer")], eligibility=POLICY)
    assert [row.stand_id for row in refused.value.exclusions] == ["risky"]


def test_a_priority_selection_reads_back_from_its_wire_record_with_its_rule():
    record = stand_selection.select_declared_stand(candidates=[_stand("prod", 1)], eligibility=POLICY).to_wire()
    restored = stand_selection.StandSelection.from_wire(record, source_commits={})
    assert (restored.winner.stand_id, restored.relation, restored.rule) == (
        "prod", None, stand_selection.SelectionRule.DECLARED_PRIORITY)
    assert stand_selection.ranked_selection(record)["rule"] == "declared-priority"
