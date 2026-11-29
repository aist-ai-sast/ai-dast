"""Workflow completion is a conjunction of observable obligations, not a phase label."""

import pytest
from dastlib.domain.plan_models import TerminalOutcome
from dastlib.domain.workflow_models import RepairResultInvalid, validate_repair_publications
from dastlib.integration_contract import DastRunState
from dastlib.workflow.completion import evaluate_completion, terminal_state


def test_each_completion_obligation_independently_prevents_completion(isolated_dast):
    complete = dict(
        handlers_complete=True,
        required_jobs_open=0,
        scenario_postconditions_complete=True,
        open_applicable_gates=0,
        checkpoint_recorded=True,
    )
    assert evaluate_completion(**complete).complete is True

    mutations = {
        "handlers_complete": False,
        "required_jobs_open": 1,
        "scenario_postconditions_complete": False,
        "open_applicable_gates": 1,
        "checkpoint_recorded": False,
    }
    for field, mutation in mutations.items():
        facts = dict(complete)
        facts[field] = mutation
        result = evaluate_completion(**facts)
        assert result.complete is False, f"completion ignored mutated {field}"
        assert result.reasons


def test_terminal_state_is_derived_from_completion_once():
    complete = evaluate_completion(
        handlers_complete=True,
        required_jobs_open=0,
        scenario_postconditions_complete=True,
        open_applicable_gates=0,
        checkpoint_recorded=True,
    )
    incomplete = complete.model_copy(update={"complete": False, "reasons": ["missing work"]})

    assert terminal_state(complete) is DastRunState.SUCCEEDED
    assert terminal_state(complete, degraded=True) is DastRunState.COMPLETED_WITH_DEGRADATION
    assert terminal_state(incomplete) is DastRunState.FAILED
    assert terminal_state(incomplete, has_partial_results=True) is DastRunState.FAILED_WITH_PARTIAL_RESULTS
    assert terminal_state(complete, stopped=True) is DastRunState.STOPPED
    assert (
        terminal_state(
            complete,
            has_partial_results=True,
            terminal_postconditions_complete=False,
        )
        is DastRunState.FAILED_WITH_PARTIAL_RESULTS
    )


def test_terminal_outcome_cannot_carry_a_second_status():
    with pytest.raises(ValueError, match="must not duplicate"):
        TerminalOutcome.model_validate({"status": "failed"})


def test_successful_repair_result_has_one_closed_top_level_schema():
    with pytest.raises(RepairResultInvalid, match="exactly outcome, outputs and repair_publications"):
        validate_repair_publications(
            {
                "outcome": "settled",
                "outputs": [],
                "repair_publications": [],
                "debug": "secret",
            }
        )
