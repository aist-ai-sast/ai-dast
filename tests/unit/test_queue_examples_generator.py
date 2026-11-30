"""The queue example generator refuses to write an example that says the wrong thing.

Its value is entirely in what it will not publish: a refusal case that lands on a row answering a
different refusal, or one the command path accepts, fails the generator instead of being written
out under a name that says otherwise. These cases drive that machinery over a page the test states.
"""

import json
from pathlib import Path

import pytest
from dastlib.domain.queue_control_models import (
    QueueAction,
    QueuePage,
    QueueReceiptView,
    QueueRow,
    QueueRowKind,
    QueueState,
)
from dastlib.domain.queue_descriptor_models import ActionField, Affordance
from dastlib.integration_contract import ContractErrorCode, DastContractError, DastRunState

from tests.conftest import EXAMPLE_TARGETS, REPO_ROOT, load_script


def _load_generator():
    return load_script(REPO_ROOT / "scripts" / "generate-queue-examples.py",
                       "dast_queue_example_generator")


def _edit(*writable):
    """One published edit affordance offering these fields, and `inputs` read-only beside them."""
    return Affordance(
        name=QueueAction.EDIT, method="PATCH", href="runs/r/queue/x",
        fields=[ActionField(name=name) for name in writable]
        + [ActionField(name="inputs", read_only=True)],
    )


def _row(item_id, *actions):
    """One row as the queue serves it — built by the model the projection builds, then dumped."""
    return QueueRow(
        item_id=item_id, type=QueueRowKind.JOB, status="pending", revision=4,
        allowed_actions=[action.name for action in actions], actions=list(actions),
    ).model_dump(mode="json")


def _page(*rows, frozen=False, history=()) -> QueuePage:
    """One page as the engine builds it, from values the case states."""
    return QueuePage(
        run_id="run-1", revision=4, state=QueueState.ACTIVE, run_state=DastRunState.RUNNING,
        mutations_frozen=frozen, items=list(rows), total=len(rows), next_offset=None,
        context_revision=0, history=list(history), uncovered=0,
    )


def _served(page: QueuePage) -> dict:
    """The same page as the gateway serves it, which is what the generator reads."""
    return page.model_dump(mode="json")


UNBOUND = _row("lead-1", _edit("objective", "scope", "operator_note"))
BOUND = _row("verify-1", _edit("operator_note"))
SETTLED = _row("research-headers")

#: One receipt, so a page can carry the history an item read is published for.
_RECEIPT = QueueReceiptView(
    request_id="cancel-1", actor="operator:on-call", action=str(QueueAction.CANCEL),
    item_id="research-headers", reason="Already covered by the floor rows", created_at="2026-10-23T00:00:00Z",
    before_revision=3, revision=4, status="applied",
).model_dump(mode="json")


def test_a_refusal_is_sent_to_a_row_whose_published_edit_accepts_what_it_sends():
    generator = _load_generator()

    # The bound row is first, so a case that picked "any editable row" would land on it and send
    # `scope` to a row that does not take it — which is the drift this subject lookup exists to stop.
    cases = {case.name: case for case in generator._refusal_cases(_page(BOUND, UNBOUND, SETTLED),
                                                                  frozen=False)}

    assert cases["field_not_offered"].item_id == "verify-1", (
        "the case that sends `objective` goes to the row whose edit does not take it"
    )
    assert cases["field_not_offered"].field == "objective"
    assert cases["scope_outside_engagement"].item_id == "lead-1", (
        "and the case that sends `scope` goes to a row whose edit does"
    )
    assert cases["scope_outside_engagement"].field == "scope"
    assert cases["stale_revision"].ahead == 5


def test_a_case_with_no_row_to_send_it_to_is_not_published_for_that_moment():
    generator = _load_generator()

    cases = {case.name for case in generator._refusal_cases(_page(SETTLED), frozen=False)}

    assert cases == {"stale_revision"}, (
        "a stale revision is refused before the command reaches its row, so every moment shows it"
    )


def test_a_frozen_run_publishes_the_one_refusal_every_mutation_now_gets():
    generator = _load_generator()

    cases = list(generator._refusal_cases(_page(UNBOUND), frozen=True))

    assert [case.name for case in cases] == ["run_is_over"]
    assert cases[0].code == ContractErrorCode.QUEUE_CONFLICT


def _generated(generator, monkeypatch, answer):
    """Render the refusals with the queue service replaced by one that answers `answer`."""
    from dastlib.gateway import queue_service

    def control(_runtime, _integrator, _run_id, _payload):
        if answer is None:
            return {"accepted": True}
        raise answer

    monkeypatch.setattr(queue_service, "control", control)
    return generator._refusal_examples(None, None, "run-1", _page(UNBOUND, BOUND), frozen=False)


def test_a_case_the_command_path_accepts_fails_the_generator(monkeypatch):
    generator = _load_generator()

    with pytest.raises(RuntimeError, match="published as a refusal"):
        _generated(generator, monkeypatch, None)


def test_a_case_answered_by_a_different_refusal_fails_the_generator(monkeypatch):
    """A case whose refusal names a different input than the one it is published under.

    The code alone does not separate them: two of the live cases are both `INVALID_REQUEST`, so the
    field is what tells a scope refusal from a refused key.
    """
    generator = _load_generator()
    wrong = DastContractError(ContractErrorCode.QUEUE_CONFLICT, "issued packets are immutable")

    with pytest.raises(RuntimeError, match="stale_revision answered"):
        _generated(generator, monkeypatch, wrong)


@pytest.mark.parametrize("served", [
    _served(_page(history=[_RECEIPT])),
    _served(_page(UNBOUND)),
])
def test_an_item_read_without_its_row_or_its_receipt_fails_the_generator(monkeypatch, served):
    """`history` is what the one-item read is published for; an empty one is not an example."""
    generator = _load_generator()
    from dastlib.gateway import queue_service

    monkeypatch.setattr(queue_service, "query", lambda *_args, **_kwargs: dict(served))
    with pytest.raises(RuntimeError, match="no row or no receipt"):
        generator._read_addressed(None, None, "run-1")


def test_the_item_read_is_published_when_it_carries_both(monkeypatch):
    generator = _load_generator()
    from dastlib.gateway import queue_service

    served = _served(_page(UNBOUND, history=[_RECEIPT]))
    monkeypatch.setattr(queue_service, "query", lambda *_args, **_kwargs: dict(served))
    assert _served(generator._read_addressed(None, None, "run-1")) == served


def test_the_generator_renders_every_moment_it_publishes(tmp_path, monkeypatch, isolated_dast):
    """Each moment rendered through the whole path, which nothing else in the suite walks.

    The payloads are not committed, so this is the only place the arming, the moment dispatch, the
    lifecycle write and the refusal machinery run together, and each moment populates the queue its
    own way.
    """
    generator = _load_generator()
    monkeypatch.setenv("DAST_TARGETS_ROOT", str(EXAMPLE_TARGETS))
    monkeypatch.setattr(generator, "REPOSITORY", Path(isolated_dast.env["DAST_PROJ"]))

    for moment in generator.MomentName:
        generator.generate(tmp_path / str(moment), moment=str(moment), limit=1)
        index = json.loads((tmp_path / str(moment) / "index.json").read_text())
        assert [row["moment"] for row in index["examples"]] == [str(moment)]


def test_the_generator_renders_a_finished_run_end_to_end(tmp_path, monkeypatch, isolated_dast):
    """The terminal moment, read back in full: it is the one the README makes claims about."""
    generator = _load_generator()
    monkeypatch.setenv("DAST_TARGETS_ROOT", str(EXAMPLE_TARGETS))
    monkeypatch.setattr(generator, "REPOSITORY", Path(isolated_dast.env["DAST_PROJ"]))
    output = tmp_path / "examples"

    generator.generate(output, moment=str(generator.MomentName.FINISHED), limit=1)

    index = json.loads((output / "index.json").read_text())
    assert len(index["examples"]) == 1, "the generator writes an index naming what it produced"
    rendered = index["examples"][0]
    assert rendered["moment"] == "finished"
    example = json.loads((output / rendered["file"]).read_text())

    page = example["GET /integrations/v2/runs/{run_id}/queue"]
    assert page["run_state"] == "succeeded" and page["mutations_frozen"] is True
    offered = {row["item_id"]: [action["name"] for action in row["actions"]]
               for row in page["items"] if row["actions"]}
    assert list(offered.values()) == [["resume"]], "only the standing pause still offers anything"
    assert example["GET /integrations/v2/runs/{run_id}/queue/descriptor"]["run_actions"] == []
    assert example["GET /integrations/v2/runs/{run_id}/queue/{item_id}"]["history"]
    assert set(example["refusals"]) == {"run_is_over"}
    assert rendered["run_state"] == "succeeded"
