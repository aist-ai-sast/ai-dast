"""The facts of a run an agent's answer is compared with, as the validators of its result model receive them."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Annotated, Any, Protocol

from pydantic import AfterValidator, Field, ValidationInfo

from dastlib.domain.domain_base import Text
from dastlib.domain.resolved_target_models import CHECK_ASSET

if TYPE_CHECKING:
    from dastlib.domain.agent_execution_models import ClosePayload
    from dastlib.domain.check_result_models import RecordedCheckResults
    from dastlib.domain.finding_models import BaseFinding
    from dastlib.domain.runbook_artifact_models import PreparedResource, RunbookArtifact
    from dastlib.domain.workflow_models import SuccessfulRepairResult


class AnswerFacts(Protocol):
    """What the agent was told of its run, or could query while it worked."""

    #: The packet the job was handed.
    packet: Any

    def handed(self, name: str) -> Any:
        """The section `name` of the packet's prepared context in its declared type, or None when it has none."""

    #: The verdicts the run holds now.
    recorded_results: RecordedCheckResults
    #: What the run has prepared before this answer.
    runbook: RunbookArtifact
    #: The text this job was given to revise, or None once its answer was taken.
    opened_draft: str | None

    def asset_fault(self, named: str, address: str = "") -> str:
        """Why `named` is not the asset a check of this run, working on `address`, can be about, or ""."""

    def draft_fault(self) -> str:
        """Why the text the job wrote cannot be read, or ""."""

    def evidence_fault(self, cited: Iterable[int]) -> str:
        """Why the cited activity sequences prove nothing, or "" when the run holds evidence for each."""

    def holds_file(self, reference: str) -> bool:
        """Whether a run-relative path names a file inside the run."""

    def is_reviewed_document(self, path: str) -> bool:
        """Whether the closer can open `path` as a reviewed procedure."""

    def serving_fault(self, dependency: PreparedResource) -> str:
        """Why the host cannot take the dependency as serving by its `alive_command`, or ""."""

    def closing_faults(self, closing: ClosePayload) -> tuple[str, ...]:
        """Why the run cannot take what a closer says it removed and learned."""

    def repair_fault(self, repair: SuccessfulRepairResult) -> str:
        """Why the candidates are not exactly what this repair may publish, or ""."""

    def finding_faults(self, finding: BaseFinding) -> tuple[str, ...]:
        """Why the finding could not be published as it would be stored."""


def answer_facts(info: ValidationInfo) -> AnswerFacts | None:
    """The facts an answer is validated with, or None when it is not to be compared with a run."""
    return (info.context or {}).get("facts")


def with_facts(facts: AnswerFacts | None) -> dict[str, Any]:
    """The validation context that carries `facts`."""
    return {"facts": facts}


def _is_held_by_the_run(cited: list[int], info: ValidationInfo) -> list[int]:
    facts = answer_facts(info)
    if facts is not None and (fault := facts.evidence_fault(cited)):
        raise ValueError(fault)
    return cited


#: Activity sequences an answer rests on.
CitedSeqs = Annotated[
    list[int],
    Field(min_length=1, description="Sequences of the activity log whose recorded calls and answers prove this."),
    AfterValidator(_is_held_by_the_run),
]


def _is_an_asset_of_the_run(named: str, info: ValidationInfo) -> str:
    facts = answer_facts(info)
    if facts is not None and (fault := facts.asset_fault(named)):
        raise ValueError(fault)
    return named


#: The asset a proposed check is about, by the name that stays when its address moves. Blank is judged too.
CheckAsset = Annotated[
    Text, Field(description=CHECK_ASSET, validate_default=True), AfterValidator(_is_an_asset_of_the_run),
]


def require_asset_at(facts: AnswerFacts | None, named: str, address: str) -> None:
    """Refuse a proposed check whose `named` asset is a host other than the one it works on."""
    if facts is not None and (fault := facts.asset_fault(named, address)):
        raise ValueError(fault)
