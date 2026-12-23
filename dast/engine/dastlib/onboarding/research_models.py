"""Research decisions returned by a model; the engine owns their execution and identities."""

from enum import StrEnum
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, create_model, model_validator

from dastlib.domain.file_models import FileName
from dastlib.onboarding.aws_research import AWSResearchRequest
from dastlib.preparation.models import PreparationRequest
from dastlib.registry.spec_models import Auth, AuthAccount
from dastlib.workflow.agent_result_validation import parse_structured_result


class ResearchDecision(StrEnum):
    CONTINUE = "continue"
    QUESTION = "question"
    PROPOSE = "propose"
    EXECUTE = "execute"
    AWS = "discover-aws"


class BindingSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_repo_key: str = ""
    parameters: dict[str, JsonValue] = Field(default_factory=dict)


class ResearchAccount(AuthAccount):
    ref: str = Field(min_length=1)
    role: str = Field(min_length=1, description="Account role and tenant relationship agreed with the operator")
    required: bool = Field(
        description="True when the approved scope needs this account; false only for an explicitly optional role",
    )


class ResearchAuth(Auth):
    accounts: list[ResearchAccount] = Field(default_factory=list)


class ResearchDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: FileName = Field(description="Name of the target's directory in the packet's drafts_directory")
    source_archives: dict[FileName, FileName] = Field(
        default_factory=dict, description="sources[].artifact name to an attached SOURCE resource id; "
        "the engine retains the archive and assigns its checksum and provenance",
    )
    binding: BindingSelection | None = None


class ResearchResult(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    decision: ResearchDecision
    message: str = Field(min_length=1, description="Progress, a question, or the proposal explanation for the operator")
    notes: str = Field(description="Research continuity: evidence, interpretations, open questions and next steps")
    drafts: tuple[ResearchDraft, ...] = ()
    review: dict[str, JsonValue] = Field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    operation: PreparationRequest | None = None
    aws: AWSResearchRequest | None = None

    @model_validator(mode="after")
    def _decision_payload(self):
        if bool(self.drafts) != (self.decision == ResearchDecision.PROPOSE):
            raise ValueError("only a proposal has drafts, and it requires at least one")
        if len({draft.target for draft in self.drafts}) != len(self.drafts):
            raise ValueError("a proposal names each draft once")
        if (self.operation is not None) != (self.decision == ResearchDecision.EXECUTE):
            raise ValueError("execute requires one operation; other decisions cannot request execution")
        if (self.aws is not None) != (self.decision == ResearchDecision.AWS):
            raise ValueError("discover-aws requires a discovery request; other decisions cannot request AWS discovery")
        return self


@lru_cache
def research_target_schema(target_model) -> dict:
    """What a drafted target.yaml may hold: the scenario's own spec, with the accounts research must agree."""
    return create_model(
        f"{target_model.__name__}ForOnboarding", __base__=target_model,
        auth=(ResearchAuth, Field(default_factory=ResearchAuth)),
    ).model_json_schema()


@lru_cache
def research_result_contract(*, create_binding: bool):
    """Express the operator's binding choice in the model's actual output contract."""
    draft_model = create_model(
        f"Draft{'With' if create_binding else 'Without'}Binding", __base__=ResearchDraft,
        binding=(BindingSelection, ...) if create_binding else (type(None), None),
    )
    proposal_model = create_model(
        f"{draft_model.__name__}Proposal",
        __base__=ResearchResult,
        decision=(Literal[ResearchDecision.PROPOSE], ...),
        drafts=(tuple[draft_model, ...], Field(min_length=1)),
        review=(dict[str, JsonValue], ...),
        limitations=(tuple[str, ...], Field(description="Explicit coverage gaps and unverified prerequisites; "
                                          "use an empty array only when none remain")),
    )
    action_model = create_model(
        f"{draft_model.__name__}ResearchAction",
        __base__=ResearchResult,
        decision=(Literal[ResearchDecision.CONTINUE, ResearchDecision.QUESTION,
                          ResearchDecision.EXECUTE, ResearchDecision.AWS], ...),
    )
    return create_model(
        f"{draft_model.__name__}Envelope", __config__=ConfigDict(extra="forbid"),
        result=(proposal_model | action_model, ...),
    )


def parse_research_result(raw, *, create_binding: bool) -> ResearchResult:
    """The answer the session handed in, read by the contract it was launched with."""
    return parse_structured_result(
        research_result_contract(create_binding=create_binding), raw, contract_name="target-onboarding", extra=None,
    ).result
