"""Research decisions returned by a model; the engine owns their execution and identities."""

from enum import StrEnum
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, create_model, model_validator

from dastlib.domain.file_models import FileName
from dastlib.domain.onboarding_models import ProposalLimitation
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


#: Beside the drafts, so neither is part of a target that gets published.
PROPOSAL_FILE = "proposal.yaml"
NOTES_FILE = "notes.md"


class AuthoredLimitation(ProposalLimitation):
    title: str = Field(min_length=1, max_length=90, description="The gap in one plain sentence")
    detail: str = Field(min_length=1, description="What it changes in a run, and what would close it")


Explanation = Annotated[str, Field(min_length=1, max_length=300)]


class TargetText(BaseModel):
    """One drafted target in the operator's words; `target.yaml` keeps the words a scan works by."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1, max_length=600, description="Two or three sentences: what the product does, "
                         "who uses it, and the worst that could leak or break")
    components: dict[str, Explanation] = Field(
        default_factory=dict, description="Every asset id: one sentence on what it is for and what is feared there")
    checks: dict[str, Explanation] = Field(
        default_factory=dict, description="Every check id, required and exploration: one sentence on what is tried "
        "and what it would mean if it works")


class ProposalText(BaseModel):
    """What research tells the operator about its proposal, kept in a file between turns."""

    model_config = ConfigDict(extra="forbid")

    targets: dict[FileName, TargetText] = Field(description="Every drafted target by its directory name")
    limitations: tuple[AuthoredLimitation, ...] = Field(
        description="Coverage gaps and unverified prerequisites; an empty list only when none remain")


class ResearchResult(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    decision: ResearchDecision
    message: str = Field(min_length=1, description="Progress, a question, or a short proposal summary for the operator")
    drafts: tuple[ResearchDraft, ...] = ()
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
