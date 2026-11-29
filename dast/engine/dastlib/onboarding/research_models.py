"""Research decisions returned by a model; the engine owns their execution and identities."""

from enum import StrEnum
from functools import lru_cache
from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, JsonValue, create_model, model_validator

from dastlib.domain.file_models import FileName, RelativeTextFiles
from dastlib.onboarding.aws_research import AWSResearchRequest
from dastlib.preparation.models import PreparationRequest
from dastlib.registry.spec_models import Auth, AuthAccount, BaseTargetSpec
from dastlib.registry.target_bundles import MANIFEST_FILE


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


TargetModel = TypeVar("TargetModel", bound=BaseTargetSpec)


class ResearchAccount(AuthAccount):
    ref: str = Field(min_length=1)
    role: str = Field(min_length=1, description="Account role and tenant relationship agreed with the operator")
    required: bool = Field(
        description="True when the approved scope needs this account; false only for an explicitly optional role",
    )


class ResearchAuth(Auth):
    accounts: list[ResearchAccount] = Field(default_factory=list)


class ResearchDraft(BaseModel, Generic[TargetModel]):
    model_config = ConfigDict(extra="forbid")

    target: TargetModel
    source_archives: dict[FileName, FileName] = Field(
        default_factory=dict, description="sources[].artifact name to an attached SOURCE resource id; "
        "the engine retains the archive and assigns its checksum and provenance",
    )
    files: RelativeTextFiles = Field(
        default_factory=dict, description="Additional bundle-relative UTF-8 runbooks and helper files"
    )
    replaces_revision: str | None = None
    binding: BindingSelection | None = None

    @model_validator(mode="after")
    def _safe_files(self):
        if {"target.yaml", MANIFEST_FILE} & self.files.keys():
            raise ValueError("target.yaml and the bundle manifest are written by the engine")
        setup = self.target.auth.setup
        if setup and not self.files.get(setup, "").strip():
            raise ValueError("auth.setup must name a nonempty provisioning runbook in this draft's files")
        return self


class ResearchResult(BaseModel, Generic[TargetModel]):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    decision: ResearchDecision
    message: str = Field(min_length=1, description="Progress, a question, or the proposal explanation for the operator")
    notes: str = Field(description="Research continuity: evidence, interpretations, open questions and next steps")
    drafts: tuple[ResearchDraft[TargetModel], ...] = ()
    review: dict[str, JsonValue] = Field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    operation: PreparationRequest | None = None
    aws: AWSResearchRequest | None = None

    @model_validator(mode="after")
    def _decision_payload(self):
        if bool(self.drafts) != (self.decision == ResearchDecision.PROPOSE):
            raise ValueError("only a proposal has drafts, and it requires at least one")
        if (self.operation is not None) != (self.decision == ResearchDecision.EXECUTE):
            raise ValueError("execute requires one operation; other decisions cannot request execution")
        if (self.aws is not None) != (self.decision == ResearchDecision.AWS):
            raise ValueError("discover-aws requires a discovery request; other decisions cannot request AWS discovery")
        return self


@lru_cache
def research_result_contract(target_model, *, create_binding: bool):
    """Express the operator's binding choice in the model's actual output contract."""
    research_target = create_model(
        f"{target_model.__name__}ForOnboarding", __base__=target_model,
        auth=(ResearchAuth, Field(default_factory=ResearchAuth)),
    )
    draft_model = create_model(
        f"{target_model.__name__}Draft{'With' if create_binding else 'Without'}Binding",
        __base__=ResearchDraft[research_target],
        binding=(BindingSelection, ...) if create_binding else (type(None), None),
    )
    proposal_model = create_model(
        f"{draft_model.__name__}Proposal",
        __base__=ResearchResult[research_target],
        decision=(Literal[ResearchDecision.PROPOSE], ...),
        drafts=(tuple[draft_model, ...], Field(min_length=1)),
        review=(dict[str, JsonValue], ...),
        limitations=(tuple[str, ...], Field(description="Explicit coverage gaps and unverified prerequisites; "
                                          "use an empty array only when none remain")),
    )
    action_model = create_model(
        f"{draft_model.__name__}ResearchAction",
        __base__=ResearchResult[research_target],
        decision=(Literal[ResearchDecision.CONTINUE, ResearchDecision.QUESTION,
                          ResearchDecision.EXECUTE, ResearchDecision.AWS], ...),
    )
    return create_model(
        f"{draft_model.__name__}Envelope", __config__=ConfigDict(extra="forbid"),
        result=(proposal_model | action_model, ...),
    )
