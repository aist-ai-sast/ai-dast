"""Which agent work may state a field of an artifact, declared on the field itself."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any

from pydantic import BaseModel

from dastlib.domain.domain_base import model_types


class AgentContractName(StrEnum):
    RECON = "recon"
    ACCOUNT_PROVISION = "account-provision"
    ENVIRONMENT_PREPARATION = "environment-preparation"
    CHANGE_ANALYSIS = "change-analysis"
    CHECK = "check"
    DISCOVERY = "discovery"
    VERIFY = "verify"
    PRODVAL = "prodval"
    RETEST = "retest"
    REPORT = "report"
    CLOSE = "close"
    SKILL_AUDIT = "skill-audit"
    SKILL_REVISION = "skill-revision"
    QUEUE_REVIEW = "queue-review"
    REPAIR = "repair"
    RESEARCH = "research"


@dataclass(frozen=True)
class StatedBy:
    """The contracts whose session may state the field; the host states it for every other one."""

    contracts: frozenset[AgentContractName]


def stated_by(annotation: Any, *contracts: AgentContractName) -> Any:
    """Declare a field together with the contracts that may state it; naming none leaves it to the host."""
    return Annotated[annotation, StatedBy(frozenset(contracts))]


def withheld_fields(model: type[BaseModel], contract: AgentContractName) -> tuple[str, ...]:
    """The fields anywhere below `model` that `contract` may not state, by name and in declaration order."""
    names: dict[str, None] = {}
    seen: set[type[BaseModel]] = set()

    def visit(part: type[BaseModel]) -> None:
        if part in seen:
            return
        seen.add(part)
        for name, field in part.model_fields.items():
            mark = next((mark for mark in field.metadata if isinstance(mark, StatedBy)), None)
            if mark is not None and contract not in mark.contracts:
                names[name] = None
                continue
            for nested in model_types(field.annotation, BaseModel):
                visit(nested)

    visit(model)
    return tuple(names)

