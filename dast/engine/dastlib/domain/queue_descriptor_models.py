"""The queue's machine-readable description of itself: its vocabulary and its affordances.

A consumer holds no vocabulary of its own. It renders what these models carry and calls back the
addresses they give it, so a status, a wait reason, a skill name, an icon or an editability rule
added on this side reaches it without a change on its side.

Every key is always present. A consumer branches on a value and never on whether a key arrived: an
empty `severity` means no emphasis, an empty `type` marks a value shown but not submitted.
"""

from __future__ import annotations

from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, ConfigDict

from dastlib.domain.queue_card_fields import CardField
from dastlib.integration_contract import DastRunState


def _one_of(admissible, what):
    """Refuse a value outside a closed set, naming what it was."""
    def check(value):
        if value not in admissible:
            raise ValueError(f"{what} must be one of {sorted(admissible)}, not {value!r}")
        return value
    return check


class ActionField(BaseModel):
    """One input an action takes, or one value it shows without taking."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    #: `text`, `enum`, `bool` or `int`, and empty when `read_only`. A consumer that meets a type it
    #: does not know renders the field read-only, so a type added later is additive.
    type: str = "text"
    required: bool = False
    read_only: bool = False
    #: Zero when the field declares no ceiling.
    max_length: int = 0
    #: What the row carries now, in the field's own JSON type.
    value: Any = ""
    #: The descriptor `enums` key holding this field's admissible values; empty for every type but
    #: `enum`. The values are named rather than inlined because they are a property of the run, not
    #: of the row, and a page repeating them once per row is a page that outgrows its size limit.
    values_from: str = ""
    help: str = ""


class Affordance(BaseModel):
    """One thing a caller may do, and the exact address it is done at.

    `href` is relative to the gateway's v2 base with the run and the item already substituted, so a
    consumer concatenates rather than builds.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    method: str
    href: str
    fields: list[ActionField] = []


#: The icon vocabulary. A generic mark a consumer resolves in its own icon set, never a CSS class
#: and never a vendor name; a token a consumer lacks falls back to a neutral mark. Validated on the
#: field below, so a typo is refused where the entry is built rather than shipped to a consumer.
ICON_TOKENS = frozenset({
    "clock", "play", "check", "x", "ban", "forward", "pause", "bulb", "pencil", "note", "hourglass",
    "upload", "alert", "server", "list", "search", "shield", "globe", "broom",
    "exclamation", "refresh",
})

#: Advisory emphasis only. It tells a reader where to look and never decides what a caller may do.
SEVERITIES = frozenset({"", "attention", "bad", "good", "info"})

#: Whether the queue still owes a decision or work on a row, or has settled it.
GROUPS = frozenset({"", "open", "settled"})


class VocabularyEntry(BaseModel):
    """One member of a closed engine vocabulary, with everything needed to render it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = ""
    label: str
    help: str
    icon: Annotated[str, AfterValidator(_one_of(ICON_TOKENS, "icon"))]
    severity: Annotated[str, AfterValidator(_one_of(SEVERITIES, "severity"))] = ""
    #: `open` or `settled` for a status and for a run state; empty for every other vocabulary.
    group: Annotated[str, AfterValidator(_one_of(GROUPS, "group"))] = ""


class EnumOption(BaseModel):
    """One admissible value of an enum field, as a consumer renders it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    title: str


class ActionCatalogEntry(BaseModel):
    """How one action is named and what it does. This is where that wording is owned."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    title: str
    #: The confirmation button's wording.
    verb: str
    #: The in-row wording, which differs from `verb`: `Edit…` opens the form, `Apply edit` sends it.
    short_verb: str
    icon: Annotated[str, AfterValidator(_one_of(ICON_TOKENS, "icon"))]
    danger: bool = False
    #: Whether a row of the list offers it too, or only the row's card, where what it acts on can be read first.
    in_list: bool = True
    #: The operator-facing consequence, worded here and served from here. `work-queue.md` carries
    #: the same sentences for a reader, deliberately and by hand, so a change to one is a change to
    #: both; `integration-gateway.md` says so where it sends a reader to that page.
    effect: str


class MutationEnvelope(BaseModel):
    """The fields every mutation carries whatever it does, stated once rather than per action."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    fields: list[ActionField]


class ClientHints(BaseModel):
    """How the gateway asks to be read, so the cadence is its decision and not the consumer's."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    poll_interval_seconds: int
    max_items_per_page: int


class ExecutionFacts(BaseModel):
    """What the run can have in flight at once, and what that means for a reader of the queue."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    #: The statuses in which one claim still holds a job.
    claim_statuses: list[str]
    #: The agent contracts that do not take the run's one research reservation.
    parallel_contracts: list[str]
    serial_note: str
    parallel_note: str
    session_capacity: int


class QueueVocabulary(BaseModel):
    """Every closed vocabulary a queue row can show a value from."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: list[VocabularyEntry]
    wait: list[VocabularyEntry]
    kind: list[VocabularyEntry]
    phase: list[VocabularyEntry]
    #: The run's own lifecycle, which the page reports as `run_state`. It is a dimension of this
    #: vocabulary and not of `status`, which is one row's.
    run_state: list[VocabularyEntry]
    #: What a verdict is to the work that names it, what that verdict claims, and what each kind of
    #: work is. A row's subjects are rendered from these three the way its own ids are rendered
    #: from the ones above.
    subject_role: list[VocabularyEntry]
    verdict_status: list[VocabularyEntry]
    contract: list[VocabularyEntry]
    #: How the attempt each of a row's `sessions` served ended.
    attempt_outcome: list[VocabularyEntry]


class QueueDescriptor(BaseModel):
    """One run's queue, described well enough to render and drive without knowing this engine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    contract_version: str
    #: Over everything in this body but `capabilities` and `run_actions`, which differ per caller
    #: and are therefore outside it, so the queue page can carry the same value. Everything else —
    #: the run's lifecycle and its admissible enum values among it — is run-scoped, not
    #: caller-scoped, and a change to any of it is a change a consumer must re-read.
    descriptor_digest: str
    #: The run's own lifecycle. It decides which run-level actions are offered, so it is digested:
    #: a consumer re-fetches on a changed digest, and a run that ends must reach it that way.
    run_state: DastRunState
    #: The queue capabilities THIS caller holds, not the full set.
    capabilities: list[str]
    client_hints: ClientHints
    mutation_envelope: MutationEnvelope
    execution: ExecutionFacts
    vocabulary: QueueVocabulary
    #: Each enum field's admissible values, by the key an `ActionField.values_from` names. The key
    #: is the field's own name and the values are run-scoped, so they live here and a row points at
    #: them rather than repeating them.
    enums: dict[str, list[EnumOption]]
    #: Actions addressed at the run rather than at one row, emitted per capability held.
    run_actions: list[Affordance]
    action_catalog: dict[str, ActionCatalogEntry]
    #: What a card shows of the row's own fields, by the place a card's group names in `row_fields`.
    card_fields: dict[str, list[CardField]]
