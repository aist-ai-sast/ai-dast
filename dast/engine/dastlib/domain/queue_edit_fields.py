"""Which `QueueEdit` keys one queue row accepts, and how a form may offer each.

One owner. The command path refuses a change set that reaches past what `editable_fields` returns,
and the queue projection advertises exactly that set, so an affordance a consumer is handed cannot
differ from what the command path accepts. Every ceiling is read from the model that enforces it
rather than restated here.
"""

from __future__ import annotations

import dataclasses

from dastlib.domain.domain_base import field_constraint
from dastlib.domain.queue_control_models import QueueEdit, QueueMutation
from dastlib.domain.workflow_models import JobPurpose


def _max_length(model, name) -> int:
    """The ceiling one model field enforces, so an advertised limit cannot drift from it."""
    return field_constraint(model, name, "max_length")


@dataclasses.dataclass(frozen=True)
class EditField:
    """One key of a queue mutation: what a form renders, its ceiling, and why it is fixed when it is.

    `type` is empty exactly when `read_only` is set: the value is shown so an operator can see what
    the work carries, and the command path refuses it — `submittable_fields` is what both sides read,
    so a key a form is told it cannot send is a key the command path does not take.
    """

    name: str
    type: str = "text"
    max_length: int = 0
    required: bool = False
    read_only: bool = False
    help: str = ""


#: Context for whoever runs the work. It is read beside the run's annotations and changes no part of
#: the work's authority, which is why it is the one key work bound to a plan row or a source verdict
#: still accepts.
OPERATOR_NOTE = EditField(
    "operator_note",
    max_length=_max_length(QueueEdit, "operator_note"),
    help="Context for whoever runs this work. It adds to the assignment and replaces no part of it.",
)
OBJECTIVE = EditField(
    "objective",
    max_length=_max_length(QueueEdit, "objective"),
    help="The question this work answers.",
)
SKILL = EditField(
    "skill",
    type="enum",
    max_length=_max_length(QueueEdit, "skill"),
    help="The methodology this check follows, named by one invocable check skill.",
)
#: An enum rather than text, so the queue cannot widen the engagement by construction: its values
#: are the assets this run is already permitted to reach. An asset an agent proves related is
#: admitted by the scope-relation path, not from here.
SCOPE = EditField(
    "scope",
    type="enum",
    help="An asset this run is already permitted to reach. The queue cannot widen the engagement.",
)
#: An enum of the repositories the run's spec declares, because which one a source-reading check reads
#: is a reason the run refuses such work: on a target naming several, a check naming none binds no
#: checkout. The edit is judged as the work's admission was, so it can answer that refusal.
REPOSITORY = EditField(
    "repository",
    type="enum",
    max_length=_max_length(QueueEdit, "repository"),
    help="The source repository this check reads, one of those this target declares.",
)
ASSET = EditField(
    "asset",
    type="enum",
    help="The part of the target this check is about. Its finding keeps the name when the address changes.",
)
#: Shown, never submitted: these are the sources the work was addressed to, and nothing revalidates
#: a replacement, so repointing them from the queue would change what a session is handed unchecked.
INPUTS = EditField(
    "inputs",
    type="",
    read_only=True,
    help="Fixed here: the sources this work was addressed to.",
)

#: Carried by every mutation rather than by one action, so it is a field of each.
REASON = EditField(
    "reason",
    required=True,
    max_length=_max_length(QueueMutation, "reason"),
    help="Why this is being done. It is kept in the queue history against the actor who sent it.",
)
COMMENT = EditField(
    "comment",
    required=True,
    max_length=_max_length(QueueMutation, "comment"),
    help="The note to record against the run.",
)

#: The fields whose admissible values the run resolves. A field added here without a source in
#: `queue_projection.enum_values` is refused there rather than published with an empty option list.
ENUM_FIELDS = (SKILL, SCOPE, ASSET, REPOSITORY)

_BOUND_FIELDS = (OPERATOR_NOTE,)
_CHECK_FIELDS = (OBJECTIVE, SKILL, REPOSITORY, SCOPE, ASSET, INPUTS, OPERATOR_NOTE)
_UNBOUND_FIELDS = (OBJECTIVE, SCOPE, INPUTS, OPERATOR_NOTE)


def editable_fields(job) -> tuple[EditField, ...]:
    """Every key an edit of this row shows, submittable or not, in the order a form shows them.

    Work the run is bound to — a plan row it must be able to claim coverage of, or the verdict a
    verification derives from — takes context only: changing its assignment would let the run report
    a row it did not execute. `skill`, `asset` and `repository` belong to a check, the one purpose that resolves
    a methodology and binds a source checkout.
    """
    if job.plan_rows or job.source_verdict_id:
        return _BOUND_FIELDS
    return _CHECK_FIELDS if job.purpose == JobPurpose.CHECK else _UNBOUND_FIELDS


def submittable_fields(job) -> tuple[EditField, ...]:
    """The keys the command path accepts for this row: what it shows, minus what it shows read-only.

    The one owner of that answer. A form is built from `editable_fields` and refused by this, so a
    key advertised as unsubmittable and a key the command path rejects are the same set by
    construction rather than by two lists agreeing.
    """
    return tuple(field for field in editable_fields(job) if not field.read_only)
