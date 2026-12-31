"""What the queue is, said in data: its vocabulary, its affordances and their addresses.

Every vocabulary list is built by walking the engine's own enum — for phases, the ones a reader is
shown — and reading this module's table for each member, so a member added without an entry raises
here rather than reaching a consumer as a bare id it cannot render. The same tables name the icon
and the operator-facing consequence of each action, which is why the reader documentation
quotes them instead of wording them again.
"""

from __future__ import annotations

from dastlib import kernel as kernel_mod
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.domain_base import field_constraint
from dastlib.domain.queue_card_fields import card_fields
from dastlib.domain.queue_control_models import (
    QueueAction,
    QueueHold,
    QueueMutation,
    QueueQuery,
    QueueRow,
    QueueRowKind,
    QueueRowStatus,
    SubjectRole,
    lifecycle_allows,
    mutations_frozen,
)
from dastlib.domain.queue_descriptor_models import (
    ICON_TOKENS as ICON_TOKENS,
    ActionCatalogEntry,
    ActionField,
    Affordance,
    ClientHints,
    EnumOption,
    ExecutionFacts,
    MutationEnvelope,
    QueueDescriptor,
    QueueVocabulary,
    VocabularyEntry,
)
from dastlib.domain.queue_edit_fields import COMMENT, REASON, EditField, editable_fields
from dastlib.domain.queue_review_models import QuestionGrounds, ReviewOutcome
from dastlib.domain.run_phases import SHOWN_PHASES, RunPhase
from dastlib.domain.workflow_models import (
    HELD_JOB_STATUSES,
    NON_INVESTIGATING_CONTRACTS,
    OPEN_JOB_STATUSES,
    AgentContractName,
    AttemptOutcome,
    JobStatus,
    RejectedProposal,
    WorkflowJob,
)
from dastlib.integration_contract import (
    CONTRACT_VERSION,
    QUEUE_ADDRESSES,
    DastRunState,
    queue_href,
)
from dastlib.workflow.engine_models import WaitReason

#: The affordance that is not a `QueueAction`: it travels as an edit, and it is named apart because
#: admitting a retained lead is a different transition, with its own receipt status and its own
#: refusal when the run's check budget is spent.
ADMIT = "admit"

#: Every affordance this queue offers, and therefore every key of the action catalog. The contract
#: declares an address for each; a name without one would publish an action nobody can send, so the
#: two sets are reconciled here, where both are visible.
ACTION_NAMES = (*(action.value for action in QueueAction), ADMIT)

if set(ACTION_NAMES) != set(QUEUE_ADDRESSES):
    raise RuntimeError(
        "every queue affordance needs one declared address: "
        f"{sorted(set(ACTION_NAMES) ^ set(QUEUE_ADDRESSES))}"
    )

INFO = "info"
GOOD = "good"
ATTENTION = "attention"
BAD = "bad"

#: Whether the queue still owes a decision or work on a row, or has settled it.
OPEN = "open"
SETTLED = "settled"

_JOB_STATUS = {
    JobStatus.PENDING: VocabularyEntry(
        label="Pending", icon="clock",
        help="Queued and unclaimed. The row's wait reason says what it is waiting for.",
    ),
    JobStatus.RUNNING: VocabularyEntry(
        label="Running", icon="play", severity=INFO,
        help="Handed out to a session that holds its claim.",
    ),
    JobStatus.WAITING: VocabularyEntry(
        label="Waiting", icon="hourglass",
        help="Holding its claim while the host supervises a registered experiment.",
    ),
    JobStatus.PUBLICATION_PENDING: VocabularyEntry(
        label="Publishing", icon="upload",
        help="Holding its claim while an accepted result is written down.",
    ),
    JobStatus.COMPLETED: VocabularyEntry(
        label="Completed", icon="check", severity=GOOD,
        help="Finished, and its result taken by the run.",
    ),
    JobStatus.FAILED: VocabularyEntry(
        label="Failed", icon="x", severity=BAD,
        help="The attempt failed. The run may hand it out again unless its effects need reconciling.",
    ),
    JobStatus.CANCELLED: VocabularyEntry(
        label="Cancelled", icon="ban", severity=ATTENTION,
        help="Withdrawn by an operator. The run counts it as not covered and invents no verdict.",
    ),
    JobStatus.DELAYED: VocabularyEntry(
        label="Deferred", icon="forward", severity=ATTENTION,
        help="Offered to the next compatible run. This run counts it as not covered.",
    ),
}

_ROW_STATUS = {
    QueueRowStatus.HOLD_ACTIVE: VocabularyEntry(
        label="Active", icon="pause", group=OPEN, severity=ATTENTION,
        help="A pause an operator placed. No new work is handed out while it stands.",
    ),
    QueueRowStatus.HOLD_RELEASED: VocabularyEntry(
        label="Released", icon="check", group=SETTLED,
        help="A pause that has been lifted.",
    ),
    QueueRowStatus.PROPOSAL_RETAINED: VocabularyEntry(
        label="Retained lead", icon="bulb", group=OPEN, severity=ATTENTION,
        help="A lead the run would not admit. An edit that answers the refusal admits it.",
    ),
    QueueRowStatus.QUESTION_WAITING: VocabularyEntry(
        label="Waiting for a place", icon="hourglass", group=OPEN,
        help="A proposed check the run can perform. The queue review places it; what does not fit goes to the "
             "next run.",
    ),
}

_REVIEW_OUTCOME = {
    ReviewOutcome.ADDED: VocabularyEntry(
        label="Added to this run", icon="play", severity=INFO, help="It became a check of this run.",
    ),
    ReviewOutcome.WAITING: _ROW_STATUS[QueueRowStatus.QUESTION_WAITING],
    ReviewOutcome.REFUSED: _ROW_STATUS[QueueRowStatus.PROPOSAL_RETAINED],
    ReviewOutcome.NOT_NEEDED: VocabularyEntry(
        label="No check needed", icon="ban",
        help="Another proposed check asks the same thing, or a finished check has already answered it.",
    ),
    ReviewOutcome.MERGED: VocabularyEntry(
        label="Findings merged", icon="forward", help="Two checks found the same defect, so it gets one report.",
    ),
    ReviewOutcome.SEPARATE: VocabularyEntry(
        label="Reported separately", icon="note",
        help="The other verdict no longer reports the defect, so this finding keeps its own report.",
    ),
    ReviewOutcome.DISPUTED: VocabularyEntry(
        label="Finding disputed", icon="x", severity=ATTENTION,
        help="Another verdict's evidence contradicts this finding; independent verification settles it.",
    ),
}

#: What a run had seen behind a question, in a reader's words.
GROUNDS_LABEL = {
    QuestionGrounds.DEFECT: "A defect was already seen",
    QuestionGrounds.LEAD: "There is a specific clue",
    QuestionGrounds.COVERAGE: "Nobody has looked here yet",
}

_WAIT = {
    WaitReason.OPERATOR_HOLD: VocabularyEntry(
        label="Paused", icon="pause", severity=ATTENTION,
        help="A pause stands on the whole queue, placed by an operator or because the target or a "
             "dependency stopped answering; releasing it resumes issuance.",
    ),
    WaitReason.OPERATION_WAIT: VocabularyEntry(
        label="Supervised experiment running", icon="hourglass",
        help="The host is supervising a registered experiment this job started.",
    ),
    WaitReason.PUBLICATION_PENDING: VocabularyEntry(
        label="Writing down an accepted result", icon="upload",
        help="The result is accepted and is being published locally.",
    ),
    WaitReason.RETRY_BACKOFF: VocabularyEntry(
        label="Waiting out a retry delay", icon="clock",
        help="A previous attempt set a delay before this work may be handed out again.",
    ),
    WaitReason.REPAIR_BLOCKED: VocabularyEntry(
        label="Blocked on a repair", icon="alert", severity=BAD,
        help="A derived artifact this work depends on is being repaired.",
    ),
    WaitReason.NO_OPERATION_READY: VocabularyEntry(
        label="No operation ready to run", icon="hourglass",
        help="The work this job owns has nothing ready for the host to start.",
    ),
    WaitReason.RESEARCH_ENVIRONMENT: VocabularyEntry(
        label="Waiting for the research environment", icon="hourglass",
        help="Another investigating session holds the run's one research reservation.",
    ),
    WaitReason.SESSION_CAPACITY: VocabularyEntry(
        label="Waiting for a model session", icon="hourglass",
        help="Every model session this run may open at once is in use.",
    ),
    WaitReason.CONCURRENCY_KEY: VocabularyEntry(
        label="Waiting for a resource another job holds", icon="hourglass",
        help="Another job holds the resource this work names, and the two may not overlap.",
    ),
    WaitReason.SOURCE_RERUN: VocabularyEntry(
        label="Waiting for a check to run again", icon="hourglass",
        help="An operator is having the check this work rests on answered again.",
    ),
}

#: A disposition an operator asked for also reaches a row's wait reason, because work that is still
#: held settles only once its executor confirms it stopped. They are part of the same vocabulary a
#: consumer renders that field from.
_WAIT_DISPOSITION = {
    QueueAction.CANCEL: VocabularyEntry(
        label="Settling: cancelled", icon="ban", severity=ATTENTION,
        help="An operator withdrew this work; it settles once its executor confirms it stopped.",
    ),
    QueueAction.DELAY: VocabularyEntry(
        label="Settling: deferred", icon="forward", severity=ATTENTION,
        help="An operator deferred this work; it settles once its executor confirms it stopped.",
    ),
}

_KIND = {
    QueueRowKind.JOB: VocabularyEntry(
        label="Job", icon="play",
        help="Work the run has declared and may hand out.",
    ),
    QueueRowKind.PLANNED: VocabularyEntry(
        label="Planned", icon="clock",
        help="Work the run owes but has not declared yet. Acting on it declares it first.",
    ),
    QueueRowKind.HOLD: VocabularyEntry(
        label="Pause", icon="pause",
        help="A pause an operator placed on the whole queue.",
    ),
    QueueRowKind.PROPOSAL: VocabularyEntry(
        label="Retained lead", icon="bulb",
        help="A check an agent proposed that has no place in this run: it waits for one, or was refused.",
    ),
}

#: The run's own lifecycle, which the queue's `state` does not describe: a finished run whose queue
#: nobody paused still reports `active`. `group` is not written here — it follows `terminal`, the
#: same property the guard applies — so a member cannot be described as open and frozen at once.
_RUN_STATE = {
    DastRunState.ACCEPTED: VocabularyEntry(
        label="Accepted", icon="clock",
        help="Admitted and waiting for the host to start it.",
    ),
    DastRunState.SELECTING: VocabularyEntry(
        label="Selecting work", icon="hourglass",
        help="Choosing what this run will cover before it hands anything out.",
    ),
    DastRunState.RUNNING: VocabularyEntry(
        label="Running", icon="play", severity=INFO,
        help="Handing out work and taking its results.",
    ),
    DastRunState.STOP_REQUESTED: VocabularyEntry(
        label="Stopping", icon="hourglass", severity=ATTENTION,
        help="A stop was asked for and work already handed out is winding down. The queue still "
             "takes every command: withdrawing the rest of the work is what an operator wants here.",
    ),
    DastRunState.SUCCEEDED: VocabularyEntry(
        label="Succeeded", icon="check",
        help="Finished. The queue is the record of what it covered and what it did not.",
    ),
    DastRunState.COMPLETED_WITH_DEGRADATION: VocabularyEntry(
        label="Completed with degradation", icon="alert", severity=ATTENTION,
        help="Finished, having lost something it recorded as a caveat.",
    ),
    DastRunState.FAILED_WITH_PARTIAL_RESULTS: VocabularyEntry(
        label="Failed with partial results", icon="alert", severity=BAD,
        help="Failed after delivering part of what it owed.",
    ),
    DastRunState.FAILED: VocabularyEntry(
        label="Failed", icon="x", severity=BAD,
        help="Failed without delivering what it owed.",
    ),
    DastRunState.STOPPED: VocabularyEntry(
        label="Stopped", icon="ban", severity=ATTENTION,
        help="Stopped on request. The work it never covered is listed as such.",
    ),
}

#: What one verdict is to the work that names it. A consumer builds its sentence from this, the
#: contract's label and the verdict's own status, so no wording about a job's subject is written
#: on the consumer's side.
_SUBJECT_ROLE = {
    SubjectRole.ASSIGNED: VocabularyEntry(
        label="Will answer", icon="clock",
        help="A registered result this work owes and has not answered yet.",
    ),
    SubjectRole.OUTCOME: VocabularyEntry(
        label="Answered", icon="check",
        help="A verdict this work recorded. Its own status says what it found.",
    ),
    SubjectRole.SOURCE: VocabularyEntry(
        label="Working from", icon="bulb",
        help="The verdict this work was raised from — what it validates, re-tests or writes up.",
    ),
}

#: What a recorded verdict claims about its asset. A subject that holds a verdict carries one of
#: these; an `assigned` subject carries none yet. It is the status of the VERDICT, which is not the
#: status of the work that produced it.
_VERDICT_STATUS = {
    VerdictStatus.VULN: VocabularyEntry(
        label="Vulnerable", icon="alert", severity=BAD,
        help="The check found the defect it was looking for on this asset.",
    ),
    VerdictStatus.SAFE: VocabularyEntry(
        label="Safe", icon="check", severity=GOOD,
        help="The check looked and the defect is not there.",
    ),
    VerdictStatus.INCONCLUSIVE: VocabularyEntry(
        label="Inconclusive", icon="hourglass", severity=ATTENTION,
        help="The check could not settle it with what this run could reach.",
    ),
    VerdictStatus.NOT_TESTED: VocabularyEntry(
        label="Not tested", icon="ban", severity=ATTENTION,
        help="No claim was made about this asset, so nothing may be read as an answer.",
    ),
}

#: The headings of a row's card, in no order: `queue_card` lays them out.
CARD_MISSING = VocabularyEntry(
    id="missing", label="Missing for full verification", icon="exclamation", severity=ATTENTION,
    help="What the check needed and did not have. Supply it and the check can be answered.",
)
CARD_CONCLUSION = VocabularyEntry(
    id="conclusion", label="Full conclusion", icon="note", help="The recorder's own summary of the decision.",
)
CARD_ATTEMPTS = VocabularyEntry(
    id="attempts", label="Attempts", icon="play", help="Each time this work was handed out, and what it spent.",
)
CARD_ASSIGNMENT = VocabularyEntry(
    id="assignment", label="Objective, inputs and dependencies", icon="list", help="What this work was asked to do.",
)

#: What each kind of agent work is, so a row's `agent_contract` renders as a name rather than as a
#: key. The set is the engine's own, and a contract added without an entry raises here. A row that
#: is not agent work — a mechanical job, a pause, a retained lead — carries a blank one, which is
#: no entry rather than a missing one.
_CONTRACT = {
    AgentContractName.RECON: VocabularyEntry(
        label="Reconnaissance", icon="bulb",
        help="Maps the surface the run will work from.",
    ),
    AgentContractName.ACCOUNT_PROVISION: VocabularyEntry(
        label="Account provisioning", icon="clock",
        help="Provisions the accounts later work signs in with.",
    ),
    AgentContractName.ENVIRONMENT_PREPARATION: VocabularyEntry(
        label="Environment preparation", icon="clock",
        help="Prepares the fixtures and dependencies this run needs.",
    ),
    AgentContractName.CHANGE_ANALYSIS: VocabularyEntry(
        label="Change analysis", icon="bulb",
        help="Reads what changed in the target's source since the last run.",
    ),
    AgentContractName.CHECK: VocabularyEntry(
        label="Check", icon="play",
        help="Hunts one registered question and records a verdict against it.",
    ),
    AgentContractName.RETEST: VocabularyEntry(
        label="Re-test", icon="check",
        help="Re-tests one reported finding and states whether it is fixed.",
    ),
    AgentContractName.DISCOVERY: VocabularyEntry(
        label="Discovery", icon="bulb",
        help="Extends the worklist from versions, advisories and attack chains.",
    ),
    AgentContractName.VERIFY: VocabularyEntry(
        label="Verification", icon="check",
        help="Independently challenges a stored finding before it is reported.",
    ),
    AgentContractName.PRODVAL: VocabularyEntry(
        label="Production validation", icon="alert",
        help="Re-tests a confirmed finding against the production asset.",
    ),
    AgentContractName.REPORT: VocabularyEntry(
        label="Report", icon="note",
        help="Writes one finding up for the people who will act on it.",
    ),
    AgentContractName.CLOSE: VocabularyEntry(
        label="Close-out", icon="check",
        help="Cleans up what the run created and proposes what it learned.",
    ),
    AgentContractName.SKILL_AUDIT: VocabularyEntry(
        label="Skill audit", icon="pencil",
        help="Rules on the new text of a check.",
    ),
    AgentContractName.SKILL_REVISION: VocabularyEntry(
        label="Skill revision", icon="pencil",
        help="Writes what the run learned into a check, and answers the audit of that text.",
    ),
    AgentContractName.QUEUE_REVIEW: VocabularyEntry(
        label="Queue review", icon="note",
        help="Decides which proposed checks are new and which results answer each other's findings.",
    ),
    AgentContractName.REPAIR: VocabularyEntry(
        label="Repair", icon="alert",
        help="Repairs a derived artifact other work depends on.",
    ),
    AgentContractName.RESEARCH: VocabularyEntry(
        label="Research", icon="bulb",
        help="Answers one research question the run needs settled.",
    ),
}

#: How the attempt one of a row's `sessions` served ended, as the job ledger records it, so a consumer
#: sets accepted spend against discarded spend without deciding which attempt settled the job.
_ATTEMPT_OUTCOME = {
    AttemptOutcome.ACCEPTED: VocabularyEntry(
        label="Accepted", icon="check", severity=GOOD,
        help="The job completed on the attempt this session served.",
    ),
    AttemptOutcome.REJECTED: VocabularyEntry(
        label="Rejected", icon="x", severity=BAD,
        help="The session returned a result and the job did not complete on it: the run refused it, it "
             "reported that the work failed, or it could not be written down.",
    ),
    AttemptOutcome.FAILED: VocabularyEntry(
        label="Failed", icon="alert", severity=ATTENTION,
        help="The attempt ended without returning a result: stopped, interrupted, timed out or crashed.",
    ),
    AttemptOutcome.RUNNING: VocabularyEntry(
        label="Running", icon="play", severity=INFO,
        help="The job still holds the attempt this session serves.",
    ),
}

#: What a reader sees of each shown phase; its name is the phase's own `traits.label`.
_PHASE = {
    RunPhase.PRECONDITIONS: VocabularyEntry(
        label=RunPhase.PRECONDITIONS.traits.label, icon="server",
        help="Gets the code, the test accounts and the services ready, and makes sure DAST itself works.",
    ),
    RunPhase.PLAN: VocabularyEntry(
        label=RunPhase.PLAN.traits.label, icon="list",
        help="Decides what this run checks.",
    ),
    RunPhase.DEPTH: VocabularyEntry(
        label=RunPhase.DEPTH.traits.label, icon="search",
        help="Carries out the checks.",
    ),
    RunPhase.VERIFY: VocabularyEntry(
        label=RunPhase.VERIFY.traits.label, icon="shield",
        help="A second, independent look at each vulnerability found.",
    ),
    RunPhase.PROD_VALIDATION: VocabularyEntry(
        label=RunPhase.PROD_VALIDATION.traits.label, icon="globe",
        help="Checks whether a vulnerability found on a test environment is on production too.",
    ),
    RunPhase.AUDIT: VocabularyEntry(
        label=RunPhase.AUDIT.traits.label, icon="note",
        help="Writes the findings up and stores the results.",
    ),
    RunPhase.TEARDOWN: VocabularyEntry(
        label=RunPhase.TEARDOWN.traits.label, icon="broom",
        help="Removes what the run created.",
    ),
}

_CATALOG = {
    QueueAction.CANCEL: ActionCatalogEntry(
        title="Cancel", verb="Cancel this work", short_verb="Cancel…", icon="ban", danger=True,
        effect=(
            "`cancel` drops the work from this run. The check is marked `operator-cancelled` — never "
            "done — and the run counts it as not covered."
        ),
    ),
    QueueAction.DELAY: ActionCatalogEntry(
        title="Defer", verb="Defer to the next run", short_verb="Defer…", icon="forward", danger=True,
        effect=(
            "`delay` offers the work to the next run of the same target instead. The check is marked "
            "`operator-delayed` — never done — and this run counts it as not covered."
        ),
    ),
    QueueAction.RERUN: ActionCatalogEntry(
        title="Run again", verb="Run this check again", short_verb="Run again…", icon="refresh", in_list=False,
        effect=(
            "The check starts over in a new session, and its new verdict replaces this one. A report already "
            "written from this verdict is then written again. If the check cannot be answered, this verdict stands."
        ),
    ),
    QueueAction.EDIT: ActionCatalogEntry(
        title="Edit", verb="Apply edit", short_verb="Edit…", icon="pencil",
        effect=(
            "An edit reaches only unclaimed pending work and never widens the run's authority. Work "
            "bound to a plan row or a source verdict keeps its assignment and takes an operator note."
        ),
    ),
    QueueAction.PAUSE: ActionCatalogEntry(
        title="Pause", verb="Pause the queue", short_verb="Pause…", icon="pause", danger=True,
        effect=(
            "A pause stops every kind of work being handed out, reports and repairs included; an "
            "explicitly requested run stop and its required cleanup still proceed. It does not stop "
            "an experiment already running: the queue reads pausing while work already handed out "
            "finishes, then paused."
        ),
    ),
    QueueAction.RESUME: ActionCatalogEntry(
        title="Release pause", verb="Release this pause", short_verb="Release…", icon="play",
        effect=(
            "Each pause is released individually, and lifting one does not lift the others. On a "
            "terminal run it releases the pause without restarting the run or authorising new work."
        ),
    ),
    QueueAction.ANNOTATE: ActionCatalogEntry(
        title="Add a note", verb="Record this note", short_verb="Note…", icon="note",
        effect=(
            "A note reaches every session the run opens afterwards as context. It expands no scope, "
            "environment rule, tool or launch permission."
        ),
    ),
    ADMIT: ActionCatalogEntry(
        title="Admit", verb="Admit this lead", short_verb="Admit…", icon="bulb",
        effect=(
            "An edit that answers why the lead was refused turns it into executable work. It is "
            "admitted against this run's remaining check budget, which can refuse it."
        ),
    ),
}

_SERIAL_NOTE = (
    "One investigating job runs at a time: every such session reaches the same stand and the same "
    "callback channel, so two at once make either one's evidence impossible to attribute to a cause."
)
_PARALLEL_NOTE = (
    "Work that only reads what the run already recorded — writing reports, repairs, growing the checks — "
    "takes no part of that reservation and runs alongside it."
)


def _entries(members, table, group=None):
    """One vocabulary list in the enum's own order, refusing a member the table does not describe.

    `group` answers whether a member is still open or has settled. It is a function of the member
    rather than a column of the table, so a vocabulary whose grouping the engine already decides —
    a job status, a run lifecycle — cannot be described as grouped one way and answered another.
    A vocabulary whose entries carry their own group, or none, is built without it.
    """
    return [
        table[member].model_copy(update={
            "id": str(member), **({"group": group(member)} if group else {}),
        })
        for member in members
    ]


def _owed(status):
    """Whether the run still owes work on a job in this status."""
    return OPEN if status in OPEN_JOB_STATUSES else SETTLED


def _settled(state):
    """Whether this run lifecycle has settled — the same answer the mutation guard gives."""
    return SETTLED if state.terminal else OPEN


def review_outcomes() -> dict[ReviewOutcome, VocabularyEntry]:
    """What became of each subject a queue review decided, in the order its card lists them."""
    return {ReviewOutcome(entry.id): entry for entry in _entries(ReviewOutcome, _REVIEW_OUTCOME)}


def vocabulary() -> QueueVocabulary:
    """Every closed vocabulary a queue row shows a value from, generated from the engine's enums."""
    return QueueVocabulary(
        status=[*_entries(JobStatus, _JOB_STATUS, _owed), *_entries(QueueRowStatus, _ROW_STATUS)],
        wait=[*_entries(WaitReason, _WAIT),
              *_entries([row for row in QueueAction if row.traits.leaves_uncovered], _WAIT_DISPOSITION)],
        kind=_entries(QueueRowKind, _KIND),
        phase=_entries(SHOWN_PHASES, _PHASE),
        run_state=_entries(DastRunState, _RUN_STATE, _settled),
        subject_role=_entries(SubjectRole, _SUBJECT_ROLE),
        verdict_status=_entries(VerdictStatus, _VERDICT_STATUS),
        contract=_entries(AgentContractName, _CONTRACT),
        attempt_outcome=_entries(AttemptOutcome, _ATTEMPT_OUTCOME),
    )


#: The enum field whose values a row names rather than carries. Its key in the descriptor's `enums`
#: is the field's own name, so a consumer joins the two without a second mapping.
_ENUM = "enum"


def _field(spec: EditField, *, value="") -> ActionField:
    return ActionField(
        name=spec.name, type=spec.type, required=spec.required, read_only=spec.read_only,
        max_length=spec.max_length, value=value,
        values_from=spec.name if spec.type == _ENUM else "", help=spec.help,
    )


def _edit_fields(job) -> list[ActionField]:
    """The fields of an edit of this row: everything it shows, then the shared reason.

    A field this row shows read-only is still shown, so an operator sees what the work carries;
    `submittable_fields` is what decides whether the command path takes it back.
    """
    return [
        _field(spec, value=getattr(job, spec.name, "")) for spec in editable_fields(job)
    ] + [_field(REASON)]


def enum_options(values) -> list[EnumOption]:
    """One enum's admissible values as a consumer renders them."""
    return [EnumOption(id=row, title=row) for row in values]


def _offer(name, fields, **values) -> Affordance:
    """One affordance at the address the contract declares for it.

    The method and the path are `integration_contract.QUEUE_ADDRESSES`', not this module's: the
    gateway registers its routes from the same entries, so an address published to a consumer and
    the route that serves it are one declaration rather than two that have to be kept equal.
    """
    action = str(name)
    return Affordance(
        name=name, method=QUEUE_ADDRESSES[action].method,
        href=queue_href(action, **values), fields=fields,
    )


def job_affordances(run_id, job, allowed_actions) -> list[Affordance]:
    """What an operator may do to this job row, addressed and with its fields.

    `allowed_actions` stays the one decision about WHICH actions a row offers; this says what each
    one carries.
    """
    fields = {
        QueueAction.CANCEL: [_field(REASON)],
        QueueAction.DELAY: [_field(REASON)],
        QueueAction.RERUN: [_field(REASON)],
        QueueAction.EDIT: _edit_fields(job),
    }
    return [
        _offer(name, fields[name], run_id=run_id, item_id=job.job_id) for name in allowed_actions
    ]


def hold_affordances(run_id, hold_id, *, released) -> list[Affordance]:
    """A pause is released at its own address, by its own id. A released one offers nothing."""
    if released:
        return []
    return [_offer(QueueAction.RESUME, [_field(REASON)], run_id=run_id, hold_id=hold_id)]


def proposal_affordances(run_id, proposal) -> list[Affordance]:
    """A retained lead offers admission, not an edit: a different transition with its own refusal.

    Offered for every retained lead; what narrows it is applied elsewhere — the run's lifecycle
    where the row is assembled, and the caller's capabilities at the tenant boundary. The run's
    remaining check budget can refuse the admission itself, as the action catalog says.
    """
    return [_offer(ADMIT, _edit_fields(proposal), run_id=run_id, item_id=proposal.job_id)]


def run_affordances(run_id, *, frozen) -> list[Affordance]:
    """What may be done to the run rather than to one row.

    Every one of them, whoever is asking: which of these a particular caller is offered is decided
    where capabilities are known, so this module holds no capability vocabulary of its own. A run
    whose lifecycle refuses mutations offers none of them, by the same rule the guard applies.
    """
    return [
        _offer(name, fields, run_id=run_id)
        for name, fields in (
            (QueueAction.PAUSE, [_field(REASON)]),
            (QueueAction.ANNOTATE, [_field(COMMENT), _field(REASON)]),
        )
        if lifecycle_allows(name, frozen=frozen)
    ]


def _mutation_envelope() -> MutationEnvelope:
    """The two fields every mutation carries, so no action repeats them."""
    return MutationEnvelope(fields=[
        ActionField(
            name="request_id", required=True,
            max_length=field_constraint(QueueMutation, "request_id", "max_length"),
            help="Minted by the caller. An identical retry returns the first command's receipt.",
        ),
        ActionField(
            name="expected_revision", type="int", required=True,
            help="The `revision` of the queue page this command was decided against.",
        ),
    ])


def build(*, run_id, run_state, capabilities, session_capacity, poll_interval_seconds,
          enum_values) -> QueueDescriptor:
    """One run's queue descriptor, digest included.

    `enum_values` are this run's admissible values for each enum field — the check skills, the assets
    it may reach and the source repositories it declares. They live here, once, and each row's field
    names the key it uses.

    `run_state` is the run's own lifecycle, which decides whether the run-level actions are offered
    at all. It is a digested field, unlike `run_actions` itself: a lifecycle is not who is asking,
    so it is the description changing, and the digest is the only re-fetch signal a consumer is
    told to watch.
    """
    descriptor = QueueDescriptor(
        contract_version=CONTRACT_VERSION,
        descriptor_digest="",
        run_state=run_state,
        capabilities=sorted(capabilities),
        client_hints=ClientHints(
            poll_interval_seconds=poll_interval_seconds,
            max_items_per_page=field_constraint(QueueQuery, "limit", "le"),
        ),
        mutation_envelope=_mutation_envelope(),
        execution=ExecutionFacts(
            claim_statuses=[str(status) for status in HELD_JOB_STATUSES],
            parallel_contracts=sorted(str(contract) for contract in NON_INVESTIGATING_CONTRACTS),
            serial_note=_SERIAL_NOTE,
            parallel_note=_PARALLEL_NOTE,
            session_capacity=session_capacity,
        ),
        vocabulary=vocabulary(),
        enums={name: enum_options(values) for name, values in sorted(enum_values.items())},
        run_actions=run_affordances(run_id, frozen=mutations_frozen(run_state)),
        action_catalog={str(name): _CATALOG[name] for name in ACTION_NAMES},
        card_fields=card_fields(WorkflowJob, RejectedProposal, QueueHold, QueueRow),
    )
    return descriptor.model_copy(update={"descriptor_digest": digest_of(descriptor)})


def digest_of(descriptor: QueueDescriptor) -> str:
    """A digest over the part of the descriptor every caller of this run receives alike.

    `capabilities` and `run_actions` differ per caller, so they stay outside it: the queue page
    carries this same value, and the page is projected without knowing who is asking.
    """
    return kernel_mod.canonical_digest(
        descriptor.model_dump(mode="json", exclude={"descriptor_digest", "capabilities", "run_actions"})
    )
