"""The mechanical stages a run performs without a model, and what each one owes when it is done.

A handler is a callable the engine looks up by `handler_id` and a postcondition read off the run's own
artifacts afterwards. Neither is a shell string: `workflow-next` resolves the id against this registry, so
nothing a gateway payload carries can become a command.

The callables themselves are injected by the CLI row that owns them, the way `reporting.commands` already
takes `report`/`relink`. This module therefore imports no command module and the registry can import it.

The application service reserves the run id and durable launch facts before Phase 0.  Therefore Phase 1
restore/scenario preparation and Phase 2 snapshot are ordinary restartable mechanical stages; performing
them in bootstrap would put Phase 0 research after Phase 2. Agent-session logging is proved by the runner's
session arming, the ordinary job's hook records and the final transcript/evidence audit; it does not spend a
separate model job merely to create a nested subagent.

The logging canary IS a stage, and what it can read depends on WHO called the dispatcher. A session typing
`dast workflow-next` produces a logged tool call, so the canary arms in one call and verifies in the next —
the hook records a call only after it returns, and `ends_call` is how a stage says it must not run in the
call that produced the entry it reads. A host process calling the dispatcher produces no logged call at
all, so for that caller there is nothing to arm: what proves the log is live is the entry the run's own
first session already left, and the verifying half looks for that instead.
"""

from __future__ import annotations

import dataclasses
import os
from collections.abc import Callable
from enum import StrEnum

from dastlib import run_folder
from dastlib.domain.artifact_models import TrackerSyncStatus
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import JobPurpose, RepairWork, RestartPolicy, UnrecoverablePolicy
from dastlib.workflow.stage_facts import SkillGrowthOutcome

#: The stage whose completion means this run's reports and durable snapshot exist. Named once: it is
#: the gate three other modules ask about, and a misspelling in any of them reads as "not published"
#: with nothing failing.
PUBLISH_HANDLER_ID = "phase-8-publish"

#: The stage that writes this run's audited skill growth into the corpus. Terminal, not a phase
#: stage: it may only write once the reports have reached their durable destination, which the
#: publish above does, and which no point inside the dispatch loop has reached yet. The id spells
#: what the stage used to do and stays because a ledger row addresses it.
SKILL_GROWTH_HANDLER_ID = "phase-9-skill-growth-proposal-finalize"

#: The stage that verifies Phase 9's cleanup and releases the connection; the finalizer drives it too.
TEARDOWN_HANDLER_ID = "phase-9-teardown"

#: The Phase-8 stages the finalizer also drives, addressed by these names there as here.
COVERAGE_HANDLER_ID = "phase-8-coverage"
EXPORT_HANDLER_ID = "phase-8-export"
AUDIT_HANDLER_ID = "phase-8-audit"


class StageCallable(StrEnum):
    """The key each mechanical stage's callable is injected under; the CLI binds one per member."""

    ACCOUNT_PRECONDITIONS = "account_preconditions"
    RESTORE_PREPARE = "restore_prepare"
    SNAPSHOT = "snapshot"
    SELFTEST = "selftest"
    CHANGESET = "changeset"
    TRACKER_SYNC = "tracker_sync"
    PLAN_BUILD = "plan_build"
    RECORD_COVERAGE = "record_coverage"
    EXPORT_FINDINGS = "export_findings"
    REINDEX_AND_AUDIT = "reindex_and_audit"
    PUBLISH = "publish"
    TEARDOWN = "teardown"
    SKILL_GROWTH_APPLY = "skill_growth_apply"


def scenario_callable(handler_id) -> str:
    """The key a scenario's own mechanical step is injected under, beside the members above."""
    return f"scenario:{handler_id}"


class HandlerOutcome:
    """One handler's result: whether its postcondition holds, and what to tell an operator if not."""

    def __init__(self, *, ok, detail="", gate_request=None):
        self.ok = bool(ok)
        self.detail = str(detail or "")
        # A mechanical operator can discover that it lacks authority only while it is running (source
        # authentication and a deployed-source pin are the concrete cases).  Keep the typed request out
        # of the durable result while carrying it back to the dispatcher, which is the one layer that
        # knows whether this run is attended or policy-driven.
        self.gate_request = gate_request

    def to_dict(self):
        return {"ok": self.ok, "detail": self.detail}

    @classmethod
    def from_performed_row(cls, row):
        """One row of a dispatch's `performed` list, read back as the outcome it carries.

        The row is a plain dict because it is published in `Decision.performed`, which contracts and
        the CLI read as JSON. That is why this read refuses a row without `ok` instead of defaulting:
        `.get("ok")` answers `None` for a row whose shape drifted, and a caller turning that into a
        verdict reports a stage that ran as one that failed — an invented failure, which is the thing
        the terminal path exists to stop reporting.
        """
        if not isinstance(row, dict) or "ok" not in row:
            carried = sorted(row) if isinstance(row, dict) else type(row).__name__
            raise ValueError(f"performed stage row carries no outcome: {carried}")
        return cls(ok=row["ok"], detail=row.get("detail", ""))


# `frozen` because `HANDLERS_BY_ID` is a process-wide registry: a caller that overrides a field
# without copying first would change the declaration for every later run in the process. `eq=False`
# keeps these declarations compared by identity, which is what `engine`'s `row not in first` needs —
# value equality there would make two handlers agreeing on every field the same handler.
@dataclasses.dataclass(frozen=True, eq=False)
class Handler:
    """One mechanical stage: the callable to run, the postcondition that says it happened, and whether it
    applies to this run at all.

    `callable_name` is a key into the mapping the caller injects rather than an import path, so this
    registry names no command module and cannot be pointed at an arbitrary attribute.
    """

    handler_id: str
    _: dataclasses.KW_ONLY
    phase: RunPhase
    objective: str
    callable_name: StageCallable
    postcondition: Callable | None
    applies: Callable | None = None
    #: What a restart does to this stage if it was interrupted mid-flight. `requeue` is right only for
    #: a stage that may simply be performed again; a stage whose effect cannot be repeated says `fail`
    #: and leaves the decision to a person.
    restart: RestartPolicy = RestartPolicy.REQUEUE
    #: Whether the dispatcher answers its caller after this stage instead of performing the next one.
    #: True only for a stage whose effect the NEXT host call has to observe: the host logs a call after
    #: it returns, so a stage reading that log cannot run in the call that produced the entry.
    ends_call: bool = False
    #: Whether this stage's completed answer no longer holds, read from the facts; such a stage is reopened
    #: and performed again. Only for a stage whose record is a function of run state that can change after
    #: it ran — a stage that answered once and whose inputs have not moved is never repeated.
    stale: Callable | None = None
    #: Whether a run being WOUND DOWN performs this stage before it hands out anything. Ordinarily work
    #: comes first, because a stage can consume what a job produced. True only for a stage a stopped
    #: run still owes whatever else is open: releasing what the run raised cannot wait on a job that a
    #: stop means nobody will perform.
    first_when_closing: bool = False
    #: Some collectors are inputs to this phase's research rather than consumers of it. They execute
    #: before scenario steps and ordinary jobs; post-agent stages remain the default. Phase 4 is the
    #: important split: changeset/tracker first, change analysis next, plan-build last.
    before_agent: bool = False
    #: Optional agent work derived from a failed mechanical gate: `(store, run_id) -> RepairWork`, whose
    #: `destinations` are what a repair may rewrite and are empty when the failure needs a person.
    #: This keeps the handler declaration as the owner of its recovery path instead of branching on an id
    #: in core.
    failure_work: Callable | None = None
    #: What this stage means when it failed and `failure_work` has nothing to repair. `fail` stops the
    #: run, which is right for a stage whose effect the rest of the run depends on. `continue` is for a
    #: stage that can produce a REDUCED but real effect: the run carries on and delivers what it has,
    #: with the shortfall recorded as an operator action, instead of losing everything after this
    #: point over a part of the work. A stage may only say `continue` if its postcondition can tell a
    #: reduced effect from no effect at all — the engine requires that postcondition to hold.
    #: `unaffected` is for a stage the run's own work neither produced nor depends on: its row is not
    #: required work, so its fault is reported as the stage's and leaves the run's verdict alone.
    on_unrecoverable: UnrecoverablePolicy = UnrecoverablePolicy.FAIL
    #: Whether a failed attempt at this stage holds the next one until its retry delay expires. A
    #: delay spaces attempts across later dispatch, so a caller that passes the stage once and never
    #: returns copies the handler with this false: honouring a delay nothing will lift is not caution,
    #: it is never retrying at all.
    honours_retry_delay: bool = True

    @property
    def postcondition_output(self) -> str:
        """The output this stage's job declares and its settled result acknowledges."""
        return f"{self.handler_id}-postcondition"

    def applies_to(self, facts):
        """Whether this run performs this stage. A stage that does not apply is not a stage that passed."""
        return True if self.applies is None else bool(self.applies(facts))

    def check(self, state, *, exit_status, context):
        """The stage's postcondition. `exit_status` is what the callable returned — `0` for success,
        `None` when there is no status to read.

        A stage whose command IS the gate declares no postcondition beyond that status, because there is
        no second observable to read: the audit's own PASS is the fact, not a file it leaves behind.

        The postcondition is asked whatever the exit status, and a non-zero status is never ok. When the
        postcondition can name the shortfall its wording is used; `f"{callable} exited {n}"` is the
        fallback for one that sees nothing to add.
        """
        outcome = self.postcondition(state, context) if self.postcondition is not None else HandlerOutcome(ok=True)
        if exit_status in (None, 0):
            return outcome
        if outcome.ok:
            return HandlerOutcome(ok=False, detail=f"{self.callable_name} exited {exit_status}")
        # Both: the postcondition says which shortfall it is, and the status is the only thing that
        # distinguishes two callables failing one postcondition for different reasons. Dropping either
        # trades one discriminator for the other.
        if not outcome.detail:
            return HandlerOutcome(ok=False, detail=f"{self.callable_name} exited {exit_status}")
        return HandlerOutcome(
            ok=False,
            detail=f"{outcome.detail} ({self.callable_name} exited {exit_status})",
            gate_request=outcome.gate_request,
        )


def _coverage_recorded(state, context):
    """Coverage is recorded, unless this run's scenario counts no enumerable surface.

    `record-coverage` exits 0 for such a scenario and writes nothing, which is why the exit status alone
    cannot answer this: read as done, a scenario that DOES count surface would pass with no record.
    """
    if not context.scenario_counts_surface:
        return HandlerOutcome(ok=True, detail="scenario counts no enumerable surface")
    if state.coverage.recorded():
        return HandlerOutcome(ok=True)
    return HandlerOutcome(ok=False, detail="no coverage record for a scenario that counts surface")


def _publication_landed(state, context):
    """The run's report page exists, and the durable snapshot left the box.

    Two facts, because `publish` answers 0 to both halves: it exits non-zero only when the durable
    snapshot did not land, and it skips the run's own page — for a production standing it cannot read,
    or a tree it cannot write — while still exiting 0. Read from the exit status alone, the stage
    completes and the run closes with no `_runs/<run>/index.html` for anything downstream to open.

    Where the operator opted the durable gate out the stage is settled WITH its degradation named:
    reporting it as a failure retries `publish` on every call and the run can never close, which is a
    supported configuration turned into an unrecoverable stop.
    """
    del state
    if not context.run_report_published:
        return HandlerOutcome(ok=False, detail="publish left this run without its own report page")
    if context.durability_required:
        return HandlerOutcome(ok=True)
    return HandlerOutcome(
        ok=True, detail="durable push is opted out (DAST_REQUIRE_DURABLE), so nothing left the box"
    )


def _worklist_built(state, context):
    """`plan-build` owes a floor to a run that owes the required checks, and at least one row to any other.

    Every scenario's floor is non-empty — a static `required_checks` list, or one row per selected asset — so
    no floor means the run would test nothing while reporting a plan, which is the silent shrink of a check
    list rather than an honest incomplete."""
    del state
    if context.floor_rows > 0 or (context.plan_rows > 0 and not context.owes_required_checks):
        return HandlerOutcome(ok=True)
    if context.plan_rows > 0:
        return HandlerOutcome(
            ok=False,
            detail="plan-build produced no floor rows, so this run's required checks are missing "
                   "(a scenario whose floor comes from selected assets needs its scoped asset list)",
        )
    return HandlerOutcome(ok=False, detail="plan-build produced no rows for this run to execute")


def _envelope_assembled(state, context):
    """`export-findings` writes the run's integration envelope, and the gateway serves that exact file."""
    del state
    if context.envelope_assembled:
        return HandlerOutcome(ok=True)
    return HandlerOutcome(ok=False, detail="no integration envelope was assembled for this run")


def _teardown_complete(state, context):
    """The run's connection, its prepared services and every cleanup its environment policy requires were released.

    A connection still up after the run is the operator's host left on a VPN nobody asked for, so the
    stage that drops it owes a recorded outcome rather than a best effort.
    """
    del state
    if context.teardown_complete:
        return HandlerOutcome(ok=True)
    if context.phase_nine_closed is False:
        return HandlerOutcome(
            ok=False,
            detail=(
                "Phase 9's closer did not complete, so no cleanup result was published and none could "
                "be verified — whatever this run created may still be standing"
            ),
        )
    return HandlerOutcome(
        ok=False,
        detail=(
            "teardown left the connection up or a prepared service running, or agent cleanup failed "
            "independent verification"
        ),
    )


def _repair_left_out_reports(store, run_id):
    # Imported where it is used: the export reaches the scenario registry, and a scenario imports this module.
    from dastlib import aist_export as aist_export_mod

    return RepairWork(
        purpose=JobPurpose.TROUBLESHOOT,
        objective="Correct the finding report in `authorized_staged_destinations`, which the delivery left out for "
                  "the reasons in `validation_failures`. Return the typed terminal diagnosis instead when a reason "
                  "is about a field outside `repairable_fields`, or is in engine code or in the contract.",
        inputs=("finding reports excluded from the Phase 8 envelope",),
        destinations=tuple(aist_export_mod.repairable_primary_finding_destinations(
            store.runs_dir, run_id, store.reports_dir)),
    )


def _skill_growth_settled(state, context):
    """Pass on either outcome, and say which — a reduced effect is not the absence of one."""
    del state
    if context.skill_growth == SkillGrowthOutcome.APPLIED:
        return HandlerOutcome(ok=True)
    if context.skill_growth == SkillGrowthOutcome.PRESERVED:
        return HandlerOutcome(
            ok=True,
            detail="Phase 9 preserved this run's skill growth instead of writing it into the corpus",
        )
    return HandlerOutcome(
        ok=False,
        detail="Phase 9 skill growth was neither applied nor preserved for a later landing",
    )


def _changeset_built(state, context):
    """The drift artifact exists, which is what a reader acts on and what the plan's change-driven rows are
    built from. A run whose drift was never computed plans as if nothing changed."""
    del state
    if context.changeset_built:
        return HandlerOutcome(ok=True)
    return HandlerOutcome(ok=False, detail="no change-intelligence artifact for this run")


def _tracker_recorded(state, context):
    """A tracker sync that came back `partial` or `failed` is a recorded input degradation, not an empty
    successful source — so the stage holds either way, and the outcome names which it was."""
    del state
    status = context.tracker_status
    if status == TrackerSyncStatus.COMPLETE:
        return HandlerOutcome(ok=True)
    if not status:
        return HandlerOutcome(ok=False, detail="tracker sync recorded no status for this run")
    return HandlerOutcome(ok=True, detail=f"tracker input degraded: {status}")


def _phase_1_prepared(state, context):
    """Restore and scenario post-restore mechanics reached their durable checkpoint."""
    del state
    path = run_folder.workflow_checkpoint_file(
        context.runs_dir, context.run_id, run_folder.Checkpoint.PHASE_1_PREPARED)
    return HandlerOutcome(
        ok=bool(path and os.path.isfile(path)),
        detail="Phase 1 restore/source preparation checkpoint is absent",
    )


def _account_preconditions_ready(state, context):
    """Every credential ref admission found missing now resolves in the configured store."""
    del state
    missing = context.missing_account_refs
    if not missing:
        return HandlerOutcome(ok=True)
    if context.account_preconditions_ready:
        return HandlerOutcome(ok=True)
    return HandlerOutcome(
        ok=False,
        detail="credential refs remain missing after the Phase 1 account-preconditions job: "
               + ", ".join(missing),
    )


def _snapshot_armed(state, context):
    """Phase 2 produced the immutable spec and resolved-target snapshot used by later jobs."""
    del state
    runs_dir, run_id = context.runs_dir, context.run_id
    armed = run_folder.armed_target_spec(runs_dir, run_id) if runs_dir and run_id else {}
    resolved = run_folder.resolved_target_file(runs_dir, run_id) if runs_dir and run_id else ""
    if armed and resolved and os.path.isfile(resolved):
        return HandlerOutcome(ok=True)
    return HandlerOutcome(ok=False, detail="Phase 2 did not arm target-spec and resolved-target artifacts")


#: The one stage a scenario opts into by naming it in a step's `requires_stages`. Bound once because
#: the handler's own `applies` tests for it: spelled twice, a rename keeps compiling and the stage
#: silently stops applying — and a stage that does not apply is not a stage that failed.
PHASE_4_CHANGESET = "phase-4-changeset"


#: Announcing a phase is not a stage: the dispatcher moves the run from one phase to the next itself and
#: verifies the state recorded it, so a stage declaring the same effect would perform it twice.
#:
#: The run's mechanical stages, in the order a run performs them. Each id is stable: it is what a job in
#: the ledger carries, so a run interrupted between two of them resumes at the one with no outcome yet.
_DECLARED_HANDLERS = (
    Handler(
        "phase-1-account-preconditions",
        phase=RunPhase.AUTH,
        objective="Verify every missing account ref was provisioned before history/source preparation",
        callable_name=StageCallable.ACCOUNT_PRECONDITIONS,
        postcondition=_account_preconditions_ready,
        applies=lambda facts: bool(facts.missing_account_refs),
    ),
    Handler(
        "phase-1-restore-prepare",
        phase=RunPhase.AUTH,
        objective="Restore canonical history, synchronise source and pin the deployed revision",
        callable_name=StageCallable.RESTORE_PREPARE,
        postcondition=_phase_1_prepared,
    ),
    Handler(
        "phase-2-snapshot",
        phase=RunPhase.SNAPSHOT,
        objective="Arm the immutable run snapshot once the target is prepared",
        callable_name=StageCallable.SNAPSHOT,
        postcondition=_snapshot_armed,
        applies=lambda facts: bool(facts.has_workflow_launch),
    ),
    Handler(
        "phase-2-selftest",
        phase=RunPhase.SNAPSHOT,
        objective="Check the engine's own invariants before the run does any work",
        callable_name=StageCallable.SELFTEST,
        postcondition=None,
    ),
    Handler(
        PHASE_4_CHANGESET,
        phase=RunPhase.PLAN,
        objective="Build this run's change intelligence: what drifted since the last baseline",
        callable_name=StageCallable.CHANGESET,
        postcondition=_changeset_built,
        before_agent=True,
        applies=lambda facts: PHASE_4_CHANGESET in facts.scenario_stage_ids,
    ),
    Handler(
        "phase-4-tracker-sync",
        phase=RunPhase.PLAN,
        objective="Store this run's known-issue input from the tracker",
        callable_name=StageCallable.TRACKER_SYNC,
        postcondition=_tracker_recorded,
        applies=lambda facts: bool(facts.has_tracker),
        before_agent=True,
    ),
    Handler(
        "phase-4-plan-build",
        phase=RunPhase.PLAN,
        objective="Materialise this run's worklist: floor, explore and change-driven rows, or the findings it re-tests",
        callable_name=StageCallable.PLAN_BUILD,
        postcondition=_worklist_built,
    ),
    Handler(
        COVERAGE_HANDLER_ID,
        phase=RunPhase.AUDIT,
        objective="Record how much of its surface this run analysed",
        callable_name=StageCallable.RECORD_COVERAGE,
        postcondition=_coverage_recorded,
        # Coverage is recorded after the final verdict and before report authorship; export reads that record.
        before_agent=True,
        # Measured again only when the check ids the run has analysed differ from those it measured from:
        # the record is replaced, not appended, so a check a later job analyses in this phase is counted.
        stale=lambda facts: not facts.coverage_current,
        applies=lambda facts: facts.owes_coverage,
    ),
    Handler(
        EXPORT_HANDLER_ID,
        phase=RunPhase.AUDIT,
        objective="Assemble this run's integration envelope from every finding it stored",
        callable_name=StageCallable.EXPORT_FINDINGS,
        postcondition=_envelope_assembled,
        # A stage rather than each report job's own last step: the envelope is ONE file per run, so N
        # sessions each assembling it would ship whichever of them wrote last. Stages run after the phase's
        # work, so this runs once every report job has settled.
        #
        # Only for a run an integrator is waiting on, which is the same test the audit's own envelope gate
        # applies: an interactive run has nobody to hand an envelope to.
        applies=lambda facts: bool(facts.needs_envelope),
        # An envelope this attempt wrote that is schema-valid but short some findings is a REDUCED
        # delivery, and `_envelope_assembled` is what tells that from no envelope at all. The run keeps
        # its remaining phases — cleanup, skill growth, teardown — and the shortfall travels as
        # `excluded_findings`, an audit PARTIAL line and an operator action.
        on_unrecoverable=UnrecoverablePolicy.CONTINUE,
        failure_work=_repair_left_out_reports,
    ),
    Handler(
        AUDIT_HANDLER_ID,
        phase=RunPhase.AUDIT,
        objective="Reindex the run and audit it against the floor and its evidence",
        callable_name=StageCallable.REINDEX_AND_AUDIT,
        # The audit is itself the gate: its PASS is the fact, and this stage re-decides none of its gates.
        # Finding packaging is repaired by the export stage that validates it; audit never changes findings.
        postcondition=None,
    ),
    Handler(
        PUBLISH_HANDLER_ID,
        phase=RunPhase.AUDIT,
        objective="Regenerate the report set and commit the durable snapshot",
        callable_name=StageCallable.PUBLISH,
        postcondition=_publication_landed,
        # An interrupted publish is not requeued: the report set is idempotent but the durable snapshot
        # is already committed, so whether to commit another is a person's call.
        restart=RestartPolicy.FAIL,
    ),
    Handler(
        TEARDOWN_HANDLER_ID,
        phase=RunPhase.TEARDOWN,
        objective="Verify the cleanup result, disconnect, and record final teardown",
        callable_name=StageCallable.TEARDOWN,
        postcondition=_teardown_complete,
    ),
    Handler(
        SKILL_GROWTH_HANDLER_ID,
        phase=RunPhase.TEARDOWN,
        objective="Apply the skill growth this run's audit accepted, and preserve what it held back",
        callable_name=StageCallable.SKILL_GROWTH_APPLY,
        postcondition=_skill_growth_settled,
        on_unrecoverable=UnrecoverablePolicy.UNAFFECTED,
    ),
)

# Durability belongs to the terminal finalizer: it must run only after the report has received its
# provisional terminal metadata, and before the final lifecycle is persisted.  Keep the handler in this
# registry so it still uses the canonical stage executor/restart policy, but never let the ordinary
# phase dispatcher discover a second path to the same external effect.
#: The stages the finalizer drives rather than the phase dispatcher, in the order it drives them.
TERMINAL_HANDLER_IDS = (PUBLISH_HANDLER_ID, SKILL_GROWTH_HANDLER_ID)
TERMINAL_HANDLERS = tuple(
    handler for handler in _DECLARED_HANDLERS if handler.handler_id in TERMINAL_HANDLER_IDS
)
STAGES = tuple(
    handler for handler in _DECLARED_HANDLERS if handler.handler_id not in TERMINAL_HANDLER_IDS
)
HANDLERS_BY_ID = {handler.handler_id: handler for handler in _DECLARED_HANDLERS}
CALLABLE_NAMES = tuple(dict.fromkeys(handler.callable_name for handler in _DECLARED_HANDLERS))
