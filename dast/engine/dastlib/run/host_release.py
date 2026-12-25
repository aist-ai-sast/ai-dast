"""End what one run holds on this host: the services its preparation started and the connection it raised.

The one owner of "this run is torn down". The agent's own cleanup is verified by `teardown`; this module releases
the host once it is, and on a terminal path even when it is not.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.target_context_models import EnvRules
from dastlib.domain.workflow_models import WorkflowOperation
from dastlib.run import (
    artifact_facts as artifact_facts_mod,
    connection as connection_mod,
    prepared_services as prepared_services_mod,
)
from dastlib.run.teardown import CleanupOutcome, verify_cleanup


class TeardownRecord(BaseModel):
    """The one teardown artifact a run keeps: its cleanup verification, services and connection."""

    model_config = ConfigDict(extra="ignore")

    run_id: str = ""
    #: Empty on a record only `release_host` wrote, which verified no cleanup.
    env_rules: EnvRules | Literal[""] = ""
    #: Host released AND cleanup verified: what "this run is torn down" means. Only `released` composes it.
    ok: bool = False
    #: What the host knows of the services preparation started; `not-held` says nothing about an attended session's.
    services: prepared_services_mod.ServicesState = prepared_services_mod.ServicesState.NOT_HELD
    connection: connection_mod.ConnectionChange | None = None
    cleanup_verified: bool = False
    cleanup: list[CleanupOutcome] = []
    left_standing: list[str] = []
    recorded_at: str = ""

    @property
    def host_released(self) -> bool:
        """Neither this run's services nor its connection are left on the host."""
        return (self.services is not prepared_services_mod.ServicesState.RUNNING
                and self.connection is not None and self.connection.ok)

    def released(self, *, services, connection) -> TeardownRecord:
        """This record after one more step of the release."""
        updated = self.model_copy(update={
            "services": services, "connection": connection, "recorded_at": kernel_mod.now_iso()})
        return updated.model_copy(update={"ok": updated.host_released and updated.cleanup_verified})


def _record(runs_dir, run_id):
    """The stored teardown record, or an empty one when none is readable."""
    payload = kernel_mod.json_file_or_default(run_folder.teardown_file(runs_dir, run_id), {})
    try:
        return TeardownRecord.model_validate(payload)
    except ValidationError:
        # The host is released on this path whatever a damaged record says.
        return TeardownRecord()


def settled(runs_dir, run_id):
    """Whether this run's teardown artifact records a completed teardown.

    One owner for the question, because the finalizer asks it to word the terminal report and the
    stage asks it to decide whether it has anything left to do; read apart, the two can answer
    differently about the same file.
    """
    return _record(runs_dir, run_id).ok


def _drop_connection(mode):
    """Release the run's connection, an unknown mode answering as a release that did not happen."""
    try:
        return connection_mod.drop_connection(mode)
    except connection_mod.UnknownConnectionMode as unknown:
        return connection_mod.unchanged(mode, str(unknown))


def _services_after(step, services_dir, run_id, event):
    """What the host knows of this run's services after `step`, which reads their state or ends them.

    A fault here never reaches the caller: the connection is released whatever became of the services.
    """
    try:
        return step(services_dir, run_id)
    except (OSError, ValueError) as error:
        if event is not None:
            _announce(event, False, f"services started by preparation could not be accounted for: {error}")
        return prepared_services_mod.ServicesState.RUNNING


def _announce(event, ok, message):
    event(WorkflowOperation.STAGE_COMPLETED if ok else WorkflowOperation.STAGE_FAILED, message)


def _store(runs_dir, run_id, record):
    kernel_mod.jdump(run_folder.teardown_file(runs_dir, run_id), record.model_dump(mode="json"))
    return record


def close_down(runs_dir, run_id, *, services_dir, job_id, attempt, event=None, owe=None):
    """Validate agent cleanup, end the run's services, disconnect, and persist the one final teardown artifact.

    The caller names the closing job and attempt whose evidence is verified, because only the caller
    holds the ledger that says which one closed this run. `owe` is handed each run-owned resource the
    cleanup holds without having removed, which is what a person is then asked to settle — before the
    teardown is recorded, because a recorded teardown is never revisited: an `owe` that raises leaves
    the stage to run again rather than a settled run that told nobody.
    """
    mode = artifact_facts_mod.connection_mode(runs_dir, run_id)
    env_rules = artifact_facts_mod.env_rules(runs_dir, run_id)
    verification = verify_cleanup(runs_dir, run_id, env_rules, job_id=job_id, attempt=attempt)
    record = TeardownRecord(
        run_id=run_id,
        env_rules=env_rules,
        cleanup_verified=verification.ok,
        cleanup=list(verification.outcomes),
        left_standing=list(verification.left_standing),
    )
    if verification.ok:
        for outcome in verification.owed_to_operator if owe is not None else ():
            owe(outcome)
        record = record.released(
            services=_services_after(prepared_services_mod.end, services_dir, run_id, event),
            connection=_drop_connection(mode))
    else:
        # A closer that is tried again still needs both.
        record = record.released(
            services=_services_after(prepared_services_mod.state, services_dir, run_id, event),
            connection=connection_mod.unchanged(
                mode, "connection retained until Phase 9 cleanup is independently verified"))
    _store(runs_dir, run_id, record)
    if event is not None:
        for outcome in verification.outcomes:
            _announce(event, outcome.ok, f"cleanup verification {outcome.resource}: {outcome.detail}")
        _announce(event, record.connection.ok, record.connection.detail or mode)
    return record


def release_host(runs_dir, run_id, *, services_dir, event=None) -> TeardownRecord:
    """Terminal fallback: end the run's services and release networking even when product cleanup is incomplete."""
    existing = _record(runs_dir, run_id)
    services = _services_after(prepared_services_mod.end, services_dir, run_id, event)
    dropped = existing.connection
    if dropped is None or not dropped.ok:
        mode = artifact_facts_mod.connection_mode(runs_dir, run_id)
        dropped = _drop_connection(mode)
        if event is not None:
            _announce(event, dropped.ok, "terminal connection release: " + (dropped.detail or mode))
    return _store(runs_dir, run_id, existing.model_copy(update={"run_id": run_id}).released(
        services=services, connection=dropped))
