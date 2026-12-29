"""How host code opens a run's store, records in its log and runs one mechanical operator."""

from __future__ import annotations

import contextlib
import io

from dastlib import (
    run_folder,
    scenario_services as scenario_services_mod,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import EventLevel, WorkflowOperation
from dastlib.run import (
    plan_values as plan_values_mod,
    teardown as teardown_mod,
)
from dastlib.workflow import (
    launch_authority as launch_authority_mod,
    store as workflow_store_mod,
)


def host_redactor(runtime):
    """The redactor a process on the host writes through.

    It reads the credentials store, which is the point: the exact values are removed where output is
    captured. The network-facing process has no such store and must not load one, so it passes
    `secret_scrub.gateway_redactor` instead — which is why this is named at each call rather than
    defaulted. A default here reaches whichever process forgets to say.
    """
    return secret_scrub_mod.project_redactor(runtime.layout.project_root, runtime.layout.database_path)


def existing_run_store(runtime, run_id, *, redactor):
    """Open an existing run's store to read or command it; a run that is absent stays absent.

    Operator commands address a run someone else started, so creating one here would turn a typo
    into an empty run rather than into an error. The host CLI and the gateway both open it, and both
    judge an operator's correction of proposed check work as any other route admits that work.
    """
    return _build_store(runtime, run_id, validate_authority=False, redactor=redactor)


def open_store(runtime, run_id, *, validate_authority=True, redactor=None):
    """Open a run's store for a process running on the host, creating the run when it is new."""
    run_folder.create_run_directory(run_folder.run_dir(runtime.layout.runs_dir, run_id))
    store = _build_store(runtime, run_id, validate_authority=validate_authority,
                         redactor=redactor or host_redactor(runtime))
    store.ensure_ledger(run_id)
    return store


def _build_store(runtime, run_id, *, validate_authority, redactor):
    runtime = runtime.for_run(run_id)
    del run_id  # the store is per-runs-directory; the run id only selects what callers then address
    return workflow_store(
        runtime.layout, load_spec=runtime.load_spec, redactor=redactor, validate_authority=validate_authority,
    )


def workflow_store(layout, *, load_spec, redactor, validate_authority=True):
    """The ledger store a command composes, with every service it owes the work it admits.

    One composition for every route that admits work — an operator command, the CLI's job rows, the
    gateway and the application of an agent's result — so none of them can leave a service out. The
    admission of agent-proposed check work reads the run's plan-time values and the check catalog
    (`plan_values.performability_judge`), both of which every one of those processes can read.
    `validate_authority` is off where the caller addresses a run without holding its launch: an
    operator's queue command, or a read.
    """
    return workflow_store_mod.WorkflowStore(
        layout.runs_dir,
        load_spec=load_spec,
        reports_dir=layout.reports_dir,
        project_root=layout.project_root,
        layout=layout,
        redactor=redactor,
        required_output_validators=teardown_mod.closer_output_validators(layout.runs_dir, layout.project_root),
        authority_validator=(
            (lambda run_id: launch_authority_mod.validate(layout.runs_dir, run_id, database_path=layout.database_path))
            if validate_authority
            else None
        ),
        performability=plan_values_mod.performability_judge(layout),
    )


def record_event(store, run_id, operation, message, *, level=EventLevel.INFO, phase=RunPhase.SPEC, duration_ms=0):
    store.record_event(run_id, operation, message, level=level, phase=phase, duration_ms=duration_ms)


class _EventStream(io.TextIOBase):
    """A suppressed protocol stream whose completed lines are durably visible immediately."""

    def __init__(self, emit):
        super().__init__()
        self._emit = emit
        self._pending = ""

    def writable(self):
        return True

    def write(self, value):
        text = str(value).replace("\r", "\n")
        self._pending += text
        while "\n" in self._pending:
            line, self._pending = self._pending.split("\n", 1)
            if line.strip():
                self._emit(line.strip())
        return len(value)

    def flush(self):
        if self._pending.strip():
            self._emit(self._pending.strip())
        self._pending = ""


def run_operator(store, run_id, phase, name, function):
    """Run one existing mechanical operator without creating a machine-local log source.

    Existing operators still contain useful human progress in ``print`` calls. Until each accepts an
    event sink directly, capture both streams, suppress them from CLI stdout/stderr and preserve every
    non-empty line in the run's durable operator log. The store redacts before writing.
    """
    stdout = _EventStream(
        lambda line: record_event(store, run_id, WorkflowOperation.STAGE_PROGRESS, f"{name}: {line}", phase=phase)
    )
    stderr = _EventStream(
        lambda line: record_event(
            store,
            run_id,
            WorkflowOperation.STAGE_PROGRESS,
            f"{name}: {line}",
            level=EventLevel.WARN,
            phase=phase,
        )
    )
    try:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            return function()
    finally:
        stdout.flush()
        stderr.flush()


def scenario_context(runtime, run_id, integration_context, store, phase, scenario_inputs=None):
    return scenario_services_mod.command_context(
        runtime, run_id=run_id, integration_context=integration_context, scenario_inputs=scenario_inputs,
        event=lambda operation, message, level=EventLevel.INFO: record_event(
            store, run_id, operation, message, level=level, phase=phase
        ),
    )


def load_context(runtime, run_id):
    """The context the run was admitted with, or `None`: for an interactive run, and before a run exists."""
    return IntegrationContext.carried(runtime.layout.runs_dir, run_id) if run_id else None
