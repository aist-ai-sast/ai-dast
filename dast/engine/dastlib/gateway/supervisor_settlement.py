"""Terminal settlement for a supervised gateway run."""

from dastlib.gateway import (
    stream_log as stream_log_mod,
    supervisor_recovery as recovery_mod,
    supervisor_stream as stream_mod,
)
from dastlib.integration_contract import DastRunState
from dastlib.run import plan_state as plan_state_mod


def _recorded_state(handle, process_exit, runs_dir):
    """The engine's own terminal lifecycle for a run no terminal callback settles. A run whose
    process failed, or whose engine recorded no terminal outcome, is failed, or stopped when a stop
    was asked for."""
    if process_exit is not stream_mod.ProcessExit.ERROR:
        try:
            return plan_state_mod.read_terminal_outcome(runs_dir, handle.run_id)[0]
        except (OSError, ValueError):
            pass
    return DastRunState.STOPPED if process_exit is stream_mod.ProcessExit.STOPPED else DastRunState.FAILED


def settled_state(handle, *, runs_dir, logger) -> DastRunState:
    """The run state an ended process settles to: the terminal callback's answer when the run has
    one, else the engine's recorded lifecycle. A callback that raises or answers outside the run
    states settles the run as failed."""
    process_exit = stream_mod.final_status(handle)
    if handle.terminal_callback is None:
        return _recorded_state(handle, process_exit, runs_dir)
    try:
        return DastRunState(handle.terminal_callback(process_exit))
    except Exception as error:
        logger.error("run.terminal_callback.failed", error=f"{type(error).__name__}: {error}")
        return DastRunState.FAILED


def settle(handle, *, runs_dir, history_db, now, call_counter, logger):
    """Wait, settle the authoritative result, then flush final descriptive events."""
    handle.proc.wait()
    state = settled_state(handle, runs_dir=runs_dir, logger=logger)
    with handle.lock:
        handle.status = state
    try:
        for line in stream_log_mod.workflow_lines(runs_dir, handle.run_id, call_counter):
            stream_mod.publish(handle, line)
    except Exception as error:
        logger.warning("run.workflow.unpublished", error=f"{type(error).__name__}: {error}")
    try:
        for line in stream_log_mod.spend_lines(runs_dir, handle.run_id):
            stream_mod.publish(handle, line)
    except Exception as error:
        logger.warning("run.spend.unpublished", error=f"{type(error).__name__}: {error}")
    logger.info("run.supervision.completed", status=state)
    persist(handle, history_db=history_db, now=now)


def persist(handle, *, history_db, now):
    """Record the settled state in `integration_runs` where no terminal callback already recorded it."""
    if handle.terminal_callback is None:
        recovery_mod.update_status(history_db, handle.run_id, handle.status, now=now())
