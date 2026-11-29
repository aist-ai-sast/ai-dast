"""Terminal settlement for a supervised gateway run."""

from dastlib.gateway import (
    stream_log as stream_log_mod,
    supervisor_recovery as recovery_mod,
    supervisor_stream as stream_mod,
)


def settle(handle, *, runs_dir, history_db, now, call_counter, logger):
    """Wait, settle the authoritative result, then flush final descriptive events."""
    handle.proc.wait()
    process_status = stream_mod.final_status(handle)
    if handle.terminal_callback is not None:
        try:
            process_status = handle.terminal_callback(process_status)
        except Exception as error:
            logger.error("run.terminal_callback.failed", error=f"{type(error).__name__}: {error}")
            process_status = "error"
    with handle.lock:
        handle.status = process_status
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
    logger.info("run.supervision.completed", status=process_status)
    if handle.terminal_callback is None:
        recovery_mod.update_status(history_db, handle.run_id, handle.status, now=now())
