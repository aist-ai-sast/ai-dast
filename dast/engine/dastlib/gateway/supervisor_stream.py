"""Live stream primitives used by gateway run supervision."""

import functools
import time
from enum import StrEnum

from dastlib.gateway import stream_log as stream_log_mod


class ProcessExit(StrEnum):
    """How a supervised run's host process ended, before the engine's own lifecycle settles the run."""

    FINISHED = "finished"
    STOPPED = "stopped"
    ERROR = "error"


def tail_new_lines(path, process):
    """Yield appended lines until the process exits and the file is drained."""
    with open(path, encoding="utf-8", errors="replace") as stream:
        while True:
            # Asked before the read: what the process wrote just before it ended is then still read, where
            # asking after an empty read would drop it.
            ended = process.poll() is not None
            line = stream.readline()
            if line:
                yield line
                continue
            if ended:
                return
            time.sleep(0.2)
            yield None


def final_status(handle):
    """Derive the terminal status from the stop request and host exit status."""
    if handle.stop_requested:
        return ProcessExit.STOPPED
    return ProcessExit.FINISHED if getattr(handle.proc, "returncode", None) == 0 else ProcessExit.ERROR


def publish(handle, line):
    """Append one event before notifying the optional external sink."""
    with handle.lock:
        handle.log_lines.append(line)
    if handle.event_callback is not None:
        handle.event_callback(line)


def pump_live_stream(handle, *, runs_dir, log_path, logger):
    """Publish live workflow/activity/session lines and always clear rate-limit state."""
    from dastlib.observability import metrics as metrics_mod

    call_counter = stream_log_mod.StreamCounters()
    started = last_heartbeat = time.monotonic()
    try:
        for raw_line in tail_new_lines(log_path, handle.proc):
            mapped = stream_log_mod.workflow_lines(runs_dir, handle.run_id, call_counter)
            mapped += stream_log_mod.activity_alert_lines(runs_dir, handle.run_id, call_counter)
            mapped += (
                stream_log_mod.map_stream_line(
                    raw_line,
                    call_counter,
                    functools.partial(stream_log_mod.recorded_coverage, runs_dir, handle.run_id),
                    functools.partial(stream_log_mod.recorded_token_usage, runs_dir, handle.run_id),
                    functools.partial(stream_log_mod.session_job, runs_dir, handle.run_id),
                )
                if raw_line is not None
                else ()
            )
            tick = time.monotonic()
            if tick - last_heartbeat >= stream_log_mod.HEARTBEAT_SECONDS:
                mapped += (stream_log_mod.heartbeat_line(call_counter, runs_dir, handle.run_id, tick - started),)
                last_heartbeat = tick
            for line in mapped:
                publish(handle, line)
                metrics_mod.record_run_log_event()
                metrics_mod.record_run_rate_limited(handle.run_id, stream_log_mod.rate_limited(call_counter))
    except Exception as error:
        logger.warning("run.stream.unpublished", error=f"{type(error).__name__}: {error}")
    finally:
        metrics_mod.record_run_rate_limited(handle.run_id, False)
    return call_counter
