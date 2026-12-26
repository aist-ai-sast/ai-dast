"""Process supervision never confuses one job's terminal drain with a run stop."""

import subprocess
import sys
import threading
import time

import pytest
from dastlib.run.session_processes import watch_for_stop


@pytest.mark.parametrize("run_stop", [False, True])
def test_owned_process_exits_but_only_external_stop_is_mirrored(tmp_path, run_stop):
    sentinel = tmp_path / "external-stop"
    mirror = tmp_path / "run-stop"
    if run_stop:
        sentinel.write_text("stop")
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True,
    )
    try:
        watch_for_stop(
            process=process, sentinel_path=str(sentinel), mirror_path=str(mirror),
            grace_seconds=0, poll_seconds=0, requested=lambda: True,
        )
        assert process.poll() is not None
        assert mirror.exists() == run_stop
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)


@pytest.mark.parametrize(("owed", "stopped"), [
    (lambda _elapsed: 30, False),
    (lambda _elapsed: 0, True),
    # The reason changes while the stop is pending — an answer arrives during a run stop's grace — and the
    # shorter grace it is owed applies from that poll on.
    (lambda elapsed: 30 if elapsed < 0.5 else 0, True),
], ids=["grace-owed", "nothing-owed", "owed-shrinks"])
def test_a_session_is_stopped_once_the_grace_owed_for_its_current_reason_has_passed(owed, stopped):
    """The watcher asks, at every poll, how long the session is owed for the reason it is being stopped."""
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True,
    )
    started = time.monotonic()
    watcher = threading.Thread(target=watch_for_stop, kwargs={
        "process": process, "sentinel_path": "", "grace_seconds": 30, "poll_seconds": 0.01,
        "requested": lambda: True, "owed_grace": lambda _run_stop: owed(time.monotonic() - started),
    }, daemon=True)
    try:
        watcher.start()
        watcher.join(timeout=5)
        assert (process.poll() is not None) == stopped
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
