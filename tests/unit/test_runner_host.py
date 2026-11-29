"""Process supervision never confuses one job's terminal drain with a run stop."""

import subprocess
import sys

import pytest
from dastlib.run.runner_host import watch_for_stop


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
