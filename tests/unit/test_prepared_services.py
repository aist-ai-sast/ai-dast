"""What preparation starts serves the run until its teardown, and nothing else gains that lifetime."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

import pytest
from dastlib.run import host_release, prepared_services, session_sandbox
from dastlib.run.prepared_services import ServicesState

from tests.conftest import PHASE_NINE_CLOSER, write_closing_run

RUN_ID = "prepared"

pytestmark = pytest.mark.skipif(
    not (shutil.which("bwrap") and shutil.which("tmux")), reason="process namespaces need their Linux tools")


class _Run:
    """One run's folder, its services state and the sessions of its jobs."""

    def __init__(self, workspace):
        self.runs = os.path.join(workspace, "runs")
        # As deep as an installation puts it, which is past the length a socket's own path may have.
        self.services = os.path.join(workspace, "installation-" * 8, "services")
        self.hidden = os.path.join(workspace, "hidden")
        os.makedirs(self.hidden)
        self.workspace = workspace
        write_closing_run(self.runs, RUN_ID, cleanup={"resources": []})
        self.beat = os.path.join(workspace, "beat")
        self.loop = f"while :; do date +%s%N > {self.beat}; sleep 0.1; done"

    def session(self, script, *, starts=False):
        """Run one job session to its end; what it exited with."""
        boundary = session_sandbox.SessionBoundary(
            self.workspace, os.path.join(self.runs, RUN_ID), (self.hidden, self.services))
        reach = prepared_services.reach(self.services, RUN_ID, boundary, starts=starts, environment=dict(os.environ))
        sandbox = session_sandbox.build(
            ["sh", "-c", script], boundary, die_with_parent=True, binds=reach.binds, env=reach.env)
        return subprocess.run(sandbox.command, capture_output=True, timeout=30, check=False).returncode

    def prepare(self, script):
        """What a preparing session exits with; `$t` is its client of the run's server."""
        return self.session(f't="tmux -N -S $DAST_SERVICES_SOCKET"; {script}', starts=True)

    def start_service(self):
        assert self.prepare(f'$t new-session -d -s api "{self.loop}"; sleep 0.3') == 0

    def recorded(self):
        with open(os.path.join(self.services, RUN_ID, "process.json"), encoding="utf-8") as handle:
            return json.load(handle)

    def record(self, payload):
        with open(os.path.join(self.services, RUN_ID, "process.json"), "w", encoding="utf-8") as handle:
            json.dump(payload, handle)

    def beating(self):
        with open(self.beat, encoding="utf-8") as handle:
            before = handle.read()
        time.sleep(0.6)
        with open(self.beat, encoding="utf-8") as handle:
            return handle.read() != before


@pytest.fixture
def run():
    # Outside /tmp, which the boundary replaces for the server as for every session.
    with tempfile.TemporaryDirectory(dir="/var/tmp") as workspace:
        prepared = _Run(workspace)
        yield prepared
        prepared_services.end(prepared.services, RUN_ID)


def test_a_prepared_service_outlives_its_session(run):
    run.start_service()

    assert run.beating()


@pytest.mark.parametrize("attack", [
    f"ls {{services}}/{RUN_ID}/mount",
    "test -n \"$DAST_SERVICES_SOCKET\"",
    "pkill -KILL tmux",
], ids=["find-socket", "told-socket", "kill-server"])
def test_another_job_finds_neither_the_server_nor_the_service(run, attack):
    """Each command succeeds where it finds what it looks for, so its failure is the boundary holding."""
    run.start_service()

    assert run.session(attack.format(services=run.services)) in (1, 2)

    assert run.beating()


def test_only_what_is_started_as_a_service_outlives_the_preparation(run):
    """A command left behind by a stopped attempt would overlap the attempt that replaces it."""
    run.prepare(f"setsid --fork sh -c '{run.loop}' </dev/null >/dev/null 2>&1; sleep 0.3")

    assert not run.beating()


def test_a_repeated_preparation_finds_the_service_the_first_one_started(run):
    run.start_service()

    assert run.prepare("$t has-session -t =api") == 0


def test_a_preparation_after_the_server_died_is_given_a_working_one(run):
    """A child that detached itself outlives a server that is not its namespace's first process, and the run
    would then be taken to have a server for good."""
    run.prepare("$t new-session -d 'setsid --fork sleep 60; sleep 60'; sleep 0.3; $t kill-server; sleep 0.3")
    assert prepared_services.state(run.services, RUN_ID) is ServicesState.ENDED

    run.start_service()

    assert run.beating()


def test_a_service_reads_no_more_than_the_session_that_started_it(run):
    with open(os.path.join(run.hidden, "source"), "w", encoding="utf-8") as handle:
        handle.write("hidden from this run")

    run.prepare(f'$t new-session -d "cat {run.hidden}/source /proc/1/root{run.hidden}/source > {run.beat};'
                f' echo looked >> {run.beat}"; sleep 0.5')

    with open(run.beat, encoding="utf-8") as handle:
        assert handle.read() == "looked\n"


@pytest.mark.parametrize("closes", [True, False], ids=["verified-close", "terminal-release"])
def test_no_service_outlives_the_run_whether_or_not_its_cleanup_completed(run, closes):
    run.start_service()

    def release():
        return (host_release.close_down(run.runs, RUN_ID, services_dir=run.services, **PHASE_NINE_CLOSER) if closes
                else host_release.release_host(run.runs, RUN_ID, services_dir=run.services))

    records = [release(), release()]

    # Asked again, it answers the same: a release that must be repeated does not forget what it ended.
    assert [(record.services, record.ok) for record in records] == [(ServicesState.ENDED, closes)] * 2
    assert not run.beating()


def test_a_close_that_must_run_again_keeps_the_services_its_cleanup_needs(run):
    run.start_service()

    record = host_release.close_down(run.runs, RUN_ID, services_dir=run.services,
                                     job_id=PHASE_NINE_CLOSER["job_id"], attempt=2)

    assert (record.ok, record.services) == (False, ServicesState.RUNNING)
    assert run.beating()


def test_a_process_that_took_over_the_recorded_pid_is_not_ended(run):
    """After the server ended, its recorded pid can come to name any process, or a thread of one."""
    run.start_service()
    lost = run.recorded()
    prepared_services.end(run.services, RUN_ID)
    stranger = subprocess.Popen([sys.executable, "-c", (
        "import threading, time\n"
        "threading.Thread(target=lambda: (print(threading.get_native_id(), flush=True), time.sleep(60))).start()"
    )], stdout=subprocess.PIPE, text=True)
    try:
        for taken in (stranger.pid, int(stranger.stdout.readline())):
            run.record({**lost, "pid": taken})

            assert prepared_services.end(run.services, RUN_ID) is ServicesState.ENDED

        assert stranger.poll() is None
    finally:
        stranger.kill()
        stranger.wait()


def test_a_record_from_before_a_restart_names_nothing_that_runs_now(run):
    """Pids and start times begin again at a restart, so an equal pair can belong to another process."""
    run.start_service()
    current = run.recorded()
    run.record({**current, "boot_id": "before-the-restart"})

    assert prepared_services.end(run.services, RUN_ID) is ServicesState.ENDED

    assert run.beating()
    run.record(current)
