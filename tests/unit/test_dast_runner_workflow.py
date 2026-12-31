"""How the runner drives a run: the engine decides what happens next, and this process only does it.

What these pin is that a run is many sessions, each keyed by the
job and the attempt it performs; a stop stops the DISPATCH rather than the session already running; and the
run is still handed back to the gateway by what it produced, never by how any session exited.
"""

import contextlib
import datetime
import importlib.util
import json
import logging
import os
import signal
import subprocess
import sys
import threading
import time
import types
from itertools import pairwise
from pathlib import Path

import pytest
from dastlib import claude_backend, host_run_spool as spool, run_folder, scan_launch
from dastlib.domain.launch_models import WorkflowLaunch
from dastlib.domain.plan_models import TerminalOutcome
from dastlib.domain.workflow_models import REPAIR_SCOPE, WorkflowJob
from dastlib.run import (
    gateway_spool,
    plan_state,
    runner_engine,
    runner_jobs,
    runner_one_shot,
    runner_packages,
    runner_session,
    session_registry,
)
from dastlib.run.runner_models import PreparedJobDecision
from dastlib.run.runner_session import JobSessionRequest, PreparedLaunch
from dastlib.secret_scrub import ProjectRedactor

from tests.conftest import check_handout, register_plan_rows, write_sealed_launch

REPO_ROOT = Path(__file__).resolve().parents[2]
#: Distinct from every other module's, because a run's driver authority is a machine-wide name derived
#: from the run id alone (`dastlib/run/driver_authority.py`). Two modules naming one run id cannot take
#: that authority at the same time, so sharing a literal makes them unable to run side by side.
RUN_ID = "b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2"
TARGET = "orbit-backend"


def call_index(command, flag):
    """The value that follows `flag` on a recorded command line."""
    return command.index(flag) + 1


def _dead_pid():
    """A pid that is certainly not running: start a trivial process and reap it."""
    finished = subprocess.Popen([sys.executable, "-c", "pass"])
    finished.wait()
    return finished.pid


def _runner():
    module_path = REPO_ROOT / "deployment" / "gateway" / "dast_runner.py"
    module_spec = importlib.util.spec_from_file_location("dast_runner_workflow", module_path)
    module = importlib.util.module_from_spec(module_spec)
    sys.modules[module_spec.name] = module
    module_spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def _host_operations(monkeypatch):
    """Isolate the job seam: a case replaces what it needs on these copies, never on the shared modules.

    These cases exercise supervision with fake processes. The namespace builder and its fail-closed behaviour are
    tested separately; no Linux namespace is available on dev macOS.
    """
    sandbox = types.SimpleNamespace(**vars(runner_jobs.session_sandbox_mod))
    sandbox.build = lambda command, boundary, **_kwargs: sandbox.SessionSandbox(
        tuple(command), boundary.masked_paths)
    results = types.SimpleNamespace(**vars(runner_jobs.agent_result_mod))
    results.apply_agent_result = lambda **_kwargs: "completed"
    monkeypatch.setattr(runner_jobs, "agent_result_mod", results)
    monkeypatch.setattr(runner_jobs, "session_sandbox_mod", sandbox)
    monkeypatch.setattr(runner_jobs, "prepared_services_mod", types.SimpleNamespace(
        reach=lambda *_run, **_job: ""))
    monkeypatch.setattr(runner_jobs, "fail_prepared_job", runner_jobs.fail_prepared_job)


def terminal_event(structured=None, *, subtype="success", is_error=False, **fields):
    """One CLI terminal `type=result` event, as the stream carries it."""
    event = {"type": "result", "subtype": subtype, "is_error": is_error, "usage": {}, "num_turns": 1, **fields}
    if structured is not None:
        event["structured_output"] = structured
    return json.dumps(event)


class _FakeStdin:
    """The job's one packet pipe: it records what was written and whether it was closed."""

    def __init__(self, sink):
        self._sink = sink
        self.closed = False

    def write(self, text):
        self._sink.append(text)

    def flush(self):
        return None

    def close(self):
        self.closed = True


class _FakeProcess:
    """A one-shot session: one packet in on stdin, NDJSON events out on stdout, messages on stderr."""

    def __init__(self, pid=4242, status=0, output=None, lines=None, diagnostics=()):
        self.pid = pid
        self._status = status
        self.returncode = status
        self.instructions = []
        self.stdin = _FakeStdin(self.instructions)
        events = (
            list(lines)
            if lines is not None
            else [output]
            if output is not None
            else [terminal_event({"outcome": "completed"})]
        )
        self.stdout = iter(f"{line}\n" for line in events)
        self.stderr = iter(f"{line}\n" for line in diagnostics)
        self.terminated = False

    def poll(self):
        return self._status

    def wait(self):
        return self._status

    def terminate(self):
        self.terminated = True


def _run_locations(spool_root, tmp_path):
    """Where one run's own tree and its gateway spool live under a test's temporary directory.

    The run tree comes from the product's own answer, so a harness cannot end up pointed at a path
    the engine has stopped writing to while still passing.
    """
    return {
        "runs_root": spool_root,
        "project_root": str(tmp_path),
        "run_id": RUN_ID,
        "scan_run_dir": gateway_spool.scan_run_dir(str(tmp_path), RUN_ID),
        "spool_dir": str(Path(spool_root, RUN_ID)),
    }


def _scan_runs_root(tmp_path):
    """The directory the engine keeps its run trees in, for a reader that wants the parent."""
    return os.path.dirname(gateway_spool.scan_run_dir(str(tmp_path), RUN_ID))


def _drive_job_session(runner, spool_root, tmp_path, decision, popen, **overrides):
    """Hand the runner one prepared decision and a process, and let it settle the job.

    `overrides` carries whatever a case needs to differ in — the engine it drives, the grace it
    allows, whether the stop sentinel is mirrored.
    """
    arguments = {
        **_run_locations(spool_root, tmp_path),
        "decision": decision,
        "scan_cli": "/opt/scan-cli/claude",
        "grace_seconds": 0,
        "poll_seconds": 0,
        "popen": popen,
        "run": lambda command, **_kwargs: subprocess.CompletedProcess(command, 0, "", ""),
    }
    return runner_jobs.run_claimed_job(**{**arguments, **overrides})


def _agent_decision(job_id="floor-1", *, attempt=1, claim_token="t1", phase="6", **fields):
    payload = {
        "kind": "RUN_AGENT",
        "run_id": RUN_ID,
        "job_id": job_id,
        "attempt": attempt,
        "claim_token": claim_token,
        "phase": phase,
        "agent_contract": "check",
        "agent_profile": "dast-check-runner",
        "agent_input": json.dumps({"schema_version": 1, "identity": {"job_id": job_id}}),
        "result_schema": {"type": "object"},
        "session_read_boundary": [],
        "work_order": {"purpose": "check", "env_rules": "read-only", "required": True},
    }
    payload.update(fields)
    return payload


class _Engine:
    """The engine as the driver sees it: a queue of decisions, and answers for the queries between them."""

    def __init__(self, decisions, *, job_open=(), job_status=(), bootstrap=None):
        self.decisions = list(decisions)
        self.calls = []
        self.commands = []
        self._job_open = dict(job_open)
        self._job_status = dict(job_status)
        self.bootstrap = bootstrap or {"kind": "READY", "run_id": RUN_ID}

    def __call__(self, command, **kwargs):
        del kwargs
        subcommand = command[2] if len(command) > 2 else ""
        self.calls.append(subcommand)
        self.commands.append(list(command))
        if subcommand == "workflow-next":
            if "--operations-only" in command:
                # The real engine hands out no agent work when asked for host experiments alone.
                return subprocess.CompletedProcess(command, 0, json.dumps({
                    "kind": "WAIT_WORK", "run_id": RUN_ID, "wait_reason": "no-operation-ready",
                }), "")
            payload = self.decisions.pop(0) if self.decisions else {"kind": "DONE", "complete": True}
            # The real `Decision.to_dict()` always serialises this key, so a fake that omitted it would let a
            # runner change that depends on its presence pass here and refuse every job in production.
            if payload.get("kind") == "RUN_AGENT":
                payload = {
                    **_agent_decision(
                        str(payload.get("job_id") or "floor-1"),
                        attempt=int(payload.get("attempt") or 1),
                        claim_token=str(payload.get("claim_token") or "t1"),
                        phase=str(payload.get("phase") or "6"),
                    ),
                    **payload,
                }
            payload = {"run_id": RUN_ID, **payload}
            payload.setdefault("session_read_boundary", [])
            return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")
        if subcommand == "workflow-job":
            job_id = command[command.index("--job") + 1]
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(
                    {
                        "job_id": job_id,
                        "open": self._job_open.get(job_id, False),
                        "status": self._job_status.get(
                            job_id, "running" if self._job_open.get(job_id, False) else "completed"
                        ),
                    }
                ),
                "",
            )
        if subcommand == "workflow-repair-commit":
            return subprocess.CompletedProcess(command, 0, json.dumps({"version": 1, "publications": []}), "")
        if subcommand == "workflow-repair-diagnose":
            return subprocess.CompletedProcess(command, 0, json.dumps({"recorded": True, "issue_id": "issue-1"}), "")
        if subcommand == "workflow-bootstrap":
            return subprocess.CompletedProcess(command, 0, json.dumps(self.bootstrap), "")
        if subcommand == "workflow-finalize":
            return subprocess.CompletedProcess(command, 0, json.dumps({"kind": "SALVAGED", "complete": True}), "")
        if subcommand in {"workflow-complete", "workflow-fail"}:
            # Settled, as the real command does — so the driver does not report it abandoned twice.
            self._job_open[command[command.index("--job") + 1]] = False
            return subprocess.CompletedProcess(command, 0, "", "")
        if subcommand == "workflow-status":
            return subprocess.CompletedProcess(command, 0, json.dumps({"run_id": RUN_ID}), "")
        return subprocess.CompletedProcess(command, 0, "", "")


@pytest.fixture
def spool_root(tmp_path):
    runs = tmp_path / "runs"
    (runs / RUN_ID).mkdir(parents=True)
    spool.write_launch_request(str(runs), RUN_ID, target=TARGET, created_at="2026-08-23T00:00:00Z")
    with open(runs / RUN_ID / "integration-context.json", "w", encoding="utf-8") as handle:
        json.dump({"target": TARGET}, handle)
    return str(runs)


def _arm_the_run(project_root):
    """What workflow bootstrap and snapshot leave behind for an admitted run."""
    run_dir = Path(project_root) / "dast" / "runtime" / "runs" / RUN_ID
    snapshot = run_dir / "snapshot"
    snapshot.mkdir(parents=True, exist_ok=True)
    (snapshot / "target-spec.armed.json").write_text(json.dumps({"name": TARGET}), encoding="utf-8")
    work = run_dir / "work"
    work.mkdir(parents=True, exist_ok=True)
    (work / "launch.json").write_text(
        json.dumps(
            {
                "run_id": RUN_ID,
                "target": TARGET,
                "mode": "unattended",
                "phase_0_prepared": True,
            }
        ),
        encoding="utf-8",
    )


def _complete_the_run(project_root):
    scan_run_dir = Path(project_root) / "dast" / "runtime" / "runs" / RUN_ID
    scan_run_dir.mkdir(parents=True, exist_ok=True)
    (scan_run_dir / "generic-aist-report.json").write_text('{"findings": []}', encoding="utf-8")
    (scan_run_dir / "run-state.json").write_text(
        json.dumps({"run_id": RUN_ID, "audit_done": True}),
        encoding="utf-8",
    )
    plan_state.settle_completed_run(
        str(scan_run_dir.parent),
        RUN_ID,
        status="succeeded",
        outcome=TerminalOutcome(
            delivery_quality="complete",
            audit_state="complete",
            source_verified=True,
            findings_complete=True,
            report_ref="generic-aist-report.json",
            teardown_state="complete",
            finalized_at="2026-08-27T00:00:00Z",
        ),
    )


def _drive(runner, spool_root, project_root, engine, *, popen=None, launched=None, engine_run=None, **options):
    def record(command, **kwargs):
        del kwargs
        if launched is not None:
            launched.append(command)
        # What the atomic bootstrap operator does for real: it arms the run.
        _arm_the_run(project_root)
        return _FakeProcess()

    return runner.execute_run(
        runs_root=spool_root,
        project_root=str(project_root),
        run_id=RUN_ID,
        scan_cli="/opt/scan-cli/claude",
        driver_lease=runner.driver_authority_mod.acquire(str(project_root), RUN_ID),
        popen=popen or record,
        engine_run=engine_run or engine,
        **options,
    ), None


def test_the_operator_is_told_why_the_engine_would_not_advance_the_run(spool_root, tmp_path):
    """The run stops here, so an issue naming only an exit code leaves nothing to act on."""
    runner = _runner()
    _arm_the_run(tmp_path)
    issues = []

    def refusing(command, **_kwargs):
        if command[2] == "workflow-terminal-issue":
            issues.append((command[command.index("--classification") + 1], command[command.index("--error") + 1]))
        if command[2] == "workflow-next" and "--operations-only" not in command:
            return subprocess.CompletedProcess(
                command, 4,
                json.dumps({"refusal": "the host could not end process 4242", "classification": "infrastructure"}), "")
        return _Engine([])(command)

    _drive(runner, spool_root, tmp_path, refusing)

    assert any(kind == "infrastructure" and "could not end process 4242" in error for kind, error in issues)


def test_a_run_with_no_agent_work_costs_no_model_session(spool_root, tmp_path):
    """The mechanical bootstrap and phases are engine operations, so no agent work means no session."""
    runner = _runner()
    _complete_the_run(tmp_path)
    engine = _Engine([{"kind": "DONE", "complete": True}])
    launched = []

    status, _ = _drive(runner, spool_root, tmp_path, engine, launched=launched)

    assert status == 0
    assert "workflow-bootstrap" in engine.calls
    assert spool.read_exit_status(spool_root, RUN_ID) == 0


def test_a_delegated_experiment_runs_on_the_host_and_costs_no_model_session(spool_root, tmp_path):
    """A `waiting` job's experiment is the host's to run, and it must not spend the run's model session.

    The engine's side of this is proven where the store hands out the decision; what is proven here is
    that the driver acts on it — reverting the handler leaves a run that parks every delegated
    experiment forever and reports nothing wrong.
    """
    runner = _runner()
    _complete_the_run(tmp_path)
    engine = _Engine([
        {"kind": "RUN_OPERATION", "run_id": RUN_ID, "job_id": "floor-7", "claim_token": "t9", "attempt": 2},
        {"kind": "DONE", "complete": True},
    ])
    launched = []

    status, _ = _drive(runner, spool_root, tmp_path, engine, launched=launched)

    assert status == 0
    operation = next(cmd for cmd in engine.commands if "workflow-operation" in cmd)
    assert operation[operation.index("--job") + 1] == "floor-7"
    assert operation[operation.index("--claim") + 1] == "t9"
    assert operation[operation.index("--attempt") + 1] == "2"
    assert launched == [], "a host experiment must not start an agent session"


@pytest.mark.parametrize("moment", ["while the driver waits", "during a step", "between two steps"])
def test_a_killed_host_command_is_taken_up_again_whenever_it_dies(spool_root, tmp_path, monkeypatch, moment):
    """Its executor settled nothing, so the driver's next step has to reconcile it, and only once its place is free."""
    from dastlib.run import runner_dispatch

    runner = _runner()
    _complete_the_run(tmp_path)
    engine, die, dead = _Engine([]), threading.Event(), threading.Event()
    ledger = {"state": "queued", "executions": 0, "steps": 0}

    def kill():
        if ledger["executions"] == 1 and not dead.is_set():
            die.set()
            assert dead.wait(5)
            time.sleep(0.05)  # The worker thread returns, and its completion stays unread.

    def answer(command, **kwargs):
        if "workflow-operation" in command:
            ledger["executions"] += 1
            if ledger["executions"] == 1:
                assert die.wait(5)
                dead.set()
                return subprocess.CompletedProcess(command, -9, "", "")
            ledger["state"] = "completed"
        if "workflow-next" not in command:
            return engine(command, **kwargs)
        ledger["steps"] += 1
        assert ledger["steps"] < 50, "the run waits for a command nobody runs"
        slot_free = "--operation-slot-free" in command
        if slot_free and ledger["state"] == "issued":
            ledger["state"] = "queued"
        if ledger["state"] == "queued" and slot_free:
            ledger["state"] = "issued"
            decision = {"kind": "RUN_OPERATION", "run_id": RUN_ID, "job_id": "floor-7", "claim_token": "t9",
                        "attempt": 2}
        elif ledger["state"] == "completed":
            decision = {"kind": "DONE", "complete": True}
        else:
            decision = {"kind": "WAIT_WORK", "run_id": RUN_ID, "wait_reason": "operation-wait", "reasons": ["waits"]}
            if moment == "during a step":
                kill()
            elif moment == "while the driver waits":
                threading.Timer(0.05, die.set).start()
        return subprocess.CompletedProcess(command, 0, json.dumps(decision), "")

    if moment == "between two steps":
        observe = runner_dispatch._observe_stop
        monkeypatch.setattr(runner_dispatch, "_observe_stop", lambda *args: (kill(), observe(*args)))

    status, _ = _drive(runner, spool_root, tmp_path, answer, poll_seconds=0.05)

    assert (status, ledger["executions"], ledger["state"]) == (0, 2, "completed")


@pytest.mark.parametrize("handouts_since", [0, 1])
def test_a_failed_completion_fails_only_the_handout_it_belongs_to(tmp_path, handouts_since):
    """A host command may settle before its process is killed, and the job may already be out again."""
    from types import SimpleNamespace

    from dastlib.run import runner_dispatch
    from dastlib.session_pool import SessionPool

    runner = _runner()
    _arm_the_run(tmp_path)
    _store, claim, _decision = _real_claimed_check(runner, tmp_path)
    row = {**claim.model_dump(mode="json"), "run_id": RUN_ID, "open": True, "attempt": claim.attempt + handouts_since}
    failed = []
    services = SimpleNamespace(
        engine_json=lambda *_a, **_k: (0, row), record_terminal_issue=lambda *_a, **_k: None,
        fail_recovered_job=lambda *args: failed.append(args[2].attempt),
    )
    request = SimpleNamespace(run_id=RUN_ID, project_root="", scan_run_dir="", engine_run=None, poll_seconds=5)

    def killed():
        raise RuntimeError("killed")

    with SessionPool(1) as pool:
        assert pool.submit(job_id=claim.job_id, attempt=claim.attempt, function=killed)
        runner_dispatch._reap_completions(request, services, pool)

    assert failed == ([] if handouts_since else [claim.attempt])


def test_a_run_whose_job_waits_for_a_host_command_is_driven_on_after_a_restart(tmp_path):
    from dastlib.workflow import operations

    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, _decision = _real_claimed_check(runner, tmp_path, env_rules="read-only")
    assert not runner._queue_needs_driver(str(tmp_path), RUN_ID)
    deadline = datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=600)
    store.wait_for_operation(RUN_ID, claim.job_id, claim.claim_token, attempt=claim.attempt, request={
        "argv": ["true"], "deadline": deadline.isoformat(), "description": "Measure one owned experiment"})
    operations.next_action(store, RUN_ID)

    assert runner._queue_needs_driver(str(tmp_path), RUN_ID)


def test_an_accepted_answer_is_republished_without_buying_a_second_session(spool_root, tmp_path, monkeypatch):
    """A result the host accepted but could not write is finished from what was stored, not re-investigated.

    The business consequence is cost and truth at once: a second session would re-probe the target and
    could reach a different conclusion than the one the run already accepted.
    """
    runner = _runner()
    _complete_the_run(tmp_path)
    replayed = []
    monkeypatch.setattr(
        runner.agent_result_mod, "replay_agent_result",
        lambda **kwargs: replayed.append(kwargs["job_id"]),
    )
    engine = _Engine([
        {"kind": "COMMIT_RESULT", "run_id": RUN_ID, "job_id": "floor-9", "claim_token": "t3", "attempt": 1},
        {"kind": "DONE", "complete": True},
    ])
    launched = []

    status, _ = _drive(runner, spool_root, tmp_path, engine, launched=launched)

    assert status == 0
    assert replayed == ["floor-9"]
    assert launched == [], "republishing an accepted answer must not start an agent session"


def test_a_bootstrap_gate_is_not_treated_as_a_ready_run(spool_root, tmp_path):
    runner = _runner()
    engine = _Engine(
        [],
        bootstrap={
            "kind": "WAIT_GATE",
            "run_id": RUN_ID,
            "gate": "connection",
            "reasons": ["registered policy has no connection mode"],
        },
    )
    launched = []

    status, _ = _drive(runner, spool_root, tmp_path, engine, launched=launched)

    assert status != 0
    assert "workflow-next" not in engine.calls
    assert launched == []


def _phase_announcements(engine):
    """The phase announcements the driver made itself. The engine owns them, so this stays empty."""
    return [command for command in engine.commands if "state-set" in command and "--phase" in command]


def test_a_refusal_before_a_run_tree_does_not_invent_engine_lifecycle(spool_root, tmp_path):
    """A bootstrap that does not become READY hands the run back without the dispatcher ever deciding
    anything, so nothing in the engine settles it. Left unrecorded, the run reads as executing for
    good — and the next run's Phase-1 restore refuses for as long as it does, which is the incident
    this record exists to prevent. Handing back is the one exit every one of these paths reaches.
    """
    runner = _runner()
    engine = _Engine(
        [],
        bootstrap={
            "kind": "WAIT_GATE",
            "run_id": RUN_ID,
            "gate": "connection",
            "reasons": ["registered policy has no connection mode"],
        },
    )

    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status != 0
    assert "workflow-next" not in engine.calls, "the case is a run that reached no decision"
    assert "state-set" not in engine.calls


def test_a_run_stopped_mid_flight_is_handed_back_recorded_stopped(spool_root, tmp_path, monkeypatch):
    """A stop arriving while the run is working is the path the record has to survive: the closing
    pass erases the sentinel before any dispatch settles the run, so the answer has to be read before
    it and carried down. A run stopped this way is stopped rather than failed, however complete its
    own work was.
    """
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    seen = []

    def stop_requested_on_the_second_pass(spool_dir):
        seen.append(spool_dir)
        if len(seen) > 1:
            Path(spool_dir, run_folder.STOP_SENTINEL_FILENAME).write_text("stop\n", encoding="utf-8")
            return True
        return False

    monkeypatch.setattr(runner, "_stop_requested", stop_requested_on_the_second_pass)
    engine = _Engine(
        [
            {"kind": "RUN_AGENT", "job_id": "phase-6-row", "attempt": 1, "claim_token": "t6", "phase": "6"},
            {"kind": "DONE", "complete": True},
        ]
    )

    _drive(runner, spool_root, tmp_path, engine)

    assert len(seen) > 1, "the stop is read again at the loop head, not only before it started"
    assert engine.calls.count("workflow-finalize") == 1


def test_a_run_the_watchdog_settles_is_recorded_as_ended(spool_root, tmp_path, monkeypatch):
    """A run whose session died and whose driver is gone is settled by the watchdog, which never
    enters the dispatch loop and so never reaches the hand-back. Left unrecorded it reads as executing
    while the gateway frees the slot, and the next run's Phase-1 restore refuses — the incident,
    reached through the crash exit.
    """
    runner = _runner()
    monkeypatch.setattr(runner, "_bridge_result_into_spool", lambda *_args: None)
    Path(spool_root, RUN_ID, ".runner-claimed").write_text("", encoding="utf-8")
    engine = _Engine([])
    recovery = runner.OrphanRecovery(spool_root, str(tmp_path), grace_seconds=1, poll_seconds=1, run=engine)

    settled = recovery.sweep()

    assert settled == [RUN_ID]
    assert engine.calls.count("workflow-finalize") == 1
    assert spool.read_exit_status(spool_root, RUN_ID) == 1


def test_a_run_whose_record_cannot_be_taken_is_still_handed_back(spool_root, tmp_path, monkeypatch):
    """The record runs a subprocess, and a spawn fails for reasons that arrive exactly when this path
    matters — the watchdog exists for OOM kills, and a fork under memory pressure raises. The exit
    status is the only thing that tells the gateway the run is over and frees its single slot, so a
    record that could take that write down would wedge the provider on the very failure it settles.
    """
    runner = _runner()
    monkeypatch.setattr(runner, "_bridge_result_into_spool", lambda *_args: None)
    Path(spool_root, RUN_ID, ".runner-claimed").write_text("", encoding="utf-8")

    def spawn_fails(*_args, **_kwargs):
        raise OSError("cannot allocate memory")

    recovery = runner.OrphanRecovery(spool_root, str(tmp_path), grace_seconds=1, poll_seconds=1, run=spawn_fails)

    settled = recovery.sweep()

    assert settled == [RUN_ID]
    assert spool.read_exit_status(spool_root, RUN_ID) == 1, (
        "the run is handed back even when its end could not be recorded"
    )


def test_phase_zero_launch_is_already_a_teardown_footprint(tmp_path):
    runner = _runner()
    run_dir = tmp_path / "dast" / "runtime" / "runs" / RUN_ID
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "work" / "launch.json").write_text(
        json.dumps(
            {
                "run_id": RUN_ID,
                "connection": "protonvpn",
                "phase_0_prepared": True,
            }
        ),
        encoding="utf-8",
    )

    assert runner._run_has_footprint(str(run_dir)) is True


def test_live_workflow_journal_and_phase_are_mirrored_to_the_gateway_spool(tmp_path):
    runner = _runner()
    scan = tmp_path / "scan" / RUN_ID
    gateway = tmp_path / "spool" / RUN_ID
    (scan / "work").mkdir(parents=True)
    gateway.mkdir(parents=True)
    (scan / "work" / "jobs.json").write_text(
        json.dumps(
            {
                "run_id": RUN_ID,
                "events": [{"event_id": "e1", "operation": "stage-progress", "message": "17 sources"}],
            }
        ),
        encoding="utf-8",
    )
    (scan / "run-state.json").write_text(json.dumps({"run_id": RUN_ID, "phase": "0"}), encoding="utf-8")
    stopped = runner.threading.Event()
    stopped.set()

    runner._mirror_workflow_live_state(str(scan), str(gateway), stopped)

    assert json.loads((gateway / "work" / "jobs.json").read_text())["events"][0]["message"] == "17 sources"
    assert json.loads((gateway / "run-state.json").read_text())["phase"] == "0"


def test_each_handed_out_job_gets_its_own_session_keyed_by_job_and_attempt(spool_root, tmp_path, monkeypatch):
    """Each one-shot process has an exact job-attempt identity and receives one stdin packet."""
    runner = _runner()
    _complete_the_run(tmp_path)
    engine = _Engine(
        [
            {
                "kind": "RUN_AGENT",
                "job_id": "floor-1",
                "phase": "6",
                "attempt": 1,
                "claim_token": "t1",
                "work_order": {"purpose": "check"},
            },
            {
                "kind": "RUN_AGENT",
                "job_id": "floor-2",
                "phase": "6",
                "attempt": 3,
                "claim_token": "t2",
                "work_order": {"purpose": "check"},
            },
            {"kind": "DONE", "complete": True},
        ],
    )
    monkeypatch.setattr(subprocess, "run", engine)
    launched = []
    processes = []

    def launch(command, **_kwargs):
        launched.append(command)
        process = _FakeProcess(pid=4242 + len(processes))
        processes.append(process)
        return process

    status, _ = _drive(runner, spool_root, tmp_path, engine, popen=launch)

    assert status == 0
    identities = [command[command.index("--session-id") + 1] for command in launched]
    assert set(identities) == {
        scan_launch.job_session_id(RUN_ID, "floor-1", 1),
        scan_launch.job_session_id(RUN_ID, "floor-2", 3),
    }
    assert len(set(identities)) == len(identities)
    assert all(len(process.instructions) == 1 for process in processes)
    assert all("AGENT_INPUT:" in process.instructions[0] for process in processes)
    sessions = json.loads((tmp_path / "dast" / "runtime" / "runs" / RUN_ID / "work" / "sessions.json").read_text())[
        "sessions"
    ]
    assert sorted((row["job_id"], row["attempt"], row["phase"]) for row in sessions) == [
        ("floor-1", 1, "6"),
        ("floor-2", 3, "6"),
    ]


def test_a_job_starts_while_the_worker_that_settled_its_key_is_still_returning(spool_root, tmp_path, monkeypatch):
    """The ledger frees a concurrency key when the job settles, which is before that job's worker returns."""
    runner = _runner()
    _complete_the_run(tmp_path)
    engine = _Engine([
        {"kind": "RUN_AGENT", "job_id": job_id, "attempt": 1, "claim_token": job_id, "phase": "9",
         "concurrency_key": "one-at-a-time"}
        for job_id in ("skill-audit-1", "skill-revise-1")
    ])
    successor_started = threading.Event()
    ran = []

    def session(*, decision, **_kwargs):
        ran.append(decision.job_id)
        if decision.job_id == "skill-audit-1":
            assert successor_started.wait(5), "the settled job's successor was not started"
        else:
            successor_started.set()
        return runner_one_shot.SessionOutcome(0, None)

    monkeypatch.setattr(runner_jobs, "run_claimed_job", session)
    monkeypatch.setattr(runner, "_configured_session_capacity", lambda _value=None: 2)

    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status == 0
    assert ran == ["skill-audit-1", "skill-revise-1"]
    assert "workflow-terminal-issue" not in engine.calls


_REPORT = {"title": "Open broker", "payload": "CONNECT"}


def _repair_input(tmp_path, job_id):
    ref = "finding-reports/acme/open-broker.json"
    job = WorkflowJob(job_id=job_id, agent_contract="repair", attempt=1)
    return check_handout(tmp_path / "runs", RUN_ID, job, prepared_context={
        "validation_failures": [], "repairable_fields": ["payload"], "existing_evidence": [],
        "authorized_staged_destinations": [ref],
        "authoritative_source": {
            "description": "", "records": [{"ref": ref, "current": _REPORT, "before_sha256": "absent"}]},
    }).model_dump_json()


def test_an_engine_declared_repair_is_wrapped_in_the_mandatory_sandbox(spool_root, tmp_path, monkeypatch):
    runner = _runner()
    _complete_the_run(tmp_path)
    job_id = "repair-phase-8-audit-1"
    engine = _Engine(
        [
            {
                "kind": "RUN_AGENT",
                "job_id": job_id,
                "phase": "8",
                "attempt": 1,
                "claim_token": "repair-claim",
                "work_order": {"purpose": "troubleshoot", "repair_scope": "derived-artifacts"},
                "agent_input": _repair_input(tmp_path, job_id),
            },
            {"kind": "DONE", "complete": True},
        ],
        job_status={job_id: "publication_pending"},
    )
    wrapped = []

    def prepare(command, _boundary, **kwargs):
        wrapped.append((list(command), kwargs))
        return runner_jobs.repair_staging_mod.RepairSandbox("/staging/repair", ("confined", "--", *command))

    monkeypatch.setattr(runner_jobs.repair_staging_mod, "prepare", prepare)
    launched = []

    status, _ = _drive(runner, spool_root, tmp_path, engine, launched=launched)

    assert status == 0
    assert len(wrapped) == 1
    assert wrapped[0][1]["job_id"] == "repair-phase-8-audit-1"
    assert wrapped[0][1]["reports"] == {"open-broker.json": _REPORT}
    assert launched[0][:2] == ["confined", "--"]
    assert launched[0][2:4] == ["/opt/scan-cli/claude", "-p"]
    commit = next(command for command in engine.commands if command[2] == "workflow-repair-commit")
    assert commit[3:8] == [RUN_ID, "--job", "repair-phase-8-audit-1", "--attempt", "1"]


def test_failed_repair_diagnosis_is_finalized_outside_the_sandbox(spool_root, tmp_path, monkeypatch):
    runner = _runner()
    _complete_the_run(tmp_path)
    job_id = "repair-phase-8-audit-1"
    engine = _Engine(
        [
            {
                "kind": "RUN_AGENT",
                "job_id": job_id,
                "phase": "8",
                "attempt": 1,
                "claim_token": "repair-claim",
                "work_order": {"purpose": "troubleshoot", "repair_scope": "derived-artifacts"},
                "agent_input": _repair_input(tmp_path, job_id),
            },
            {"kind": "DONE", "complete": False},
        ],
        job_status={job_id: "failed"},
    )
    monkeypatch.setattr(
        runner_jobs.repair_staging_mod,
        "prepare",
        lambda command, _boundary, **_kwargs: runner_jobs.repair_staging_mod.RepairSandbox(
            "/staging/repair", ("confined", "--", *command)),
    )

    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status == 0
    diagnose = next(command for command in engine.commands if command[2] == "workflow-repair-diagnose")
    assert diagnose[3:8] == [RUN_ID, "--job", job_id, "--attempt", "1"]


def test_a_stop_stops_the_dispatch_rather_than_the_session_in_flight(spool_root, tmp_path):
    """The sentinel is read at the top of every pass, because it persists: a stop between two phases has
    to be seen by the pass after it, and no further job may be handed out. A stop that arrived before the
    run began spends no session at all — the bootstrap is the run's first cost."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    engine = _Engine([{"kind": "RUN_AGENT", "job_id": "floor-1", "attempt": 1, "claim_token": "t1"}])
    Path(spool_root, RUN_ID, run_folder.STOP_SENTINEL_FILENAME).write_text("stop\n", encoding="utf-8")
    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status == 0
    # No session for the work that was queued: the only thing a stopped run may still do is close down,
    # and the closing pass performs the teardown job alone.
    assert _phase_announcements(engine) == []
    finalization = next(call for call in engine.commands if call[2] == "workflow-finalize")
    assert "--stopped" in finalization


def test_a_gate_nothing_here_can_answer_stops_the_run_and_hands_it_back(spool_root, tmp_path, monkeypatch):
    """An unattended run's gate answer is the registered policy, which the engine already consulted. This
    process inventing one would be the run granting itself a permission."""
    runner = _runner()
    engine = _Engine([{"kind": "WAIT_GATE", "reasons": ["aws-sso-login needs the operator"]}])
    monkeypatch.setattr(subprocess, "run", engine)
    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status == 1, "a run blocked on a gate produced no audited result"
    assert spool.read_exit_status(spool_root, RUN_ID) == 1


@pytest.mark.parametrize("with_operation", [False, True])
def test_attended_gate_pauses_the_same_driver_without_terminal_hand_back(tmp_path, with_operation):
    runner = _runner()
    scan_run_dir = tmp_path / "dast" / "runtime" / "runs" / RUN_ID
    scan_run_dir.mkdir(parents=True)
    engine = _Engine(
        [
            *([{"kind": "RUN_OPERATION", "run_id": RUN_ID, "job_id": "fixture",
                "claim_token": "held", "attempt": 1}] if with_operation else []),
            {
                "kind": "WAIT_GATE",
                "run_id": RUN_ID,
                "gate": "production-approval",
                "reasons": ["operator approval is required"],
            }
        ]
    )

    def keep_gate_pending(command, **kwargs):
        response = engine(command, **kwargs)
        if command[2] == "workflow-next" and json.loads(response.stdout).get("kind") == "WAIT_GATE":
            # A real gate remains unresolved while the host operation drains.
            engine.decisions.append(json.loads(response.stdout))
        return response

    decision = runner._execute_workflow_run(
        runs_root=str(scan_run_dir.parent),
        project_root=str(tmp_path),
        run_id=RUN_ID,
        request={"run_id": RUN_ID, "target": TARGET},
        scan_cli="/opt/scan-cli/claude",
        scan_run_dir=str(scan_run_dir),
        spool_dir=str(scan_run_dir),
        grace_seconds=0,
        poll_seconds=0,
        popen=lambda *_a, **_k: _FakeProcess(),
        driver_lease=runner.driver_authority_mod.acquire(str(tmp_path), RUN_ID),
        run=keep_gate_pending,
        mode="attended",
    )

    assert decision["kind"] == "WAIT_GATE"
    assert ("workflow-operation" in engine.calls) is with_operation
    assert "workflow-finalize" not in engine.calls
    bootstrap = next(call for call in engine.commands if call[2] == "workflow-bootstrap")
    assert bootstrap[3:] == [RUN_ID, "--json"]
    dispatch = next(call for call in engine.commands if call[2] == "workflow-next")
    assert dispatch[dispatch.index("--mode") + 1] == "attended"
    assert json.loads((scan_run_dir / "integration-context.json").read_text(encoding="utf-8")) == {
        "execution_policy": {"session_capacity": 1},
    }


def test_attended_adapter_only_validates_authority_and_enters_the_shared_driver(tmp_path, monkeypatch, capsys):
    runner = _runner()
    attended_run_id = "2026-08-27_qa_deep_orbit-backend"
    runs_dir = tmp_path / "dast" / "runtime" / "runs"
    (runs_dir / attended_run_id).mkdir(parents=True)
    monkeypatch.setattr(
        runner.launch_authority_mod,
        "validate",
        lambda *_a, **_k: WorkflowLaunch(run_id=attended_run_id, target=TARGET, mode="attended"),
    )
    monkeypatch.setattr(runner, "_live_sessions_for_run", lambda *_a, **_k: ())
    entered = {}
    monkeypatch.setattr(
        runner,
        "_execute_workflow_run",
        lambda **kwargs: (
            entered.update(kwargs)
            or {
                "kind": "WAIT_GATE",
                "gate": "production-approval",
                "reasons": ["approve"],
            }
        ),
    )

    status = runner.drive_attended(
        runs_dir=str(runs_dir),
        project_root=str(tmp_path),
        run_id=attended_run_id,
        scan_cli="/opt/scan-cli/claude",
        database_path=str(tmp_path / "history.db"),
    )

    assert status == 0
    assert entered["mode"] == "attended"
    assert entered["request"] == {"run_id": attended_run_id, "target": TARGET}
    assert entered["scan_run_dir"] == entered["spool_dir"] == str(runs_dir / attended_run_id)
    assert json.loads(capsys.readouterr().out)["kind"] == "WAIT_GATE"


def test_attended_adapter_prints_the_terminal_outcome_when_the_shared_driver_finishes(
    tmp_path, monkeypatch, capsys
):
    runner = _runner()
    _complete_the_run(tmp_path)
    runs_dir = tmp_path / "dast" / "runtime" / "runs"
    monkeypatch.setattr(
        runner.launch_authority_mod,
        "validate",
        lambda *_a, **_k: WorkflowLaunch(run_id=RUN_ID, target=TARGET, mode="attended"),
    )
    monkeypatch.setattr(runner, "_live_sessions_for_run", lambda *_a, **_k: ())
    monkeypatch.setattr(runner, "_execute_workflow_run", lambda **_kwargs: 0)

    status = runner.drive_attended(
        runs_dir=str(runs_dir),
        project_root=str(tmp_path),
        run_id=RUN_ID,
        scan_cli="/opt/scan-cli/claude",
        database_path=str(tmp_path / "history.db"),
    )

    assert status == 0
    assert json.loads(capsys.readouterr().out) == {
        "run_id": RUN_ID,
        "lifecycle": "succeeded",
        "terminal_outcome": {
            "audit_state": "complete",
            "delivery_quality": "complete",
            "finalized_at": "2026-08-27T00:00:00Z",
            "findings_complete": True,
            "report_ref": "generic-aist-report.json",
            "source_verified": True,
            "teardown_state": "complete",
        },
    }


def test_a_stage_that_only_the_next_call_can_observe_is_answered_by_calling_again(spool_root, tmp_path, monkeypatch):
    """`call_again` is not something to wait on: what it waits for is this process's own next call."""
    runner = _runner()
    _complete_the_run(tmp_path)
    engine = _Engine(
        [
            {"kind": "WAIT_WORK", "stage": "phase-2-snapshot", "call_again": True},
            {"kind": "DONE", "complete": True},
        ]
    )
    monkeypatch.setattr(subprocess, "run", engine)
    slept = []
    monkeypatch.setattr(runner.time, "sleep", lambda seconds: slept.append(seconds))

    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status == 0
    assert engine.calls.count("workflow-next") == 2
    assert _phase_announcements(engine) == []
    assert slept == [], "a call-again answer is not a wait"


def test_work_in_flight_is_waited_on_rather_than_dispatched_over(spool_root, tmp_path, monkeypatch):
    runner = _runner()
    _complete_the_run(tmp_path)
    engine = _Engine(
        [
            {"kind": "WAIT_WORK", "job_ids": ["floor-1"]},
            {"kind": "DONE", "complete": True},
        ]
    )
    monkeypatch.setattr(subprocess, "run", engine)

    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status == 0
    assert engine.calls.count("workflow-next") == 1
    assert "workflow-terminal-issue" in engine.calls


def test_an_armed_run_resumes_its_connection_without_a_model_session(spool_root, tmp_path):
    """The bootstrap operator re-raises the recorded connection without re-snapshotting the run."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    engine = _Engine([{"kind": "DONE", "complete": True}])
    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status == 0
    bootstrap = next(call for call in engine.commands if call[2] == "workflow-bootstrap")
    assert bootstrap[3:] == [
        RUN_ID,
        "--target",
        TARGET,
        "--mode",
        "unattended",
        "--json",
    ]
    assert engine.calls.count("workflow-next") == 1
    assert engine.calls.count("workflow-finalize") == 1


def test_an_adopted_workflow_run_is_driven_on_rather_than_settled_at_the_job_it_died_in(
    spool_root, tmp_path, monkeypatch
):
    """Under this driver an adopted session is ONE job of the run. Settling the run there would end it at
    whatever job its runner was killed in, with every later phase unperformed."""
    runner = _runner()
    _complete_the_run(tmp_path)
    driven = []
    monkeypatch.setattr(runner, "_execute_workflow_run", lambda **kwargs: driven.append(kwargs["run_id"]) or 0)
    recovery = runner.OrphanRecovery(spool_root, str(tmp_path), poll_seconds=0, scan_cli="/opt/scan-cli/claude")

    recovery._hand_back(
        RUN_ID,
        (
            session_registry.SessionRecord(
                process_id=_dead_pid(),
                session_id=scan_launch.job_session_id(RUN_ID, "phase-3-check", 1),
                job_id="phase-3-check",
                attempt=1,
            ),
        ),
        object(),
    )

    assert driven == [RUN_ID]
    # And nothing settled it: the loop that was handed the run is what writes its status.
    assert spool.read_exit_status(spool_root, RUN_ID) is None


def test_an_adopted_repair_session_cannot_publish_a_result_whose_stdout_pipe_was_lost(
    spool_root, tmp_path, monkeypatch
):
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.workflow.store import WorkflowStore

    runner = _runner()
    _complete_the_run(tmp_path)
    job_id = "repair-phase-8-audit-1"
    scan_runs = tmp_path / "dast" / "runtime" / "runs"
    (scan_runs / RUN_ID / "work").mkdir(exist_ok=True)
    store = WorkflowStore(str(scan_runs), project_root=str(tmp_path), redactor=ProjectRedactor((), ()))
    store.add_job(
        RUN_ID,
        WorkflowJob(
            job_id=job_id,
            purpose="troubleshoot",
            phase="8",
            inputs=["missing decision"],
            agent_contract="repair",
            agent_execution_version=1,
            repair_scope="derived-artifacts",
            repair_source="check_results.json and decisions.json",
            repair_destinations=["decisions.json"],
        ),
    )
    claim = store.claim(RUN_ID, "runner", job_id=job_id)
    stage = runner_jobs.repair_staging_mod.secure_staging_dir(str(scan_runs), RUN_ID, job_id, 1, create=True)
    Path(stage, "result.json").write_text(json.dumps({"repair_publications": []}), encoding="utf-8")
    commands = []

    def engine(command, **_kwargs):
        subcommand = command[2]
        commands.append(subcommand)
        if subcommand == "workflow-job":
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(
                    {
                        "run_id": RUN_ID,
                        "job_id": job_id,
                        "attempt": 1,
                        "phase": "8",
                        "status": "running",
                        "open": True,
                        "workflow_open": True,
                        "claim_token": claim.claim_token,
                        "agent_contract": "repair",
                        "env_rules": "",
                        "required_outputs": [],
                        "repair_scope": "derived-artifacts",
                    }
                ),
                "",
            )
        return subprocess.CompletedProcess(command, 0, json.dumps({"kind": "DONE"}), "")

    driven = []
    monkeypatch.setattr(runner, "_execute_workflow_run", lambda **kwargs: driven.append(kwargs["run_id"]) or 0)
    recovery = runner.OrphanRecovery(
        spool_root,
        str(tmp_path),
        poll_seconds=0,
        scan_cli="/opt/scan-cli/claude",
        run=engine,
    )

    recovery._hand_back(
        RUN_ID,
        (
            session_registry.SessionRecord(
                process_id=_dead_pid(),
                session_id=scan_launch.job_session_id(RUN_ID, job_id, 1),
                job_id=job_id,
                attempt=1,
            ),
        ),
        object(),
    )

    assert commands == []
    failed = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == job_id)
    assert failed.status == "failed"
    error = json.loads(Path(scan_runs, RUN_ID, failed.error_ref).read_text(encoding="utf-8"))
    assert "result channel was lost" in error["detail"]
    assert not Path(scan_runs, RUN_ID, "decisions.json").exists()
    assert driven == [RUN_ID]


def test_a_protocol_response_with_operator_log_text_is_rejected_instead_of_hidden(tmp_path):
    """Progress is an AIST event, never a prefix the gateway silently ignores before the decision."""
    noisy = "\n".join(
        [
            "  [PASS] non-Bash ignored",
            "CANARY-SELFCHECK ARMED. Run it again in a separate call.",
            json.dumps({"kind": "RUN_AGENT", "job_id": "floor-1"}),
        ]
    )

    def noisy_run(command, **kwargs):
        del kwargs
        return subprocess.CompletedProcess(command, 0, noisy + "\n", "")

    status, decision = runner_engine.engine_json(str(tmp_path), ["workflow-next", RUN_ID], run=noisy_run)

    assert status == 0
    assert decision is None


def test_the_engine_protocol_accepts_exactly_one_json_object(tmp_path):
    expected = {"kind": "RUN_AGENT", "job_id": "floor-1"}

    def answer(command, **kwargs):
        del kwargs
        return subprocess.CompletedProcess(command, 0, f"  {json.dumps(expected)}\n", "")

    status, decision = runner_engine.engine_json(str(tmp_path), ["workflow-next", RUN_ID], run=answer)

    assert status == 0
    assert decision == expected


def test_every_session_is_armed_so_its_commands_are_logged_against_the_run(spool_root, tmp_path):
    """The activity hook resolves a run by the session's own id and has no global fallback, so a session
    nobody armed logs nothing — and a verdict with no logged command behind it is downgraded by the audit."""
    runner = _runner()
    _complete_the_run(tmp_path)
    engine = _Engine(
        [
            {"kind": "RUN_AGENT", "job_id": "floor-1", "attempt": 2, "claim_token": "t1"},
            {"kind": "DONE", "complete": True},
        ]
    )

    _drive(runner, spool_root, tmp_path, engine)

    armed = [call for call in engine.commands if call[2] == "arm-activity"]
    sessions = [call[call.index("--session") + 1] for call in armed]
    # Only investigative job sessions use the activity hook; mechanical bootstrap has no model session.
    assert sessions.count(scan_launch.job_session_id(RUN_ID, "floor-1", 2)) == 2
    assert sum("--disarm" in call for call in armed) == 1


def test_a_run_between_two_of_its_sessions_still_counts_as_in_flight(spool_root, tmp_path):
    """Under this driver a run spends whole phases with no session alive — every mechanical stage, every
    gap between two job sessions. A release that read that as "nothing running" would sync the tree and
    restart the service under a live run.

    The kernel lease is acquired on a file in the spool, so the release probe in another process observes
    the same authority without PID identity or a stale marker protocol.
    """
    runner = _runner()
    Path(runner._claimed_marker(str(Path(spool_root, RUN_ID)))).write_text("claimed\n", encoding="utf-8")
    lease = runner.driver_authority_mod.acquire(str(tmp_path), RUN_ID)
    assert lease is not None
    try:
        assert runner.runs_in_flight(spool_root, str(tmp_path)) == [RUN_ID]
    finally:
        lease.close()

    assert runner.runs_in_flight(spool_root, str(tmp_path)) == []


def test_a_stopped_run_is_still_torn_down(spool_root, tmp_path):
    """The loop exits four ways and only one is the run finishing. Every other one leaves the connection
    the bootstrap raised standing on this host, so the teardown is what this process owes on every path."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    engine = _Engine(
        [
            {"kind": "RUN_AGENT", "job_id": "phase-9-skill-growth", "attempt": 1, "claim_token": "t9", "phase": "9"},
            {"kind": "DONE", "complete": False},
        ]
    )
    Path(spool_root, RUN_ID, run_folder.STOP_SENTINEL_FILENAME).write_text("stop\n", encoding="utf-8")
    _drive(runner, spool_root, tmp_path, engine)

    # The dispatch handed out nothing; the one engine finalizer owns teardown and connection release.
    assert _phase_announcements(engine) == []
    assert any(call[2] == "workflow-finalize" and "--stopped" in call for call in engine.commands)


def test_a_gate_blocked_run_is_torn_down_too(spool_root, tmp_path):
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    engine = _Engine(
        [
            {"kind": "WAIT_GATE", "reasons": ["aws-sso-login needs the operator"]},
            {"kind": "RUN_AGENT", "job_id": "phase-9-skill-growth", "attempt": 1, "claim_token": "t9", "phase": "9"},
            {"kind": "DONE", "complete": False},
        ]
    )
    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status == 0, "the run produced an audited result before the gate blocked it"
    assert "workflow-terminal-issue" in engine.calls
    assert engine.calls.count("workflow-finalize") == 1


def test_a_session_whose_log_cannot_be_armed_is_not_started(spool_root, tmp_path):
    """A session that starts unarmed writes nothing to `activity.jsonl`, so every verdict it records is
    downgraded at the audit — after the run's whole spend. Refused instead."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)

    class _RefusesArming(_Engine):
        """Refuses to arm a JOB session's log. The bootstrap's is armed, so the run still starts."""

        def __call__(self, command, **kwargs):
            bootstrap = scan_launch.job_session_id(RUN_ID, "bootstrap", 0)
            if len(command) > 2 and command[2] == "arm-activity" and bootstrap not in command:
                self.calls.append("arm-activity")
                self.commands.append(list(command))
                return subprocess.CompletedProcess(command, 3, "", "arm-activity: run not found")
            return super().__call__(command, **kwargs)

    engine = _RefusesArming(
        [
            {"kind": "RUN_AGENT", "job_id": "floor-1", "attempt": 1, "claim_token": "t1"},
            {"kind": "DONE", "complete": True},
        ],
        job_open={"floor-1": True},
    )
    launched = []
    failed = []
    runner_jobs.fail_prepared_job = lambda _scan, _project, decision, detail, **kw: failed.append(
        (decision.job_id, detail, kw)
    )

    _drive(runner, spool_root, tmp_path, engine, launched=launched)

    assert [
        command for command in launched if scan_launch.job_session_id(RUN_ID, "bootstrap", 0) not in command
    ] == [], "no job session may start with its command log unarmed"
    assert failed and failed[0][0] == "floor-1"


def test_the_teardown_is_reached_even_with_earlier_work_still_pending(spool_root, tmp_path):
    """The ordinary hand-out offers the oldest open phase's work first, which is exactly what a stopped run
    has. `--closing` is what makes the closing pass ask for the run's closing work instead."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)

    class _OffersOldestFirst(_Engine):
        """A dispatcher that answers by the flag, as the real one does."""

        closing_offered = False

        def __call__(self, command, **kwargs):
            if len(command) > 2 and command[2] == "workflow-next":
                self.calls.append("workflow-next")
                self.commands.append(list(command))
                if "--closing" in command and self.closing_offered:
                    return subprocess.CompletedProcess(command, 0, json.dumps({"kind": "DONE", "complete": True}), "")
                job = "phase-9-skill-growth" if "--closing" in command else "row-floor-AUTHN"
                self.closing_offered = "--closing" in command
                return subprocess.CompletedProcess(
                    command,
                    0,
                    json.dumps(
                        {
                            "kind": "RUN_AGENT",
                            "job_id": job,
                            "attempt": 1,
                            "claim_token": "t",
                            "phase": "9" if "--closing" in command else "6",
                        }
                    ),
                    "",
                )
            return super().__call__(command, **kwargs)

    engine = _OffersOldestFirst([])
    Path(spool_root, RUN_ID, run_folder.STOP_SENTINEL_FILENAME).write_text("stop\n", encoding="utf-8")
    _drive(runner, spool_root, tmp_path, engine)

    assert any(
        len(command) > 2 and command[2] == "workflow-next" and "--closing" in command for command in engine.commands
    ), "a pre-existing stop with a run footprint still dispatches the closing assignment"
    assert engine.calls.count("workflow-finalize") == 1


def test_a_run_that_never_published_hands_back_what_it_has(spool_root, tmp_path):
    """A run whose evidence never left the box is not a closed run, whatever ended it: the coverage record,
    the envelope the integrator is waiting on, and a durable snapshot."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    engine = _Engine([{"kind": "WAIT_GATE", "reasons": ["needs a person"]}])

    _drive(runner, spool_root, tmp_path, engine)

    ran = [call[2] for call in engine.commands]
    assert ran.count("workflow-finalize") == 1
    assert ran.count("record-coverage") == 0
    assert ran.count("export-findings") == 0
    assert ran.count("sync") == 0


def test_a_run_that_did_publish_is_not_synced_a_second_time(spool_root, tmp_path):
    """The publish stage already did all three, and a second durable snapshot per run is cost for nothing."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)

    class _Published(_Engine):
        def __call__(self, command, **kwargs):
            if len(command) > 2 and command[2] == "workflow-job" and "phase-8-publish" in command:
                self.calls.append("workflow-job")
                self.commands.append(list(command))
                return subprocess.CompletedProcess(
                    command, 0, json.dumps({"job_id": "phase-8-publish", "status": "completed"}), ""
                )
            return super().__call__(command, **kwargs)

    engine = _Published([{"kind": "DONE", "complete": True}])

    _drive(runner, spool_root, tmp_path, engine)

    assert [call[2] for call in engine.commands].count("workflow-finalize") == 1


def test_execute_run_holds_one_kernel_driver_lease_for_its_whole_dispatch(spool_root, tmp_path):
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    seen = []

    class _WatchesTheLease(_Engine):
        def __call__(self, command, **kwargs):
            seen.append(runner._driver_is_active(str(tmp_path), RUN_ID))
            return super().__call__(command, **kwargs)

    _drive(runner, spool_root, tmp_path, _WatchesTheLease([{"kind": "DONE", "complete": True}]))

    assert any(seen), "the kernel lease is held while the loop drives the run"
    assert runner._driver_is_active(str(tmp_path), RUN_ID) is False


def test_the_closing_session_does_not_see_the_stop_an_earlier_session_mirrored(spool_root, tmp_path):
    """The explicit stop remains durable while the deterministic finalizer closes the run."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    scan_run_dir = Path(tmp_path) / "dast" / "runtime" / "runs" / RUN_ID
    mirrored = scan_run_dir / run_folder.STOP_SENTINEL_FILENAME
    mirrored.write_text("stop requested\n", encoding="utf-8")
    Path(spool_root, RUN_ID, run_folder.STOP_SENTINEL_FILENAME).write_text("stop\n", encoding="utf-8")
    engine = _Engine(
        [
            {"kind": "RUN_AGENT", "job_id": "phase-9-skill-growth", "attempt": 1, "claim_token": "t9", "phase": "9"},
            {"kind": "DONE", "complete": False},
        ]
    )

    _drive(runner, spool_root, tmp_path, engine)

    assert mirrored.exists(), "the explicit stop remains durable for the finalizer"
    # The gateway's own record of the stop is untouched — that is not the runner's to erase.
    assert Path(spool_root, RUN_ID, run_folder.STOP_SENTINEL_FILENAME).exists()


def test_a_stop_no_session_was_there_to_see_reaches_the_run_s_own_tree(spool_root, tmp_path):
    """The engine reads the stop there: without it a paused queue withholds the closing work."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    runs_dir = Path(tmp_path) / "dast" / "runtime" / "runs"
    Path(spool_root, RUN_ID, run_folder.STOP_SENTINEL_FILENAME).write_text("stop\n", encoding="utf-8")
    assert not run_folder.stop_requested(runs_dir, RUN_ID)

    _drive(runner, spool_root, tmp_path, _Engine([{"kind": "DONE", "complete": False}]))

    assert run_folder.stop_requested(runs_dir, RUN_ID)


def test_a_run_the_dispatcher_will_not_drive_still_gets_terminal_connection_release(spool_root, tmp_path, caplog):
    """Exhausting the agent closing path must not strand the runner's VPN or Tor connection."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)

    class _Refuses(_Engine):
        def __call__(self, command, **kwargs):
            if len(command) > 2 and command[2] == "workflow-next" and "--closing" in command:
                self.calls.append("workflow-next")
                self.commands.append(list(command))
                return subprocess.CompletedProcess(command, 4, "", "workflow-next: not this dispatcher's")
            return super().__call__(command, **kwargs)

    engine = _Refuses([{"kind": "DONE", "complete": True}])
    with caplog.at_level(logging.ERROR, logger="dast-runner"):
        _drive(runner, spool_root, tmp_path, engine)

    assert not any("dispatcher would not drive its closing work" in record.getMessage() for record in caplog.records)
    assert engine.calls.count("workflow-finalize") == 1


def test_a_torn_armed_spec_spends_no_session_trying_to_re_arm_the_run(spool_root, tmp_path):
    """Present and unreadable is not "never armed", and its remedy is not re-arming: the engine refuses
    such a run outright, so a bootstrap session would arm nothing and hide the real cause."""
    runner = _runner()
    _complete_the_run(tmp_path)
    snapshot = Path(tmp_path) / "dast" / "runtime" / "runs" / RUN_ID / "snapshot"
    snapshot.mkdir(parents=True, exist_ok=True)
    (snapshot / "target-spec.armed.json").write_text('{"name": "half', encoding="utf-8")
    launched = []
    _drive(
        runner,
        spool_root,
        tmp_path,
        _Engine([{"kind": "DONE", "complete": False}]),
        launched=launched,
    )

    assert launched == [], "the mechanical bootstrap refusal must spend no model session"


def test_a_colocated_layout_keeps_the_gateway_s_own_stop_record(tmp_path):
    """A deployment may point the runtime root at the very tree the scans run in, which makes the spool
    directory and the scan run directory ONE directory. Deleting the mirror there erases the gateway's
    record that this run was stopped — and that record is what says the run may not rewrite the next run's
    instructions."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    runs_root = str(tmp_path / "dast" / "runtime" / "runs")
    spool.write_launch_request(runs_root, RUN_ID, target=TARGET, created_at="2026-08-24T00:00:00Z")
    Path(runs_root, RUN_ID, "integration-context.json").write_text(json.dumps({"target": TARGET}), encoding="utf-8")
    sentinel = Path(run_folder.stop_sentinel_file(runs_root, RUN_ID))
    sentinel.write_text("stop\n", encoding="utf-8")
    engine = _Engine([
        {"kind": "RUN_AGENT", "job_id": "phase-9-skill-growth", "attempt": 1, "claim_token": "t9", "phase": "9"},
        {"kind": "DONE", "complete": False},
    ])

    _drive(runner, runs_root, tmp_path, engine)

    assert engine.calls.count("workflow-finalize") == 1
    assert sentinel.exists(), "the gateway's record of the stop is not the runner's to erase"


def test_a_stop_arriving_mid_run_stops_the_dispatch_at_the_next_pass(spool_root, tmp_path):
    """The sentinel is read at the top of EVERY pass, not once: the stop that matters arrives while the run
    is working, and moving the check out of the loop would leave every other stop test green."""
    runner = _runner()
    _complete_the_run(tmp_path)
    _arm_the_run(tmp_path)
    sentinel = Path(spool_root, RUN_ID, run_folder.STOP_SENTINEL_FILENAME)

    class _StopsAfterTheFirstJob(_Engine):
        """A dispatcher that answers by the flag, and a stop that lands while the first job is running."""

        closing_offered = False

        def __call__(self, command, **kwargs):
            if len(command) > 2 and command[2] == "workflow-next":
                self.calls.append("workflow-next")
                self.commands.append(list(command))
                if "--closing" in command:
                    if self.closing_offered:
                        return subprocess.CompletedProcess(
                            command, 0, json.dumps({"kind": "DONE", "complete": True}), ""
                        )
                    self.closing_offered = True
                    return subprocess.CompletedProcess(
                        command,
                        0,
                        json.dumps(_agent_decision("phase-9-skill-growth", attempt=1, claim_token="t9", phase="9")),
                        "",
                    )
                sentinel.write_text("stop\n", encoding="utf-8")
                return subprocess.CompletedProcess(
                    command, 0, json.dumps(_agent_decision("floor-1", attempt=1, claim_token="t1")), ""
                )
            return super().__call__(command, **kwargs)

    engine = _StopsAfterTheFirstJob([])
    _drive(runner, spool_root, tmp_path, engine)

    # The first job was performed, the stop was seen on the pass after it so no second job was handed out,
    # and the run was still closed down.
    assert any(call[2] == "workflow-finalize" and "--stopped" in call for call in engine.commands)


def test_a_stream_with_no_decision_in_it_is_read_as_no_decision(tmp_path):
    """A refusal whose stdout carries prose, or a torn last line, must not raise inside the dispatch loop:
    the driver would die mid-run rather than logging and closing the run down."""

    for stdout in ("  [PASS] nothing to report\nAUDIT: FAIL\n", '{"kind": "RUN_AGENT"', "", "[]\n"):

        def answer(command, _stdout=stdout, **kwargs):
            del kwargs
            return subprocess.CompletedProcess(command, 4, _stdout, "")

        status, decision = runner_engine.engine_json(str(tmp_path), ["workflow-next", RUN_ID], run=answer)

        assert status == 4
        assert decision is None


def test_a_run_another_dispatch_loop_holds_is_left_alone_by_the_sweep(spool_root, tmp_path):
    """Settling it here would end a run that is still testing, and adopting it would take it from the
    process driving it — which is what "claimed but never finished" used to mean before this driver."""
    runner = _runner()
    Path(runner._claimed_marker(str(Path(spool_root, RUN_ID)))).write_text("claimed\n", encoding="utf-8")
    lease = runner.driver_authority_mod.acquire(str(tmp_path), RUN_ID)
    assert lease is not None
    try:
        recovery = runner.OrphanRecovery(spool_root, str(tmp_path), poll_seconds=0)

        settled = recovery.sweep()

        assert settled == []
        assert spool.read_exit_status(spool_root, RUN_ID) is None
    finally:
        lease.close()


def test_a_session_that_cannot_be_forked_fails_its_prepared_job(spool_root, tmp_path):
    runner = _runner()
    failed = []
    runner_jobs.fail_prepared_job = lambda _scan, _project, decision, detail, **kw: failed.append(
        (decision.job_id, detail, kw)
    )

    def refuse_to_fork(*_args, **_kwargs):
        raise OSError("fork failed")

    engine = _Engine([{"kind": "RUN_AGENT", "job_id": "phase-3-check", "attempt": 1}])
    _drive(runner, spool_root, tmp_path, engine, popen=refuse_to_fork)

    assert failed and failed[0][0] == "phase-3-check"


def test_the_one_shot_session_keeps_only_the_stop_watch(spool_root, tmp_path, monkeypatch):
    runner = _runner()
    watched = {}

    class ImmediateThread:
        """Records the stop watch and runs the packet writer inline, so nothing is left detached."""

        def __init__(self, *, target, kwargs=None, args=(), **_ignored):
            self._target, self._args, self._kwargs = target, args, kwargs or {}
            if target is runner.session_processes_mod.watch_for_stop:
                watched["target"] = target
                watched.update(self._kwargs)

        def start(self):
            if self._target is not runner.session_processes_mod.watch_for_stop:
                self._target(*self._args, **self._kwargs)

        def join(self, timeout=None):
            return None

        def is_alive(self):
            """A body that ran inline has already finished."""
            return False

    monkeypatch.setattr(runner.threading, "Thread", ImmediateThread)
    engine = _Engine([])
    _one_shot(
        spool_root, tmp_path, popen=lambda *_args, **_kwargs: _FakeProcess(), engine=engine,
        scan_run_dir=str(tmp_path / "dast" / "runtime" / "runs" / RUN_ID),
    )

    assert watched["target"] is runner.session_processes_mod.watch_for_stop
    assert watched["sentinel_path"] == os.path.join(spool_root, RUN_ID, run_folder.STOP_SENTINEL_FILENAME)


@pytest.mark.parametrize("stopped", [False, True])
def test_a_job_started_after_the_operator_stopped_the_run_does_not_wait_for_the_backend(
    spool_root, tmp_path, monkeypatch, stopped,
):
    runner = _runner()
    monkeypatch.delenv(claude_backend.WAIT_OUT_CAPACITY, raising=False)
    if stopped:
        Path(spool_root, RUN_ID, run_folder.STOP_SENTINEL_FILENAME).write_text("stop\n", encoding="utf-8")
    environments = []

    def popen(_command, **options):
        environments.append(options["env"])
        return _FakeProcess()

    _drive_job_session(runner, spool_root, tmp_path, _agent_decision(), popen)

    assert [claude_backend.WAIT_OUT_CAPACITY in environment for environment in environments] == [not stopped]


@pytest.mark.parametrize("mask_sources", [False, True])
def test_a_job_session_sends_one_packet_on_a_pipe_and_records_registry_and_exit(
    spool_root, tmp_path, tmp_path_factory, monkeypatch, mask_sources,
):
    runner = _runner()
    instance = tmp_path_factory.mktemp("session-instance")
    targets = instance / "dast/targets"
    sources = instance / "source-target"
    targets.mkdir(parents=True)
    sources.mkdir()
    monkeypatch.setenv("DAST_INSTANCE_ROOT", str(instance))
    launched = {}
    applied = []
    runner_jobs.agent_result_mod.apply_agent_result = lambda **kwargs: applied.append(kwargs) or "completed"

    def record(command, **kwargs):
        launched["command"] = command
        launched["cwd"] = kwargs["cwd"]
        launched["new_session"] = kwargs["start_new_session"]
        launched["stdin"] = kwargs["stdin"]
        launched["stdout"] = kwargs["stdout"]
        launched["stderr"] = kwargs["stderr"]
        _arm_the_run(instance)
        _complete_the_run(instance)
        process = _FakeProcess(pid=9182, status=0)
        launched["process"] = process
        return process

    status, _ = _drive(
        runner,
        spool_root,
        tmp_path,
        _Engine([{"kind": "RUN_AGENT", "job_id": "phase-3-check", "attempt": 1,
                  "session_read_boundary": [str(sources)] if mask_sources else []}]),
        popen=record,
    )

    assert status == 0
    assert launched["command"][:2] == ["/opt/scan-cli/claude", "-p"]
    grants = [value for flag, value in pairwise(launched["command"]) if flag == "--add-dir"]
    assert str(targets) in grants
    assert (str(sources) in grants) is not mask_sources
    assert launched["cwd"] == str(tmp_path)
    assert launched["new_session"] is True, "the session needs its own process group to be signalled"
    assert launched["stdin"] is subprocess.PIPE
    assert launched["stdout"] is subprocess.PIPE
    assert len(launched["process"].instructions) == 1
    assert "AGENT_INPUT:" in launched["process"].instructions[0]
    assert launched["stderr"] is subprocess.PIPE, "the diagnostic channel is read apart from the protocol"
    assert len(applied) == 1
    rows = runner.session_registry_mod.records(str(instance / "dast" / "runtime" / "runs"), RUN_ID)
    assert [(row.process_id, row.process_state) for row in rows] == [(9182, "exited")]
    assert spool.read_exit_status(spool_root, RUN_ID) == 0


def _real_claimed_check(runner, project_root, *, env_rules="read-only"):
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.workflow import agent_result as real_agent_result
    from dastlib.workflow.store import WorkflowStore

    runner_jobs.agent_result_mod = real_agent_result
    runs_dir = project_root / "dast" / "runtime" / "runs"
    run_dir = runs_dir / RUN_ID
    launch_path = run_dir / "work" / "launch.json"
    launch = json.loads(launch_path.read_text(encoding="utf-8"))
    launch["prepared"] = {"env_rules": env_rules}
    launch_path.write_text(json.dumps(launch), encoding="utf-8")
    register_plan_rows(
        run_dir, "AUTH-1", item="login", target="https://qa.example.test", skill="authn",
    )
    store = WorkflowStore(str(runs_dir), project_root=str(project_root), redactor=ProjectRedactor((), ()))
    store.add_job(
        RUN_ID,
        WorkflowJob(
            job_id="row-floor-AUTH-1",
            purpose="check",
            objective="Check login",
            phase="6",
            inputs=["AUTH-1"],
            scope=["https://qa.example.test"],
            required_outputs=["verdicts:inputs"],
            plan_rows=["AUTH-1"],
            origin="floor",
            env_rules=env_rules,
            agent_contract="check",
            agent_execution_version=1,
        ),
    )
    claim = store.claim(RUN_ID, "runner", job_id="row-floor-AUTH-1")
    handout = check_handout(runs_dir, RUN_ID, claim).model_dump_json()
    evidence = run_dir / "evidence" / "auto"
    evidence.mkdir(parents=True)
    (evidence / "0001.txt").write_text("login rejected\n", encoding="utf-8")
    (run_dir / "activity.jsonl").write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n",
        encoding="utf-8",
    )
    decision = PreparedJobDecision.model_validate(
        {
            "run_id": RUN_ID,
            "job_id": claim.job_id,
            "attempt": claim.attempt,
            "claim_token": claim.claim_token,
            "phase": "6",
            "agent_contract": "check",
            "agent_profile": "dast-check-runner",
            "agent_input": handout,
            "result_schema": {"type": "object"},
            "session_read_boundary": [],
            "work_order": {
                "objective": "Check login",
                "required": True,
                "env_rules": env_rules,
                "required_outputs": ["verdicts:inputs"],
            },
        },
        context={"expected_run_id": RUN_ID},
    )
    return store, claim, decision


def _real_claimed_repair(runner, project_root):
    """The same run, holding a claimed `repair` job — the contract with its own terminal-issue rule."""
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.workflow import agent_result as real_agent_result
    from dastlib.workflow.store import WorkflowStore

    runner_jobs.agent_result_mod = real_agent_result
    runs_dir = project_root / "dast" / "runtime" / "runs"
    store = WorkflowStore(str(runs_dir), project_root=str(project_root), redactor=ProjectRedactor((), ()))
    store.add_job(
        RUN_ID,
        WorkflowJob(
            job_id="phase-8-repair",
            purpose="troubleshoot",
            objective="Repair the finding artifact",
            phase="8",
            required_outputs=["repair:published"],
            agent_contract="repair",
            agent_execution_version=1,
            repair_scope=REPAIR_SCOPE,
            repair_source="reports/x.json",
            repair_destinations=["reports/x.json"],
        ),
    )
    claim = store.claim(RUN_ID, "runner", job_id="phase-8-repair")
    decision = PreparedJobDecision.model_validate(
        {
            "run_id": RUN_ID,
            "job_id": claim.job_id,
            "attempt": claim.attempt,
            "claim_token": claim.claim_token,
            "phase": "8",
            "agent_contract": "repair",
            "agent_profile": "dast-repair",
            "agent_input": "{}",
            "result_schema": {"type": "object"},
            "session_read_boundary": [],
            "work_order": {
                "objective": "Repair the finding artifact",
                "required": True,
                "env_rules": "read-only",
                "required_outputs": ["repair:published"],
            },
        },
        context={"expected_run_id": RUN_ID},
    )
    return store, claim, decision


def test_real_one_shot_boundary_applies_the_result_and_settles_the_held_claim(spool_root, tmp_path):
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    result = {
        "run_id": RUN_ID,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "results": [
                {
                    "verdict": {
                        "target": "https://qa.example.test",
                        "item": "login",
                        "status": "safe",
                        "hypothesis": "the unauthenticated path may accept a stale session",
                        "reasoning": "the recorded request was rejected before session creation",
                        "evidence_seqs": "1",
                        "evidence_files": "evidence/auto/0001.txt",
                        "check_id": "AUTH-1",
                        "blocking_precondition": [],
                        "severity": None,
                    },
                    "decision": None,
                }
            ]
        },
    }
    response = terminal_event(result)

    outcome = _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        lambda *_args, **_kwargs: _FakeProcess(output=response),
    )

    assert outcome.exit_status == 0
    rows = json.loads(
        Path(run_folder.check_results_file(str(tmp_path / "dast" / "runtime" / "runs"), RUN_ID)).read_text(
            encoding="utf-8"
        )
    )
    assert [(row["check_id"], row["status"]) for row in rows] == [("AUTH-1", "safe")]
    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert settled.status == "completed" and settled.claim_token == ""


def test_a_wait_that_ends_unanswered_is_settled_by_one_correction_turn_of_the_same_session(
    spool_root, tmp_path, monkeypatch,
):
    """The session's evidence is still in the session, so it is asked to settle from it rather than re-run.
    It is worded as a settlement: a refused result's correction forbids reading what the stopped work wrote."""
    settle = lambda ended: f"settle: {ended[0]}"  # noqa: E731 — a stand-in for the wording, which has its own owner
    monkeypatch.setattr(runner_session, "build_wait_settlement_input", settle)
    import datetime

    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    deadline = (datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=10)).isoformat()
    waiting = {"run_id": RUN_ID, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": "waiting",
               "payload": None, "operation": {"deadline": deadline, "description": "nuclei over the login host"}}
    sessions = iter([
        # Nothing of its own is running, so nothing will wake it: the wait cannot be answered.
        _FakeProcess(lines=[json.dumps({"type": "system", "subtype": "background_tasks_changed", "tasks": []}),
                            terminal_event(waiting)]),
        _FakeProcess(output=terminal_event(_check_result(claim))),
    ])
    launched = []

    def popen(command, **_kwargs):
        process = next(sessions)
        launched.append((command, process))
        return process

    _drive_job_session(runner, spool_root, tmp_path, decision, popen)

    assert len(launched) == 2
    (first_command, _first), (resumed_command, correction) = launched
    assert "--resume" in resumed_command and "--resume" not in first_command
    assert "".join(correction.instructions).startswith("settle: ")
    rows = json.loads(Path(run_folder.check_results_file(
        str(tmp_path / "dast" / "runtime" / "runs"), RUN_ID)).read_text(encoding="utf-8"))
    assert [(row["check_id"], row["status"]) for row in rows] == [("AUTH-1", "safe")]
    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert settled.status == "completed"


def test_a_handed_over_command_the_host_refuses_is_corrected_in_the_same_session(spool_root, tmp_path):
    """The request is the agent's answer: asking for too long a wait must not throw the investigation away."""
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    late = (datetime.datetime.now(datetime.UTC) + datetime.timedelta(hours=4)).isoformat()
    asked_for = {**_own_work_wait(claim), "operation": {
        "argv": ["true"], "deadline": late, "description": "wait out the lockout"}}
    sessions = iter([_FakeProcess(output=terminal_event(asked_for)),
                     _FakeProcess(output=terminal_event(_check_result(claim)))])
    launched = []

    def popen(command, **_kwargs):
        launched.append((command, next(sessions)))
        return launched[-1][1]

    _drive_job_session(runner, spool_root, tmp_path, decision, popen)

    assert len(launched) == 2 and "--resume" in launched[1][0]
    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert (settled.status, settled.attempt) == ("completed", claim.attempt)


@pytest.mark.parametrize(("correction", "retained"), [
    ("dropped", 0),
    ("repeated", 1),
    ("nothing", 1),
])
def test_a_faulty_proposal_gets_one_correction_turn_and_never_costs_the_verdict(
    spool_root, tmp_path, correction, retained,
):
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    layout = runner_jobs.job_layout(str(tmp_path), gateway_spool.scan_run_dir(str(tmp_path), RUN_ID))
    write_sealed_launch(layout.runs_dir, RUN_ID, target=TARGET, mode="unattended", database_path=layout.database_path)
    proposing = {**_check_result(claim), "new_jobs": [
        {"objective": "read another customer's invoice", "skill": "idor", "scope": ["GET /orders/{id}/invoice"],
         "inputs": ["the first response"]}]}
    second = {
        "dropped": lambda: _FakeProcess(output=terminal_event(_check_result(claim))),
        "repeated": lambda: _FakeProcess(output=terminal_event(proposing)),
        "nothing": lambda: _FakeProcess(status=1, lines=[], diagnostics=[]),
    }[correction]()
    sessions = iter([_FakeProcess(output=terminal_event(proposing)), second])
    launched = []

    def popen(command, **_kwargs):
        launched.append((command, next(sessions)))
        return launched[-1][1]

    _drive_job_session(runner, spool_root, tmp_path, decision, popen)

    assert len(launched) == 2 and "--resume" in launched[1][0]
    assert "names no host" in "".join(launched[1][1].instructions)
    ledger = store.ledger(RUN_ID)
    settled = next(row for row in ledger.jobs if row.job_id == claim.job_id)
    assert (settled.status, settled.attempt) == ("completed", claim.attempt)
    assert len(ledger.rejected_proposals) == retained


@pytest.mark.parametrize(("correction", "outcome"), [
    ("refused result", "rejected"),
    ("nothing", "failed"),
])
def test_an_unanswered_wait_is_rejected_only_if_its_correction_returned_a_result(
    spool_root, tmp_path, correction, outcome,
):
    """The first turn returned only a wait; whether the attempt answered is decided by its correction turn."""
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    second = (_FakeProcess(output=terminal_event({**_check_result(claim), "payload": None}))
              if correction == "refused result" else _FakeProcess(status=1, lines=[], diagnostics=[]))
    sessions = iter([
        _FakeProcess(lines=[json.dumps({"type": "system", "subtype": "background_tasks_changed", "tasks": []}),
                            terminal_event(_own_work_wait(claim))]),
        second,
    ])

    _drive_job_session(runner, spool_root, tmp_path, decision, lambda *_args, **_kwargs: next(sessions))

    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert settled.status == "failed"
    assert settled.attempt_outcome(claim.attempt) == outcome


def test_a_result_the_host_could_not_apply_is_recorded_as_an_answer_the_job_did_not_complete_on(
    spool_root, tmp_path, monkeypatch,
):
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)

    def unwritable(**_kwargs):
        raise OSError("no space left on device")

    monkeypatch.setattr(runner_jobs.agent_result_mod, "apply_agent_result", unwritable)

    _drive_job_session(runner, spool_root, tmp_path, decision,
                       lambda *_args, **_kwargs: _FakeProcess(output=terminal_event(_check_result(claim))))

    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert settled.status == "failed"
    assert settled.attempt_outcome(claim.attempt) == "rejected"


def _own_work_wait(claim):
    import datetime

    deadline = (datetime.datetime.now(datetime.UTC) + datetime.timedelta(minutes=10)).isoformat()
    return {"run_id": RUN_ID, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": "waiting",
            "payload": None, "operation": {"deadline": deadline, "description": "nuclei over the login host"}}


def test_a_wait_on_the_sessions_own_work_is_refused_where_a_result_is_applied(spool_root, tmp_path):
    """Only a spawned job session is kept for such a wait; a result that reaches the applicator is answered plainly."""
    from dastlib.workflow.agent_result_models import AgentResultInvalid

    runner = _runner()
    _arm_the_run(tmp_path)
    _store, claim, decision = _real_claimed_check(runner, tmp_path)
    prepared = PreparedJobDecision.model_validate(decision, context={"expected_run_id": RUN_ID})

    with pytest.raises(AgentResultInvalid, match="kept only inside a job session the runner spawned"):
        runner_jobs.agent_result_mod.apply_agent_result(
            layout=runner_jobs.job_layout(str(tmp_path), gateway_spool.scan_run_dir(str(tmp_path), RUN_ID)),
            decision=prepared.result_decision(), raw_result=_own_work_wait(claim),
        )


def test_a_correction_turn_that_waits_again_is_ended_at_once_rather_than_kept_a_second_bound(spool_root, tmp_path):
    """The attempt's one wait bound is spent when the correction is asked for; the correction may not renew it."""
    import time

    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    running = json.dumps({"type": "system", "subtype": "background_tasks_changed", "tasks": [{"task_id": "t"}]})
    waits_again = "\n".join([
        "import sys, time", "sys.stdin.read()",
        f"print({running!r}, flush=True)",
        f"print({terminal_event(_own_work_wait(claim))!r}, flush=True)",
        "time.sleep(300)",
    ])
    sessions = iter([
        lambda: _FakeProcess(lines=[json.dumps({"type": "system", "subtype": "background_tasks_changed", "tasks": []}),
                                    terminal_event(_own_work_wait(claim))]),
        lambda: subprocess.Popen([sys.executable, "-c", waits_again], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True, start_new_session=True),
    ])
    started = time.monotonic()

    _drive_job_session(runner, spool_root, tmp_path, decision, lambda *_a, **_k: next(sessions)(),
                       grace_seconds=120, poll_seconds=0.05)

    assert time.monotonic() - started < 15
    failed = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert failed.status != "completed"


def _check_result(claim, *, item="login", extra=None):
    return {
        "run_id": RUN_ID,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "results": [
                {
                    "verdict": {
                        "target": "https://qa.example.test",
                        "item": item,
                        "status": "safe",
                        "hypothesis": "the unauthenticated path may accept a stale session",
                        "reasoning": "the recorded request was rejected before session creation",
                        "evidence_seqs": "1",
                        "evidence_files": "evidence/auto/0001.txt",
                        "check_id": "AUTH-1",
                        "blocking_precondition": [],
                        "severity": None,
                    },
                    "decision": None,
                }
            ]
        },
        **(extra or {}),
    }


def test_a_refused_result_is_repaired_in_its_own_session_rather_than_re_run_from_scratch(spool_root, tmp_path):
    """A defect in how the answer was written must not discard the answer.

    Restarting research for a result-shape refusal repeats probes and loses context. Resume the session so it keeps
    its context and its evidence and repairs only what was refused.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    # The relation cites a trail sequence the run does not hold, so the first result is refused for a
    # reason only the model can settle.
    refused = terminal_event(
        _check_result(
            claim,
            extra={
                "scope_relations": [
                    {
                        "asset": "other.example.test",
                        "seed_asset": "qa.example.test",
                        "relation": "redirect-target",
                        "evidence_seqs": [7],
                    }
                ]
            },
        ),
        usage={"output_tokens": 25},
        num_turns=2,
    )
    repaired = terminal_event(_check_result(claim), usage={"output_tokens": 15}, num_turns=1)
    launched = []

    def popen(command, **_kwargs):
        launched.append(list(command))
        return _FakeProcess(output=refused if len(launched) == 1 else repaired)

    outcome = _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        popen,
    )

    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert settled.status == "completed", "the repaired result was not applied"
    assert settled.attempt == claim.attempt, "the repair was handed out as a new attempt instead of resuming its own"
    assert len(launched) == 2, "the refusal did not reach the session that produced it"
    assert "--resume" in launched[1] and "--session-id" not in launched[1]
    # Identical but for that one flag: a changed system prefix would rewrite the cache the repair reuses.
    assert [value for value in launched[0] if value != "--session-id"] == [
        value for value in launched[1] if value != "--resume"
    ]
    assert outcome.exit_status == 0
    # Both turns of one attempt were paid, so the row a spend figure is read from carries both:
    # `session_registry.register` adds each observed turn to the row rather than replacing it, which is
    # what keeps the cheap correction turn from standing for the whole session.
    from dastlib.run import session_registry as session_registry_mod

    row = session_registry_mod.lookup(
        str(tmp_path / "dast" / "runtime" / "runs"),
        RUN_ID,
        session_id=scan_launch.job_session_id(RUN_ID, claim.job_id, claim.attempt),
    )
    assert row.usage.output == 40, "the refused turn's spend was overwritten by its correction"
    assert row.usage.calls == 3


def test_a_relation_the_engagement_refuses_costs_the_result_nothing(spool_root, tmp_path):
    """A true relation the run may not take keeps its verdict: the job settles on its first attempt, the
    verdict is recorded, and the relation is kept among the refused ones with its reason."""
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    applied = terminal_event(
        _check_result(
            claim,
            extra={
                "scope_relations": [
                    {
                        "asset": "other.example.test",
                        "seed_asset": "qa.example.test",
                        "relation": "linked from the login page",
                        "evidence_seqs": [1],
                    }
                ]
            },
        ),
    )
    launched = []

    def popen(command, **_kwargs):
        launched.append(list(command))
        return _FakeProcess(output=applied)

    _drive_job_session(runner, spool_root, tmp_path, decision, popen)

    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert settled.status == "completed"
    assert len(launched) == 1, "a refused relation sent the result back for repair"
    runs_dir = tmp_path / "dast" / "runtime" / "runs"
    verdicts = json.loads((runs_dir / RUN_ID / "check_results.json").read_text(encoding="utf-8"))
    assert [row["check_id"] for row in verdicts] == ["AUTH-1"]
    stored = json.loads((runs_dir / RUN_ID / "work" / "scope-relations.json").read_text(encoding="utf-8"))
    assert stored["relations"] == []
    assert [row["asset"] for row in stored["refused"]] == ["other.example.test"]


def test_a_repair_job_whose_result_is_refused_releases_its_claim(spool_root, tmp_path):
    """`store.fail` demands a `repair_terminal_issue` from a repair job's own failed result.

    The host's stand-in sentence carries none, so if the refusal path presented itself as the agent's
    result the store would raise before touching the status, the runner would swallow it, and the job
    would sit `running` holding its claim until a backstop noticed. Repair is a whole component; it has
    to settle like every other contract.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_repair(runner, tmp_path)
    refused = terminal_event(
        {
            "run_id": RUN_ID,
            "job_id": claim.job_id,
            "attempt": claim.attempt,
            "outcome": "completed",
            "payload": {},
        }
    )

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        lambda *_args, **_kwargs: _FakeProcess(output=refused),
    )

    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert settled.status == "failed", "the repair job kept its claim after a refused result"
    assert settled.claim_token == ""
    assert settled.attempt_outcome(claim.attempt) == "rejected", "the session returned a result the run refused"


def test_a_launch_the_cli_refused_fails_the_real_durable_claim_against_the_futile_bound(
    spool_root, tmp_path,
):
    """A refused launch began no session, so its attempt is one `RetryPolicy` will not buy again.

    The cause it publishes is the sentence the CLI wrote, so the blank line that precedes it here is
    the one an operator must not be handed in its place.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    refusal = 'Error: --json-schema is not a valid JSON Schema: strict mode: unknown keyword: "x-made-up"'

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        lambda *_args, **_kwargs: _FakeProcess(status=1, lines=[], diagnostics=["", refusal]),
    )

    failed = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert failed.status == "failed"
    assert failed.futile_attempts == 1
    assert failed.attempt_outcome(claim.attempt) == "failed", "a refused launch returned no result"
    recorded = json.loads(Path(store.runs_dir, RUN_ID, failed.error_ref).read_text(encoding="utf-8"))
    assert refusal in recorded["detail"]


def test_a_session_killed_before_its_first_frame_keeps_its_whole_retry_budget(spool_root, tmp_path):
    """An interruption is told from a refusal by what the session said, not by how it exited.

    A stop lands on a job that has not spoken yet, and three of them would otherwise retire a check
    permanently for a cause no later attempt reproduces. The status here is the one the sandbox really
    reports when the group is signalled — 128 plus SIGTERM, positive — because the wrapper the runner
    waits on exits normally to say so.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    stopped = 128 + signal.SIGTERM

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        lambda *_args, **_kwargs: _FakeProcess(status=stopped, lines=[], diagnostics=[]),
    )

    failed = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert failed.status == "failed"
    assert failed.futile_attempts == 0
    assert failed.attempt_outcome(claim.attempt) == "failed", "a stopped session returned no result"


def test_a_session_that_spoke_before_it_broke_does_not_spend_the_futile_bound(spool_root, tmp_path):
    """A stray line after the session began may settle next time, so it keeps the attempt bound."""
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        lambda *_args, **_kwargs: _FakeProcess(
            lines=[json.dumps({"type": "system", "subtype": "init"}), "not-json"]),
    )

    failed = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert failed.status == "failed"
    assert failed.futile_attempts == 0
    # In-session text is never quoted into a result the durable backup carries.
    assert "not-json" not in Path(store.runs_dir, RUN_ID, failed.error_ref).read_text(encoding="utf-8")


def test_a_runner_given_the_engine_checkout_settles_the_job_in_the_instance_run_tree(
    spool_root, tmp_path, monkeypatch,
):
    """With the engine checked out apart from the instance, the job the engine claimed is the one settled."""
    instance, engine = tmp_path / "instance", tmp_path / "engine"
    engine.mkdir()
    monkeypatch.setenv("DAST_INSTANCE_ROOT", str(instance))
    monkeypatch.setenv("DAST_HIST", str(instance / "dast" / "runtime"))
    runner = _runner()
    _arm_the_run(instance)
    store, claim, decision = _real_claimed_check(runner, instance)

    _drive_job_session(
        runner,
        spool_root,
        engine,
        decision,
        lambda *_args, **_kwargs: _FakeProcess(
            lines=[json.dumps({"type": "system", "subtype": "init"}), "not-json"]),
    )

    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert settled.status == "failed", "the claim stayed running, so the run waits on it forever"
    assert settled.failed_attempts == 1


def test_a_ledger_the_session_cannot_read_does_not_cost_its_valid_result(spool_root, tmp_path, monkeypatch):
    """An unreadable ledger is not lost authority: the session's answer still settles its claim."""
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)

    class _UnreadableLedger:
        def __init__(self, *_args, **_kwargs):
            pass

        def ledger(self, _run_id):
            raise OSError("ledger temporarily unreadable")

    monkeypatch.setattr(runner_one_shot, "WorkflowStore", _UnreadableLedger)

    _drive_job_session(
        runner, spool_root, tmp_path, decision,
        lambda *_args, **_kwargs: _FakeProcess(output=terminal_event(_check_result(claim))),
    )

    settled = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert settled.status == "completed", "a transient read failure discarded the session's valid result"


def _one_shot(spool_root, tmp_path, *, popen, engine=None, command=("claude",), job_id="phase-3-check", attempt=1,
              **locations):
    """Launch one session of a prepared job without judging its answer."""
    decision = PreparedJobDecision.model_validate(
        _agent_decision(job_id, attempt=attempt), context={"expected_run_id": RUN_ID})
    request = JobSessionRequest(
        **{**_run_locations(spool_root, tmp_path), **locations}, scan_cli="claude", grace_seconds=1, poll_seconds=1,
        popen=popen, engine_run=engine or _Engine([]))
    return runner_jobs.launch_claimed_session(request, decision, PreparedLaunch(
        list(command), "packet", scan_launch.job_session_id(RUN_ID, job_id, attempt), None))


def _redacting(secret, named="creds.canary"):
    """The project redactor a run would build, bound to one known credential.

    The real `ProjectRedactor`, not a text-replacing stand-in: a stand-in answers whatever the test
    asks of it, and the behaviour at issue is which spelling of a credential this one recognises.
    """
    return lambda *_a, **_k: runner_jobs.secret_scrub_mod.ProjectRedactor([(secret, named)], frozenset())


@pytest.mark.parametrize("ending", ["drain", "crash", "late-answer", "cancel", "cancel-clean", "kill"])
def test_supervised_terminal_result_survives_only_its_own_post_result_stop(tmp_path, ending):
    """A real child, real signals and the durable registry agree on what can be applied."""
    from functools import partial

    result = {"outcome": "completed"}
    sentinel = tmp_path / "stop"
    child = (
        "import os, signal, sys, time\n"
        "sys.stdin.read()\n"
        + ("signal.signal(signal.SIGTERM, signal.SIG_IGN)\n" if ending == "kill" else "")
        + ("signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n" if ending == "cancel-clean" else "")
        + f"print({terminal_event(result)!r}, flush=True)\n"
        + {
            "crash": "os.kill(os.getpid(), signal.SIGTERM)\n",
            "late-answer": f"print({terminal_event({'outcome': 'failed'})!r}, flush=True)\ntime.sleep(60)\n",
            "cancel": f"open({str(sentinel)!r}, 'w').close()\ntime.sleep(60)\n",
            "cancel-clean": f"open({str(sentinel)!r}, 'w').close()\ntime.sleep(60)\n",
        }.get(ending, "print('{\"type\":\"user\",\"message\":\"background completed\"}', flush=True)\ntime.sleep(60)\n")
    )
    request = runner_one_shot.ProcessRequest(
        command=[sys.executable, "-c", child], project_root=str(tmp_path), instruction="packet",
        attribution=session_registry.SessionAttribution(job_id="job", attempt=1),
        grace_seconds=0.1, poll_seconds=0.01, sentinel_path=str(sentinel),
    )
    with (tmp_path / "stream.jsonl").open("w") as log:
        outcome = runner_one_shot.invoke_process(
            request, claude_backend.ClaudeConnection(dict(os.environ), None, ProjectRedactor((), ())), log,
            register=partial(session_registry.register, str(tmp_path), RUN_ID, session_id="session"),
            requested=lambda: False,
        )
    accepted = ending in {"drain", "kill", "late-answer"}
    assert outcome.structured_output == (result if accepted else None)
    assert runner_one_shot.recovered_response(
        str(tmp_path), RUN_ID, session_id="session", attempt=1,
    ) == (result if accepted else None)
    row = session_registry.lookup(str(tmp_path), RUN_ID, session_id="session")
    assert row.process_state == session_registry.ProcessState.EXITED
    assert outcome.exit_status == {"kill": -signal.SIGKILL, "cancel-clean": 0}.get(ending, -signal.SIGTERM)
    with pytest.raises(ProcessLookupError):
        os.kill(row.process_id, 0)


@pytest.mark.parametrize("cause", ["authority-lost", "guard-raises", "run-stop"])
def test_only_lost_authority_forfeits_the_cooperative_grace(tmp_path, cause):
    """A run stop leaves the session its grace to finish; a session whose claim is gone is stopped at once."""
    from functools import partial

    sentinel = tmp_path / "stop"
    if cause == "run-stop":
        sentinel.write_text("stop")

    def requested():
        if cause == "guard-raises":
            raise RuntimeError("the task was deleted")
        return cause == "authority-lost"

    started = []

    def popen(*args, **kwargs):
        started.append(subprocess.Popen(*args, **kwargs))
        return started[0]

    request = runner_one_shot.ProcessRequest(
        command=[sys.executable, "-c", "import sys, time; sys.stdin.read(); time.sleep(60)"],
        project_root=str(tmp_path), instruction="packet",
        attribution=session_registry.SessionAttribution(job_id="job", attempt=1),
        grace_seconds=30, poll_seconds=0.01, sentinel_path=str(sentinel),
    )
    session = threading.Thread(target=lambda: runner_one_shot.invoke_process(
        request, claude_backend.ClaudeConnection(dict(os.environ), None, ProjectRedactor((), ())),
        (tmp_path / "stream.jsonl").open("w"),
        register=partial(session_registry.register, str(tmp_path), RUN_ID, session_id="session"),
        requested=requested, popen=popen,
    ), daemon=True)
    try:
        session.start()
        session.join(timeout=5)
        assert session.is_alive() == (cause == "run-stop")
    finally:
        if started and started[0].poll() is None:
            started[0].kill()
        session.join(timeout=10)


def test_narration_reaches_the_operator_log_while_the_session_is_still_working(spool_root, tmp_path):
    """An operator watching a long check reads its narration during the job, not after it.

    The stream is consumed line by line, so what has already been published is on disk before the
    session's terminal event arrives — which is what a single `communicate()` at exit cannot do.
    """
    published_midway = {}

    def events():
        yield (
            json.dumps(
                {
                    "type": "assistant",
                    "message": {"content": [{"type": "text", "text": "probing the login form for a stale session"}]},
                }
            )
            + "\n"
        )
        published_midway["log"] = Path(spool.log_path(spool_root, RUN_ID)).read_text(encoding="utf-8")
        yield terminal_event({"outcome": "completed"}) + "\n"

    process = _FakeProcess()
    process.stdout = events()

    outcome = _one_shot(spool_root, tmp_path, popen=lambda *_a, **_k: process)

    assert "probing the login form" in published_midway["log"], (
        "the first narration line must be readable before the session ends"
    )
    assert outcome.structured_output == {"outcome": "completed"}


def test_a_credential_in_the_stream_is_redacted_before_the_durable_operator_copy(spool_root, tmp_path, monkeypatch):
    """Redaction happens at the one capture seam; the applied result stays the model's own words."""
    secret = "canary-credential-value"
    monkeypatch.setattr(runner_jobs.secret_scrub_mod, "project_redactor", _redacting(secret))
    process = _FakeProcess(
        lines=[
            json.dumps(
                {
                    "type": "assistant",
                    "message": {"content": [{"type": "text", "text": f"authenticated with {secret}"}]},
                }
            ),
            terminal_event({"outcome": "completed", "detail": secret}),
        ]
    )

    outcome = _one_shot(spool_root, tmp_path, popen=lambda *_a, **_k: process)

    published = Path(spool.log_path(spool_root, RUN_ID)).read_text(encoding="utf-8")
    assert secret not in published and "«redacted:creds.canary»" in published
    assert outcome.structured_output["detail"] == secret


def test_a_refused_launch_names_its_cause_even_when_the_packet_could_not_be_delivered(
    spool_root, tmp_path,
):
    """The CLI exits at argument validation and closes stdin, so the delivery failure is its consequence.

    Published cause first: an operator reading only "the job's packet could not be delivered" is back
    to the state this quoting exists to end.
    """
    process = _FakeProcess(
        status=1,
        lines=[],
        diagnostics=["Error: --json-schema is not a valid JSON Schema: unknown keyword"],
    )

    def refuse(_text):
        raise BrokenPipeError("the session closed its input")

    process.stdin.write = refuse

    outcome = _one_shot(spool_root, tmp_path, popen=lambda *_a, **_k: process)

    assert "--json-schema is not a valid JSON Schema" in outcome.detail
    assert "could not be delivered" in outcome.detail
    assert outcome.repeat_is_futile is True


def test_a_session_that_wrote_a_diagnostic_still_settles_the_result_it_returned(
    spool_root, tmp_path,
):
    """The CLI writes its own messages beside the protocol, and a warning is not a refusal.

    A schema keyword it objects to without refusing is the case that pays for this: the session runs,
    answers, and the answer is a report the run would otherwise buy again.
    """
    objection = 'strict mode: missing type "string" for keyword "maxLength" at "#/properties/severity"'
    frame = terminal_event({"outcome": "completed", "detail": "the finding"})
    process = _FakeProcess(diagnostics=["", objection], lines=[frame])

    outcome = _one_shot(spool_root, tmp_path, popen=lambda *_a, **_k: process)

    assert outcome.structured_output == {"outcome": "completed", "detail": "the finding"}
    assert outcome.detail == ""
    assert outcome.repeat_is_futile is False
    # Whole lines, so a blank the session wrote is not published and neither line lands inside the other.
    published = Path(spool.log_path(spool_root, RUN_ID)).read_text(encoding="utf-8").splitlines()
    assert sorted(published) == sorted([objection, frame])


def test_a_real_child_writing_both_channels_settles_its_result_and_records_its_message(
    spool_root, tmp_path,
):
    """The two channels are two OS pipes, which only a real child can show.

    A stand-in hands out two iterators whatever the engine asked the process for, so the wiring and
    the behaviour it buys are proved apart from each other everywhere else in this file.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    _store, claim, _decision = _real_claimed_check(runner, tmp_path)
    template = terminal_event({"outcome": "completed", "detail": "ECHOED"})
    frame = template.replace("ECHOED", "packet")
    child = (
        "import sys\n"
        # The child echoes the packet back through the frame, so the case proves it crossed a real
        # pipe rather than asserting it, and cannot exit into the write it is racing.
        "packet = sys.stdin.readline().strip()\n"
        f"sys.stderr.write({'strict mode: a keyword this schema cannot bound'!r} + chr(10))\n"
        "sys.stderr.flush()\n"
        f"sys.stdout.write({template!r}.replace('ECHOED', packet) + chr(10))\n"
        "sys.stdout.flush()\n"
    )

    outcome = _one_shot(
        spool_root, tmp_path, popen=subprocess.Popen, command=[sys.executable, "-c", child],
        job_id=claim.job_id, attempt=claim.attempt,
    )

    assert outcome.structured_output == {"outcome": "completed", "detail": "packet"}
    assert outcome.detail == ""
    assert outcome.repeat_is_futile is False
    published = Path(spool.log_path(spool_root, RUN_ID)).read_text(encoding="utf-8").splitlines()
    assert sorted(published) == sorted(["strict mode: a keyword this schema cannot bound", frame])


def _held_channel(first, late, recorded, released, written):
    """A diagnostic channel a descendant keeps open past the session that opened it.

    The drain asks for the next line only after it has published the previous one, so resuming here is
    what tells the protocol side that `first` is on disk. Then it parks, and writes once more after the
    session that opened it has gone.
    """
    yield f"{first}\n"
    recorded.set()
    released.wait(timeout=10)
    yield f"{late}\n"
    written.set()


def _frame_once(recorded, frame):
    """A protocol channel that ends only after the diagnostic channel's first line was recorded."""
    assert recorded.wait(timeout=10), "the diagnostic channel never published its first line"
    yield f"{frame}\n"


def test_a_session_whose_diagnostic_channel_is_held_open_still_settles_its_result(
    spool_root, tmp_path, monkeypatch, caplog,
):
    """A process the session spawned can hold the channel after the session itself has gone.

    The drain is then parked on a read nothing here can end, so the owner takes the sink away instead:
    the result settles, the session's own log says where its record stops, and the line that arrives
    after that is dropped rather than killing the drain on a handle that is gone.
    """
    monkeypatch.setattr(runner_one_shot, "THREAD_DRAIN_SECONDS", 0.1)
    recorded, released, written = threading.Event(), threading.Event(), threading.Event()
    raised = []
    # The hook releases the wait as well as recording, so a drain this kills reaches the assertions.
    monkeypatch.setattr(
        threading, "excepthook", lambda args: (raised.append(args.exc_value), written.set()),
    )
    frame = terminal_event({"outcome": "completed", "detail": "settled anyway"})
    process = _FakeProcess(lines=[])
    process.stdout = _frame_once(recorded, frame)
    process.stderr = _held_channel("first line", "line after the log closed", recorded, released, written)

    with caplog.at_level(logging.ERROR, logger="dast-runner"):
        outcome = _one_shot(spool_root, tmp_path, popen=lambda *_a, **_k: process)
    released.set()
    assert written.wait(timeout=10), "the drain never reached the line written after the log closed"

    assert raised == [], "the drain was killed writing to a log the session had already closed"
    assert outcome.structured_output == {"outcome": "completed", "detail": "settled anyway"}
    assert outcome.detail == ""
    abandoned = (
        "the session still holds its diagnostic channel; "
        "the rest of it is not recorded for job phase-3-check"
    )
    assert abandoned in caplog.text
    published = Path(spool.log_path(spool_root, RUN_ID)).read_text(encoding="utf-8").splitlines()
    assert sorted(published) == sorted(["first line", abandoned, frame])


def test_a_failure_recording_the_stream_stops_the_drain_before_the_log_closes(
    spool_root, tmp_path, monkeypatch,
):
    """The owner can leave by raising, and the drain must be unable to write on that way out too."""
    runner = _runner()
    monkeypatch.setattr(runner_one_shot, "THREAD_DRAIN_SECONDS", 0.1)
    recorded, released, written = threading.Event(), threading.Event(), threading.Event()
    raised = []
    monkeypatch.setattr(
        threading, "excepthook", lambda args: (raised.append(args.exc_value), written.set()),
    )

    register = runner.session_registry_mod.register

    def refuse(*args, **kwargs):
        # Only the terminal receipt, which is written from inside the stdout loop this test leaves by.
        if "terminal_response" in kwargs:
            raise OSError("the session registry is unwritable")
        return register(*args, **kwargs)

    monkeypatch.setattr(runner.session_registry_mod, "register", refuse)
    process = _FakeProcess(lines=[])
    process.stdout = _frame_once(recorded, terminal_event({"outcome": "completed"}))
    process.stderr = _held_channel("first line", "line after the log closed", recorded, released, written)

    outcome = _one_shot(spool_root, tmp_path, popen=lambda *_a, **_k: process)
    released.set()
    assert written.wait(timeout=10), "the drain never reached the line written after the log closed"

    assert raised == [], "the drain was killed writing to a log the session had already closed"
    assert outcome.detail == "job process could not run: the session registry is unwritable"
    abandoned = (
        "the session still holds its diagnostic channel; "
        "the rest of it is not recorded for job phase-3-check"
    )
    published = Path(spool.log_path(spool_root, RUN_ID)).read_text(encoding="utf-8").splitlines()
    assert sorted(published) == sorted(["first line", abandoned])


def test_a_line_the_drain_cannot_record_costs_that_line_and_not_the_channel(
    spool_root, tmp_path, monkeypatch, caplog,
):
    """The drain's own job is to keep the channel empty, so one unrecordable line must not end it.

    A reader that stops reading lets the channel fill and the session block on its own write, which no
    wait above it can end — the session then emits no further frames and the job holds its claim.
    """
    raised = []
    monkeypatch.setattr(threading, "excepthook", lambda args: raised.append(args.exc_value))
    frame = terminal_event({"outcome": "completed", "detail": "settled anyway"})
    process = _FakeProcess(lines=[frame], diagnostics=["before", "after"])
    note = runner_one_shot.OneShotStream.note_diagnostic

    def refuse_the_first(self, raw_line, sink):
        if raw_line.strip() == "before":
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
        return note(self, raw_line, sink)

    monkeypatch.setattr(runner_one_shot.OneShotStream, "note_diagnostic", refuse_the_first)

    with caplog.at_level(logging.ERROR, logger="dast-runner"):
        outcome = _one_shot(spool_root, tmp_path, popen=lambda *_a, **_k: process)

    assert raised == [], "the drain died and stopped emptying the channel"
    assert outcome.structured_output == {"outcome": "completed", "detail": "settled anyway"}
    assert "diagnostic line could not be recorded" in caplog.text
    published = Path(spool.log_path(spool_root, RUN_ID)).read_text(encoding="utf-8").splitlines()
    assert sorted(published) == sorted(["after", frame])


def test_a_session_whose_log_cannot_be_written_settles_naming_that_cause(
    spool_root, tmp_path, monkeypatch, caplog,
):
    """A full disk is the case this cause exists for, and the operator is told once rather than per line."""

    class _RefusingLog:
        def write(self, _line):
            raise OSError("no space left on device")

        def flush(self):
            pass

    @contextlib.contextmanager
    def refusing(*_args, **_kwargs):
        yield _RefusingLog()

    monkeypatch.setattr(runner_jobs.runner_host_mod, "open_session_log", refusing)
    process = _FakeProcess(lines=[terminal_event({"outcome": "completed"}), terminal_event({"outcome": "x"})])

    with caplog.at_level(logging.ERROR, logger="dast-runner"):
        outcome = _one_shot(spool_root, tmp_path, popen=lambda *_a, **_k: process)

    assert outcome.structured_output is None
    assert outcome.detail == "the session's stream could not be recorded: no space left on device"
    recorded = [r for r in caplog.records if "stream is not being recorded" in r.getMessage()]
    assert len(recorded) == 1


def test_the_first_failure_is_the_cause_the_session_settles_on():
    """The first cause a broken stream reports is the one `settle` publishes, whatever breaks next."""
    stream = runner_one_shot.OneShotStream(ProjectRedactor((), ()))
    process = _FakeProcess()

    def refuse(_text):
        raise BrokenPipeError("the session closed its input")

    assert stream.note_stream_failure("the session's stream could not be recorded: disk") is True
    process.stdin.write = refuse
    runner_one_shot.feed_session(process, runner_one_shot.ProcessRequest(
        command=[], project_root="", instruction="packet", grace_seconds=0, poll_seconds=0,
        attribution=session_registry.SessionAttribution(job_id="job", attempt=1)), stream)

    _structured, detail = stream.settle(1)
    assert detail == "the session's stream could not be recorded: disk"


def test_live_session_output_redacts_credentials_after_decoding_json():

    secret = 'synthetic-"password"-with-\nnewline'
    stream = runner_one_shot.OneShotStream(ProjectRedactor([(secret, "account.password")], []))
    recorded = []
    stream.consume(terminal_event({"outcome": "completed"}, result=f"used {secret}"), recorded.append)
    assert json.loads(recorded[0])["result"] == "used «redacted:account.password»"


def test_a_credential_that_json_escapes_is_redacted_from_the_stored_transport_receipt(
    spool_root, tmp_path, monkeypatch,
):
    """The receipt is redacted over the frame's structure, so a credential's own characters cannot hide it.

    The redactor replaces a credential by its exact value. Over the serialized frame a quote reads as
    `\\"`, so the value is not present under that spelling and the credential would be stored whole in
    the session registry, which the durable backup carries off-box.
    """
    secret = 'pa"ss\\word'
    monkeypatch.setattr(runner_jobs.secret_scrub_mod, "project_redactor", _redacting(secret))
    process = _FakeProcess(lines=[terminal_event({"outcome": "completed"}, result=f"signed in with {secret}")])

    _one_shot(spool_root, tmp_path, popen=lambda *_a, **_k: process)

    row = session_registry.lookup(
        _scan_runs_root(tmp_path),
        RUN_ID,
        session_id=scan_launch.job_session_id(RUN_ID, "phase-3-check", 1),
    )
    stored = row.terminal_responses[0].event["result"]
    assert secret not in stored
    assert stored == "signed in with «redacted:creds.canary»"


@pytest.mark.parametrize(
    ("lines", "status", "expected"),
    (
        (
            [terminal_event({"outcome": "completed"}, subtype="error_max_turns", is_error=True)],
            0,
            "terminated as error_max_turns",
        ),
        # A turn that never began has no closing text; the client states the cause in `errors`.
        (
            [terminal_event(None, subtype="error_during_execution", is_error=True, result=None, num_turns=0,
                            errors=["No conversation found with session ID: 0000"])],
            1,
            "terminated as error_during_execution: No conversation found with session ID: 0000",
        ),
        ([terminal_event(None)], 0, "no structured_output"),
        ([terminal_event({"outcome": "completed"})], 3, "exited 3 after its terminal result"),
        # The CLI's own sentence, whichever channel it reaches: the detail names it, not just the shape.
        (["I could not complete this assignment."], 1, "I could not complete this assignment."),
        (["not protocol", terminal_event({"outcome": "completed"})], 0, "non-protocol lines"),
    ),
)
def test_a_protocol_breach_yields_no_result_and_names_what_broke(spool_root, tmp_path, lines, status, expected):
    """Every departure from one successful terminal event is an execution failure, never a retry."""

    outcome = _one_shot(
        spool_root, tmp_path, popen=lambda *_a, **_k: _FakeProcess(status=status, lines=lines))

    assert outcome.structured_output is None
    assert expected in outcome.detail


@pytest.mark.parametrize(
    ("env_rules", "restart_policy", "detail_prefix"),
    (
        ("read-only", "requeue", "one-shot result channel was lost"),
        ("controlled-write", "requeue", "side_effect_outcome_unknown"),
    ),
)
def test_recovered_one_shot_loss_settles_the_real_claim_by_its_side_effect_policy(
    spool_root, tmp_path, env_rules, restart_policy, detail_prefix
):
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path, env_rules=env_rules)
    dead_pid = _dead_pid()
    session_id = scan_launch.job_session_id(RUN_ID, claim.job_id, claim.attempt)

    def engine(command, **_kwargs):
        assert command[2] == "workflow-job"
        return subprocess.CompletedProcess(
            command,
            0,
            json.dumps(
                {
                    "run_id": RUN_ID,
                    "job_id": claim.job_id,
                    "attempt": claim.attempt,
                    "claim_token": claim.claim_token,
                    "agent_contract": "check",
                    "phase": "6",
                    "open": True,
                    "env_rules": env_rules,
                    "required_outputs": ["verdicts:inputs"],
                }
            ),
            "",
        )

    runner._supervise_adopted_sessions(
        runs_root=spool_root,
        project_root=str(tmp_path),
        run_id=RUN_ID,
        sessions=(
            session_registry.SessionRecord(
                process_id=dead_pid,
                session_id=session_id,
                job_id=claim.job_id,
                attempt=claim.attempt,
            ),
        ),
        spool_dir=str(Path(spool_root, RUN_ID)),
        scan_run_dir=str(tmp_path / "dast" / "runtime" / "runs" / RUN_ID),
        grace_seconds=0,
        poll_seconds=0,
        run=engine,
    )

    failed = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert failed.status == "failed" and failed.retry.on_restart == restart_policy
    error = json.loads(Path(store.runs_dir, RUN_ID, failed.error_ref).read_text(encoding="utf-8"))
    assert detail_prefix in error["detail"]


def test_an_attended_attach_leaves_the_claim_the_operator_holds_running(spool_root, tmp_path):
    """An attended run performs its agent work in the operator's own conversation, which outlives every
    driver invocation by contract — the adapter is told to attach again after each settle. So attaching
    must not disturb a claim that session holds; failing it destroys work still in progress.

    Driven through `drive_attended`, because the decision is the attach condition rather than anything
    inside the supervisor: with the handout in place an attended job never enters the pool, so no live
    session is ever registered for it and the supervisor must not be reached on its account at all."""
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, _decision = _real_claimed_check(runner, tmp_path, env_rules="read-only")
    supervised = []

    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(
            runner.launch_authority_mod,
            "validate",
            lambda *_a, **_k: WorkflowLaunch(run_id=RUN_ID, target=TARGET, mode="attended"),
        )
        monkeypatch.setattr(runner, "_live_sessions_for_run", lambda *_a, **_k: ())
        monkeypatch.setattr(runner, "_supervise_adopted_sessions", lambda **kwargs: supervised.append(kwargs))
        monkeypatch.setattr(
            runner, "_execute_workflow_run", lambda **_kwargs: {"kind": "WAIT_WORK", "reasons": ["1 job(s) in flight"]}
        )
        runner.drive_attended(
            runs_dir=str(tmp_path / "dast" / "runtime" / "runs"),
            project_root=str(tmp_path),
            run_id=RUN_ID,
            scan_cli="/bin/true",
            database_path=str(tmp_path / "dast" / "runtime" / "history.db"),
        )
    finally:
        monkeypatch.undo()

    assert supervised == [], "no live process, so orphan supervision was reached on a held claim"
    held = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert held.status == "running", "the operator's in-flight job was failed as an orphan"
    assert held.claim_token == claim.claim_token, "the token the operator holds was invalidated"
    assert held.attempt == claim.attempt and not held.error_ref


def test_orphan_supervision_fails_only_the_claims_of_the_sessions_it_stopped(spool_root, tmp_path):
    """A claim is orphaned because its worker is gone, so the settle follows the processes this call
    killed. Failing every running claim instead reaches jobs whose session is alive."""
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, _decision = _real_claimed_check(runner, tmp_path, env_rules="read-only")
    other = "row-floor-SOMEONE-ELSE"
    session_id = scan_launch.job_session_id(RUN_ID, other, 1)

    def engine(command, **_kwargs):
        raise AssertionError(f"a claim whose session was not stopped must not settle: {command}")

    runner._supervise_adopted_sessions(
        runs_root=spool_root,
        project_root=str(tmp_path),
        run_id=RUN_ID,
        sessions=(session_registry.SessionRecord(
            process_id=_dead_pid(), session_id=session_id, job_id=other, attempt=1,
        ),),
        spool_dir=str(Path(spool_root, RUN_ID)),
        scan_run_dir=str(tmp_path / "dast" / "runtime" / "runs" / RUN_ID),
        grace_seconds=0,
        poll_seconds=0,
        run=engine,
    )

    spared = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert spared.status == "running" and spared.claim_token == claim.claim_token


def test_a_spooled_claim_whose_worker_left_no_session_is_failed_so_the_run_continues(spool_root, tmp_path, monkeypatch):
    """A one-shot killed before it registered its session, or together with the runner that did,
    leaves a `running` claim nothing holds and no session to name it by. The dispatcher then answers
    "work in flight" forever, the pool is idle, and the run finalizes with its remaining phases
    unperformed — so the claim has to be failed for the attempt to be retried. This is the branch
    `sweep` adopts on claims alone, which is why it hands back no sessions at all.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, _decision = _real_claimed_check(runner, tmp_path, env_rules="read-only")
    driven = []
    monkeypatch.setattr(runner, "_execute_workflow_run", lambda **kwargs: driven.append(kwargs["run_id"]) or 0)
    recovery = runner.OrphanRecovery(spool_root, str(tmp_path), poll_seconds=0)

    recovery._hand_back(RUN_ID, (), object())

    recovered = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert recovered.status == "failed", "a claim no worker holds must not stay running"
    assert not recovered.claim_token, "the claim has to be released for the attempt to be handed out"
    assert recovered.retry.on_restart == "requeue", (
        "the lost attempt has to stay retryable for the run to reach its remaining phases"
    )
    assert driven == [RUN_ID], "the run has to be driven on to reach its remaining phases"


def test_the_removed_driver_selector_is_refused(spool_root, tmp_path):
    """There is one driver path, so the removed selector is neither accepted nor advertised."""
    runner = _runner()

    with pytest.raises(SystemExit) as refused:
        runner.main(
            ["check-in-flight", "--runs-root", spool_root, "--project-root", str(tmp_path), "--driver", "session"]
        )
    assert refused.value.code == 2


def test_the_runner_hands_the_aist_result_back_to_the_spool(spool_root, tmp_path):
    """The gateway returns the result to AIST by reading it from the spool, while the scan writes it
    into its own run directory."""
    runner = _runner()
    scan_run_dir = tmp_path / "dast" / "runtime" / "runs" / RUN_ID

    def write_result_then_exit(command, **kwargs):
        del command, kwargs
        _arm_the_run(tmp_path)
        scan_run_dir.mkdir(parents=True, exist_ok=True)
        (scan_run_dir / "generic-aist-report.json").write_text('{"findings": []}', encoding="utf-8")
        return _FakeProcess(status=0)

    _drive(
        runner,
        spool_root,
        tmp_path,
        _Engine([{"kind": "RUN_AGENT", "job_id": "phase-3-check", "attempt": 1}]),
        popen=write_result_then_exit,
    )

    handed_back = os.path.join(spool_root, RUN_ID, "generic-aist-report.json")
    assert os.path.isfile(handed_back), "the gateway reads the result from the spool, not the scan tree"


def test_a_job_is_launched_inside_the_read_boundary_its_run_declared(spool_root, tmp_path, monkeypatch):
    """The scenario decides what its sessions may not read; the engine resolves it into the decision, and
    this is where it becomes a filesystem boundary. Launching the bare argv instead leaves the boundary as
    prose in a contract, which an agent may forget — the failure this exists to prevent.
    """
    runner = _runner()
    _complete_the_run(tmp_path)
    hidden = str(tmp_path / "source-target")
    engine = _Engine(
        [
            {
                "kind": "RUN_AGENT",
                "job_id": "floor-1",
                "phase": "6",
                "attempt": 1,
                "claim_token": "claim-1",
                "work_order": {"purpose": "check"},
                "session_read_boundary": [hidden],
            },
            {"kind": "DONE", "complete": True},
        ]
    )
    confined = []

    def build(command, boundary, **_kwargs):
        confined.append(boundary.masked_paths)
        return runner_jobs.session_sandbox_mod.SessionSandbox(("confined", "--", *command), (hidden,))

    monkeypatch.setattr(runner_jobs.session_sandbox_mod, "build", build)
    launched = []

    status, _ = _drive(runner, spool_root, tmp_path, engine, launched=launched)

    assert status == 0
    assert confined == [(hidden,)]
    assert launched[0][:4] == ["confined", "--", "/opt/scan-cli/claude", "-p"]


@pytest.mark.parametrize(("contract", "starts"), [
    ("check", False), ("environment-preparation", True), ("close", False),
])
def test_only_preparation_is_given_the_runs_services(spool_root, tmp_path, contract, starts):
    """Any other job reaches a prepared service over the network and cannot stop it. The server the host keeps
    is found again by the address teardown looks at, and reads no more than the session that starts it."""
    from dastlib.workflow import agent_contracts

    runner = _runner()
    _complete_the_run(tmp_path)
    hidden = str(tmp_path / "source-target")
    engine = _Engine([
        {"kind": "RUN_AGENT", "job_id": "job-1", "phase": "6", "attempt": 1, "claim_token": "claim-1",
         "agent_contract": contract, "agent_profile": agent_contracts.contract_for(contract).profile,
         "work_order": {"purpose": contract, "launch_mode": "unattended"}, "session_read_boundary": [hidden]},
        {"kind": "DONE", "complete": True},
    ])
    offered = "/run/services/own/s"
    asked, given = [], []

    def reach(services_dir, run_id, boundary, *, starts, environment):
        del environment
        asked.append((services_dir, run_id, boundary, starts))
        return offered

    def contain(command, boundary, **kwargs):
        given.append((boundary, kwargs["services_socket"]))
        return runner_jobs.session_sandbox_mod.SessionSandbox(tuple(command))

    runner_jobs.prepared_services_mod.reach = reach
    runner_jobs.session_sandbox_mod.build = contain

    _drive(runner, spool_root, tmp_path, engine)

    scan_run_dir = str(tmp_path / "dast" / "runtime" / "runs" / RUN_ID)
    boundary = runner_jobs.session_sandbox_mod.SessionBoundary(str(tmp_path), (hidden,))
    torn_down_at = runner_jobs.job_layout(str(tmp_path), scan_run_dir).run_services_dir
    assert asked == [(torn_down_at, RUN_ID, boundary, starts)]
    assert given == [(boundary, offered)]


def test_a_run_without_read_masks_still_owns_a_process_namespace(spool_root, tmp_path, monkeypatch):
    """Source access stays intact, but detached children may not outlive this job."""
    runner = _runner()
    _complete_the_run(tmp_path)
    engine = _Engine(
        [
            {
                "kind": "RUN_AGENT",
                "job_id": "floor-1",
                "phase": "6",
                "attempt": 1,
                "claim_token": "claim-1",
                "work_order": {"purpose": "check"},
            },
            {"kind": "DONE", "complete": True},
        ]
    )
    boundaries = []

    def contain(command, boundary, **kwargs):
        del kwargs
        boundaries.append(boundary)
        return runner_jobs.session_sandbox_mod.SessionSandbox(("confined", *command))

    monkeypatch.setattr(runner_jobs.session_sandbox_mod, "build", contain)
    launched = []

    status, _ = _drive(runner, spool_root, tmp_path, engine, launched=launched)

    assert status == 0
    assert launched[0][:3] == ["confined", "/opt/scan-cli/claude", "-p"]
    assert boundaries[0].masked_paths == ()


def test_a_failed_job_s_missing_tool_is_installed_before_its_next_attempt(spool_root, tmp_path):
    """A confined session cannot acquire privilege, so the install it needs happens in the driver loop —
    after the session's worker returned and before the dispatcher can hand the job back.
    Performed in the session worker instead, it either holds the pool slot for a whole package fetch or lets
    the retry start without the tool, and the surface then records untested with the tool arriving seconds
    late.
    """
    runner = _runner()
    _complete_the_run(tmp_path)
    run_dir = Path(tmp_path) / "dast" / "runtime" / "runs" / RUN_ID
    (run_dir / "work" / "results").mkdir(parents=True, exist_ok=True)
    # Where the workflow store writes a job's own result. Read from there rather than from the ledger row,
    # because a requeue clears the row's reference before the driver could read it.
    (run_dir / "work" / "results" / "floor-1.json").write_text(
        json.dumps({"outcome": "failed", "host_packages": ["jq", "libxml2-utils"]}), encoding="utf-8"
    )
    engine = _Engine(
        [
            {
                "kind": "RUN_AGENT",
                "job_id": "floor-1",
                "phase": "6",
                "attempt": 1,
                "claim_token": "claim-1",
                "work_order": {"purpose": "check"},
            },
            {"kind": "DONE", "complete": True},
        ],
        job_status={"floor-1": "failed"},
    )

    status, _ = _drive(runner, spool_root, tmp_path, engine)

    assert status == 0
    assert [
        "sudo",
        "/usr/bin/systemd-run",
        "--pipe",
        "--wait",
        "--collect",
        "--quiet",
        "/usr/bin/apt-get",
        "-o",
        "DPkg::Lock::Timeout=-1",
        "install",
        "-y",
        "--",
        "jq",
        "libxml2-utils",
    ] in engine.commands


def test_the_install_never_runs_from_the_job_s_own_worker(spool_root, tmp_path):
    """Where the install runs decides whether a package fetch can stall the run.

    Performed by the session worker, it holds a pool slot for the whole fetch, and the retry can start before
    the tool is there. So it runs in the driver loop, between sessions, once per package
    set however many times the job comes back.
    """
    runner = _runner()
    _complete_the_run(tmp_path)
    run_dir = Path(tmp_path) / "dast" / "runtime" / "runs" / RUN_ID
    (run_dir / "work" / "results").mkdir(parents=True, exist_ok=True)
    (run_dir / "work" / "results" / "floor-1.json").write_text(
        json.dumps({"outcome": "failed", "host_packages": ["jq"]}), encoding="utf-8"
    )
    engine = _Engine(
        [
            {
                "kind": "RUN_AGENT",
                "job_id": "floor-1",
                "phase": "6",
                "attempt": 1,
                "claim_token": "claim-1",
                "work_order": {"purpose": "check"},
            },
            {
                "kind": "RUN_AGENT",
                "job_id": "floor-1",
                "phase": "6",
                "attempt": 2,
                "claim_token": "claim-2",
                "work_order": {"purpose": "check"},
            },
            {"kind": "DONE", "complete": True},
        ],
        job_status={"floor-1": "failed"},
    )

    order = []

    def engine_run(command, **kwargs):
        order.append("install" if command[0] == "sudo" else str(command[2] if len(command) > 2 else ""))
        return engine(command, **kwargs)

    def launch(command, **kwargs):
        del kwargs
        order.append("session")
        _arm_the_run(tmp_path)
        return _FakeProcess()

    status = runner.execute_run(
        runs_root=spool_root,
        project_root=str(tmp_path),
        run_id=RUN_ID,
        scan_cli="/opt/scan-cli/claude",
        driver_lease=runner.driver_authority_mod.acquire(str(tmp_path), RUN_ID),
        popen=launch,
        engine_run=engine_run,
    )

    assert status == 0
    sessions = [i for i, step in enumerate(order) if step == "session"]
    assert len(sessions) == 2, order
    # Once, and between sessions rather than inside one: no session is running when it happens.
    assert order.count("install") == 1, order
    install = order.index("install")
    assert sessions[0] < install, order


def test_a_failed_install_is_recorded_as_attempted_not_installed(tmp_path, caplog):
    run_dir = tmp_path / "runs" / RUN_ID
    (run_dir / "work" / "results").mkdir(parents=True)
    (run_dir / "work" / "results" / "floor-1.json").write_text(
        json.dumps({"outcome": "failed", "host_packages": ["jq"]}), encoding="utf-8"
    )
    pending = ["floor-1", "floor-1"]
    attempted = set()
    calls = []

    def fail_install(command, **_kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 1, "", "package unavailable")

    with caplog.at_level(logging.INFO, logger="dast-runner"):
        runner_packages.install_requested_host_packages(
            str(tmp_path), RUN_ID, str(run_dir), pending, attempted, run=fail_install
        )

    assert len(calls) == 1
    assert attempted == {frozenset({"jq"})}
    messages = [record.getMessage() for record in caplog.records]
    assert any("failed" in message for message in messages)
    assert any("already attempted" in message for message in messages)
    assert not any("already installed" in message for message in messages)


def test_a_handout_with_no_read_boundary_at_all_launches_nothing(spool_root, tmp_path):
    """An ABSENT boundary is not an empty one. `Decision.to_dict` always serialises the key, so a handout
    without it means the engine that produced it predates the boundary — a runner newer than the engine it
    drives, which the deployment allows because the runner ships in the gateway's reviewed copy while engine
    commands run from the operator's tree. Read as "hides nothing", a network-scenario session would then run
    unconfined with nothing in the run saying so, which is the one outcome the boundary exists to prevent.
    """
    runner = _runner()
    _complete_the_run(tmp_path)
    engine = _Engine([])
    launched = []
    failed = []
    runner_jobs.fail_prepared_job = lambda _scan, _project, decision, detail, *, repeat_is_futile=False, **kw: (
        failed.append((decision.job_id, detail, repeat_is_futile))
    )
    decision = _agent_decision()
    decision.pop("session_read_boundary")

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        lambda command, **kwargs: launched.append(command) or _FakeProcess(),
        run=engine,
        grace_seconds=1,
        poll_seconds=1,
        mirror_stop=False,
    )

    assert launched == [], "a session was launched without the boundary its run may declare"
    assert failed and failed[0][0] == "floor-1"
    # An engine too old to declare a boundary is not older on the next attempt, so the attempt counts
    # against the retry bound instead of being handed back until a person notices.
    assert failed[0][2] is True
    recorded = [row for row in engine.commands if len(row) > 2 and row[2] == "workflow-terminal-issue"]
    assert recorded, "the refusal has to reach the run's own record, not only the journal"


def test_a_boundary_that_cannot_be_built_launches_nothing_and_says_so_in_the_run(spool_root, tmp_path, monkeypatch):
    """`R2b`'s second half, at the launcher rather than at the builder.

    The builder raising is already proved; what a run depends on is the runner's answer to it — no session,
    and a row in the run's own record. A host without the confinement mechanism otherwise launches every
    perimeter job unconfined, which is the failure the security reading rated highest.
    """
    runner = _runner()
    _complete_the_run(tmp_path)
    hidden = str(tmp_path / "source-target")
    monkeypatch.setattr(
        runner_jobs.session_sandbox_mod,
        "build",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            runner_jobs.session_sandbox_mod.SandboxUnavailable("firejail is not installed")
        ),
    )
    engine = _Engine([])
    launched = []
    failed = []
    runner_jobs.fail_prepared_job = lambda _scan, _project, decision, detail, *, repeat_is_futile=False, **kw: (
        failed.append((decision.job_id, detail, repeat_is_futile))
    )

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        _agent_decision(session_read_boundary=[hidden]),
        lambda command, **kwargs: launched.append(command) or _FakeProcess(),
        run=engine,
        grace_seconds=1,
        poll_seconds=1,
        mirror_stop=False,
    )

    assert launched == [], "a job whose boundary could not be built was launched anyway"
    assert failed and failed[0][0] == "floor-1"
    # A host with no confinement mechanism still has none on the next attempt, so the attempt counts.
    assert failed[0][2] is True
    issues = [row for row in engine.commands if len(row) > 2 and row[2] == "workflow-terminal-issue"]
    assert issues, "the refusal reached no run record, so nothing downstream can tell the job was refused"
    assert "infrastructure" in " ".join(issues[0])


def test_an_unusable_read_boundary_spends_the_retry_bound_on_the_real_claim(spool_root, tmp_path):
    """The consequence, not the argument: an unlaunchable job must stop being handed out.

    A relative boundary means the engine that produced the handout predates the guarantee that every
    address it composes is absolute, so it is the same handout on the next attempt. Driven through a real
    claimed job and read back off the ledger, because asserting the keyword handed to a replaced
    collaborator stays green even if the runner stops forwarding it to the store.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    decision = decision.model_copy(update={"session_read_boundary": ("./source-target",)})
    engine = _Engine([])
    launched = []

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        lambda command, **kwargs: launched.append(command) or _FakeProcess(),
        run=engine,
        grace_seconds=1,
        poll_seconds=1,
        mirror_stop=False,
    )

    assert launched == [], "a job whose boundary this runner cannot apply was launched anyway"
    job = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert job.status == "failed"
    assert job.futile_attempts == 1, "the attempt did not count, so this job is handed out without end"
    issues = [row for row in engine.commands if len(row) > 2 and row[2] == "workflow-terminal-issue"]
    assert issues and "engine_defect" in " ".join(issues[0]), (
        "a handout this runner cannot apply was reported as a host-capability fault"
    )


def test_a_repair_handout_this_runner_cannot_apply_is_refused_like_any_other(spool_root, tmp_path):
    """A repair session applies a read boundary too, so the same refusal has to reach it.

    Repair builds its sandbox through a different call, so a guard placed on the arm that builds the
    ordinary one leaves this arm launching a sandbox with a mask it cannot apply — and the failure then
    settles as "no answer came back", which is handed out again without end.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_repair(runner, tmp_path)
    # `is_repair` reads the WORK ORDER's repair scope, not the contract name, and the helper's own
    # work-order mapping omits it — so setting the contract alone leaves this on the ordinary arm.
    decision = decision.model_copy(
        update={
            "work_order": decision.work_order.model_copy(update={"repair_scope": REPAIR_SCOPE}),
            "session_read_boundary": ("./source-target",),
            "agent_input": _repair_input(tmp_path, claim.job_id),
        }
    )
    assert decision.is_repair, "this case must drive the repair arm, or it measures the other one"
    engine = _Engine([])
    launched = []
    prepared_sandboxes = []
    monkeypatch_target = runner_jobs.repair_staging_mod
    original_prepare = monkeypatch_target.prepare
    monkeypatch_target.prepare = lambda *a, **k: prepared_sandboxes.append(k) or original_prepare(*a, **k)

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        lambda command, **kwargs: launched.append(command) or _FakeProcess(),
        run=engine,
        grace_seconds=1,
        poll_seconds=1,
        mirror_stop=False,
    )

    monkeypatch_target.prepare = original_prepare
    assert launched == [], "a repair session was launched with a boundary this runner cannot apply"
    assert prepared_sandboxes == [], (
        "the refusal came after the repair sandbox was prepared, so it does not guard that arm"
    )
    job = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert job.futile_attempts == 1, "the repair arm routed around the retry bound"
    issues = [row for row in engine.commands if len(row) > 2 and row[2] == "workflow-terminal-issue"]
    assert issues and "engine_defect" in " ".join(issues[0]), (
        "a handout this runner cannot apply was reported as a host-capability fault"
    )


def test_a_handout_the_launch_builders_refuse_spends_the_retry_bound(spool_root, tmp_path):
    """What the builders refuse is the handout's own content, which the next attempt re-derives the same.

    Left unclassified it settles as "may settle next time" and the dispatcher hands the same broken
    handout out again, each attempt paying for a session that never starts.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    store, claim, decision = _real_claimed_check(runner, tmp_path)
    # A non-blank agent input that is not JSON. `PreparedJobDecision` already refuses an empty profile,
    # input or schema, so this is the one refusal of `build_job_input` reachable through a constructed
    # decision — and the engine composes that input from the same job row for the next attempt.
    decision = decision.model_copy(update={"agent_input": "not json at all"})
    engine = _Engine([])
    launched = []

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        lambda command, **kwargs: launched.append(command) or _FakeProcess(),
        run=engine,
        grace_seconds=1,
        poll_seconds=1,
        mirror_stop=False,
    )

    assert launched == [], "a session was launched from a handout its own builders refused"
    job = next(row for row in store.ledger(RUN_ID).jobs if row.job_id == claim.job_id)
    assert job.status == "failed"
    assert job.futile_attempts == 1, "a handout broken the same way every time is handed out without end"


def test_an_attended_run_hands_the_job_to_its_caller_and_an_unattended_one_spawns(tmp_path):
    """An attended run exists so the operator can influence the work while it is still ahead.

    Handing the job to a spawned session puts it outside the conversation the operator is in: they see a
    log and can only stop. So attended returns the decision — with its whole assignment inline and the
    claim still held by this driver, so the caller settles what it was handed. The same driver keeps
    spawning for an unattended run, whose operator is a registered policy.
    """

    def one_run(mode, launched):
        runner = _runner()
        scan_run_dir = tmp_path / mode / "dast" / "runtime" / "runs" / RUN_ID
        scan_run_dir.mkdir(parents=True)
        engine = _Engine([_agent_decision(), {"kind": "DONE", "complete": True}])
        return runner._execute_workflow_run(
            runs_root=str(scan_run_dir.parent),
            project_root=str(tmp_path / mode),
            run_id=RUN_ID,
            request={"run_id": RUN_ID, "target": TARGET},
            scan_cli="/opt/scan-cli/claude",
            scan_run_dir=str(scan_run_dir),
            spool_dir=str(scan_run_dir),
            grace_seconds=0,
            poll_seconds=0,
            popen=lambda *_a, **_k: launched.append("spawned") or _FakeProcess(),
            driver_lease=runner.driver_authority_mod.acquire(str(tmp_path / mode), RUN_ID),
            run=engine,
            mode=mode,
        )

    attended_launched = []
    decision = one_run("attended", attended_launched)

    assert attended_launched == [], "an attended run spawned a session, so the work left the operator's session"
    assert decision["kind"] == "RUN_AGENT"
    assert decision.get("agent_input"), "the caller was handed a job without its assignment"
    assert decision.get("claim_token"), "the caller cannot settle a job it holds no claim for"

    unattended_launched = []
    one_run("unattended", unattended_launched)

    assert unattended_launched, "an unattended run stopped spawning its own sessions"


def test_an_install_that_never_finishes_does_not_strand_the_dispatch_loop(spool_root, tmp_path):
    """The install asks apt to wait for the package-manager lock indefinitely, so the hang backstop is the
    only thing between a held dpkg lock and a driver that never reaches `workflow-next` again. The run must
    carry on and hand the job back rather than stopping with its remaining phases undone.
    """
    runner = _runner()
    _complete_the_run(tmp_path)
    run_dir = Path(tmp_path) / "dast" / "runtime" / "runs" / RUN_ID
    (run_dir / "work" / "results").mkdir(parents=True, exist_ok=True)
    (run_dir / "work" / "results" / "floor-1.json").write_text(
        json.dumps({"outcome": "failed", "host_packages": ["jq"]}), encoding="utf-8"
    )
    engine = _Engine(
        [
            {
                "kind": "RUN_AGENT",
                "job_id": "floor-1",
                "phase": "6",
                "attempt": 1,
                "claim_token": "claim-1",
                "work_order": {"purpose": "check"},
            },
            {"kind": "DONE", "complete": True},
        ],
        job_status={"floor-1": "failed"},
    )

    def engine_run(command, **kwargs):
        if command[0] == "sudo":
            raise subprocess.TimeoutExpired(command, kwargs.get("timeout", 0))
        return engine(command, **kwargs)

    status, _ = _drive(runner, spool_root, tmp_path, engine, engine_run=engine_run)

    assert status == 0, "a package fetch that never finished ended the run"


def test_a_handout_continuing_a_session_resumes_it_instead_of_opening_another(spool_root, tmp_path):
    """The decision this test protects is the runner's, not the builders': the engine says which attempt's
    session carries this job's work, and the runner has to address THAT session. Opening a fresh one
    instead is silent — the job still runs, and pays again for everything the session already holds, which
    is the cost the continuation exists to remove.
    """
    runner = _runner()
    _arm_the_run(tmp_path)
    launched = {}

    def popen(command, **_kwargs):
        launched["argv"] = list(command)
        process = _FakeProcess(
            output=terminal_event(
                {
                    "run_id": RUN_ID,
                    "job_id": "skill-audit-1",
                    "attempt": 2,
                    "outcome": "failed",
                    "detail": "rehearsed",
                    "payload": None,
                }
            )
        )
        launched["process"] = process
        return process

    decision = PreparedJobDecision.model_validate(
        {
            "run_id": RUN_ID,
            "job_id": "skill-audit-1",
            "attempt": 2,
            "session_attempt": 1,
            "claim_token": "token",
            "phase": "9",
            "agent_contract": "skill-audit",
            "agent_profile": "dast-skill-auditor",
            "agent_input": json.dumps({"schema_version": 1, "prepared_context": {"proposed_path": "x.md"}}),
            "result_schema": {"type": "object"},
            "session_read_boundary": [],
            "work_order": {"objective": "Audit x.md", "required": False, "env_rules": "read-only"},
        },
        context={"expected_run_id": RUN_ID},
    )

    _drive_job_session(
        runner,
        spool_root,
        tmp_path,
        decision,
        popen,
    )

    argv = launched["argv"]
    assert "--resume" in argv and "--session-id" not in argv
    assert argv[argv.index("--resume") + 1] == scan_launch.job_session_id(RUN_ID, "skill-audit-1", 1)
    assert any("answer again" in message for message in launched["process"].instructions), (
        "the session was not told what it is being asked"
    )
