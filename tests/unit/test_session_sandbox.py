import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from dastlib import model_acceptance
from dastlib.claude_backend import prepare_connection
from dastlib.domain.claude_models import ClaudeSettings
from dastlib.run import repair_staging, session_processes, session_registry, session_sandbox
from dastlib.run.activity_writer import ActivitySource
from dastlib.secret_scrub import ProjectRedactor

from tests.conftest import needs_session_sandbox
from tests.helpers.waiting import wait_until


@needs_session_sandbox
def test_a_continued_repair_finds_its_own_edit_of_the_report_it_was_given(host_path):
    (host_path / "runs" / "run-1" / "work").mkdir(parents=True)

    def staged():
        sandbox = repair_staging.prepare(
            ["claude"], session_sandbox.SessionBoundary(str(host_path)), runs_dir=str(host_path / "runs"),
            run_id="run-1", job_id="repair-1", session_attempt=1, reports={"one.json": {"payload": "a\x00"}})
        return Path(sandbox.staging_dir, "one.json")

    assert json.loads(staged().read_text(encoding="utf-8")) == {"payload": "a\x00"}
    staged().write_text('{"payload": "a^@"}', encoding="utf-8")
    assert json.loads(staged().read_text(encoding="utf-8")) == {"payload": "a^@"}


@needs_session_sandbox
def test_repair_can_persist_selected_backend_state_without_modifying_run_evidence(host_path, model_url):
    project = host_path / "project"
    runs = project / "runs"
    run = runs / "test-run"
    (run / "work").mkdir(parents=True)
    evidence = run / "evidence.txt"
    evidence.write_text("original evidence")
    org = {"claude": {"backends": {"default": {
        "base_url": model_url, "model": "configured-model",
    }}}}
    # A compatible backend serves sessions only once it has passed acceptance.
    model_acceptance.write_record(host_path / "history", model_acceptance.AcceptanceRecord(
        identity=model_acceptance.BackendIdentity.of(ClaudeSettings.model_validate(org["claude"]).backends["default"]),
        probes=[model_acceptance.ProbeOutcome(probe=probe, passed=True) for probe in model_acceptance.ProbeName],
    ))
    with prepare_connection(org, state_directory=host_path / "model-state", inherited=os.environ,
                            redactor=ProjectRedactor((), ()),
                            acceptance_directory=host_path / "history") as connection:
        sandbox = repair_staging.prepare(
            ["/usr/bin/python3", "-c", (
                "import json, os, pathlib, sys\n"
                "settings = json.loads(pathlib.Path(sys.argv[2]).read_text())\n"
                "assert settings['env']['ANTHROPIC_MODEL'] == 'configured-model'\n"
                "pathlib.Path(os.environ['CLAUDE_CONFIG_DIR'], 'session.json').write_text('{}')\n"
                "try: pathlib.Path('runs/test-run/evidence.txt').write_text('changed')\n"
                "except OSError: pass\n"
                "else: raise AssertionError('repair modified authoritative evidence')\n"
            ), *connection.arguments],
            session_sandbox.SessionBoundary(str(project)),
            runs_dir=str(runs), run_id="test-run", job_id="repair-report",
            session_attempt=1, writable_paths=(str(connection.config_directory),),
        )
        completed = subprocess.run(sandbox.command, env=connection.environment, capture_output=True,
                                   text=True, timeout=30, check=False)
        assert completed.returncode == 0, completed.stderr
        assert (connection.config_directory / "session.json").read_text() == "{}"
        assert evidence.read_text() == "original evidence"
    assert not list((host_path / "model-state").rglob("connection-*.json"))


def _run(command, boundary, **options):
    sandbox = session_sandbox.build(command, boundary, **options)
    return subprocess.run(sandbox.command, capture_output=True, text=True, timeout=30, check=False)


@needs_session_sandbox
def test_a_confined_session_cannot_read_a_masked_tree_by_any_means_and_still_writes_its_run(host_path):
    """The boundary has to hold against every way a session can read a file, because the session chooses the
    tool: a permission rule that stops `Read` and `cat` is walked straight past by `python3 -c open(...)`.
    The other half matters as much: evidence and verdicts are written throughout the run tree, so a boundary
    that made it read-only would stop every job.
    """
    source = host_path / "source-target" / "product" / "handler.py"
    source.parent.mkdir(parents=True)
    source.write_text("SECRET_SINK = 1\n", encoding="utf-8")
    boundary = session_sandbox.SessionBoundary(str(host_path), (str(host_path / "source-target"),))

    for reader in (
        ["cat", str(source)], ["cat", f"/proc/1/root{source}"],
        [sys.executable, "-c", f"print(open({str(source)!r}).read())"], ["find", str(host_path), "-name", "handler.py"],
    ):
        assert "handler.py" not in _run(reader, boundary).stdout
        assert "SECRET_SINK" not in _run(reader, boundary).stdout

    assert _run(["sh", "-c", "echo evidence > probe.txt"], boundary).returncode == 0
    assert (host_path / "probe.txt").read_text(encoding="utf-8") == "evidence\n"
    assert source.read_text(encoding="utf-8") == "SECRET_SINK = 1\n"


@needs_session_sandbox
def test_a_declared_boundary_holds_before_the_directory_it_hides_exists(host_path):
    """Dropping an absent path instead is the one failure worse than a refused job: the session launches, the log
    names an empty list, and target source stays readable once something puts it there."""
    absent = host_path / "source-target"
    boundary = session_sandbox.SessionBoundary(str(host_path), (str(absent),))
    sandbox = session_sandbox.build(["sh", "-c", "read go; cat source-target/late; echo looked"], boundary)
    with subprocess.Popen(sandbox.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True) as session:
        (absent / "late").write_text("fetched later", encoding="utf-8")
        assert session.communicate("go\n", timeout=30)[0] == "looked\n"


@needs_session_sandbox
def test_a_repair_writes_to_its_staging_directory_alone(host_path):
    """Its answer is a candidate the engine has yet to validate, so nothing else may change under it."""
    (host_path / "runs" / "run-1" / "work").mkdir(parents=True)
    sandbox = repair_staging.prepare(
        ["sh", "-c", f'for d in "{host_path}" "{host_path}/runs/run-1/work" ~ "$DAST_REPAIR_STAGING"; do '
                     'touch "$d/authored" && echo "$d"; done'],
        session_sandbox.SessionBoundary(str(host_path)), runs_dir=str(host_path / "runs"), run_id="run-1",
        job_id="repair-1", session_attempt=2)

    completed = subprocess.run(sandbox.command, capture_output=True, text=True, timeout=30, check=False)

    assert completed.stdout.splitlines() == [sandbox.staging_dir]


@needs_session_sandbox
def test_a_read_only_root_covers_what_the_host_mounts_below_it(host_path):
    """A mount keeps its own mode, so making `/` read-only leaves it writable."""
    mounted = f"/run/user/{os.getuid()}"
    if not os.path.ismount(mounted) or not os.access(mounted, os.W_OK):
        pytest.skip(f"this host has no writable {mounted}")
    root = session_sandbox.ReadOnlyRoot((str(host_path),))

    assert _run(["touch", f"{mounted}/authored", f"{host_path}/authored"],
                session_sandbox.SessionBoundary(str(host_path)), read_only_root=root).returncode != 0
    assert (host_path / "authored").exists() and not os.path.exists(f"{mounted}/authored")


@needs_session_sandbox
@pytest.mark.parametrize("command", [
    ["nmap", "-sS", "-Pn", "-p", "9", "127.0.0.1"], ["ssh", "-G", "relay.example"],
], ids=["raw-sockets", "root-owned-configuration"])
def test_a_tool_that_needs_its_file_s_rights_works_in_a_session_as_on_the_host(host_path, command):
    """Where a boundary takes these away, every port scan and every ssh fails, and a check can read the silence as
    a clean target."""
    if shutil.which(command[0]) is None:
        pytest.skip(f"needs {command[0]}")
    on_host = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)

    if on_host.returncode:
        pytest.skip(f"this host's own account cannot do it either: {on_host.stderr.strip()[:200]}")
    assert _run(command, session_sandbox.SessionBoundary(str(host_path))).returncode == 0


@needs_session_sandbox
@pytest.mark.parametrize("ends", ["command", "stop"])
def test_nothing_a_session_detached_outlives_it(host_path, ends):
    """A helper left behind would overlap the next attempt and keep probing the target."""
    beat = host_path / "beat"
    detached = f"setsid --fork sh -c 'while :; do date +%s%N > {beat}; sleep 0.1; done' </dev/null >/dev/null 2>&1"
    sandbox = session_sandbox.build(
        ["sh", "-c", f"trap '' TERM; {detached}; while [ ! -s {beat} ]; do sleep 0.05; done; "
                     + ("true" if ends == "command" else "while :; do sleep 1; done")],
        session_sandbox.SessionBoundary(str(host_path)))
    session = subprocess.Popen(sandbox.command, start_new_session=True, stdin=subprocess.DEVNULL)
    wait_until(beat.exists, "the detached process started")
    if ends == "command":
        assert session.wait(30) == 0
    else:
        assert session_processes.stop_owned_process(session, grace_seconds=1, poll_seconds=0.1) is not None

    def quiet():
        before = beat.read_text(encoding="utf-8")
        time.sleep(0.4)
        return beat.read_text(encoding="utf-8") == before

    wait_until(quiet, "the detached process ended", 3)


@needs_session_sandbox
def test_a_host_operation_that_outlived_its_supervisor_is_found_and_ended(host_path):
    """Its supervisor may be killed at any moment, and the attempt that follows must not meet the old one."""
    sandbox = session_sandbox.build(["sleep", "60"], session_sandbox.SessionBoundary(str(host_path)),
                                    session_id="operation-1")
    supervisor = subprocess.Popen(
        [sys.executable, "-c", "import subprocess, sys, time\n"
                               "print(subprocess.Popen(sys.argv[1:], start_new_session=True).pid, flush=True)\n"
                               "time.sleep(60)", *sandbox.command], stdout=subprocess.PIPE, text=True)
    operation = int(supervisor.stdout.readline())
    supervisor.send_signal(signal.SIGKILL)
    supervisor.wait()
    (host_path / "run-1").mkdir()
    session_registry.register(str(host_path), "run-1", session_id="operation-1", facts=session_registry.SessionUpdate(
        job_id="floor-1", attempt=1, agent_type=ActivitySource.HOST_OPERATION.value, process_id=operation,
        process_state=session_registry.ProcessState.RUNNING))

    live = session_processes.live_sessions_for_run(str(host_path), "run-1")
    assert [row.process_id for row in live] == [operation]
    session_processes.stop_sessions(live, grace_seconds=1, poll_seconds=0.1)

    assert session_processes.live_sessions_for_run(str(host_path), "run-1") == ()


@pytest.mark.parametrize("launcher", [None, "exec_unconfined"], ids=["absent", "does-not-confine"])
def test_a_boundary_that_cannot_be_drawn_refuses_instead_of_launching_unconfined(host_path, monkeypatch, launcher):
    """A boundary that degrades to none is the one outcome worse than a refused job: the job runs and nothing says
    it was unconfined. Inside a container the launcher does exactly that."""
    tools = host_path / "bin"
    tools.mkdir()
    if launcher:
        # Runs what follows its options, as the real one does where it cannot confine.
        (tools / "firejail").write_text(
            '#!/bin/sh\nwhile [ "${1#--}" != "$1" ]; do shift; done; PATH=/usr/bin:/bin exec "$@"\n', encoding="utf-8")
        (tools / "firejail").chmod(0o755)
    monkeypatch.setenv("PATH", str(tools))

    with pytest.raises(session_sandbox.SandboxUnavailable):
        session_sandbox.build(["true"], session_sandbox.SessionBoundary(str(host_path)))


@needs_session_sandbox
def test_a_command_reaches_the_program_as_it_was_given(host_path):
    """An agent's command is data the job chose; a shell between the two would change it or run part of it."""
    given = ["a b", "*", "$HOME", "it's \"quoted\"", "", "--name=x", "line\nbreak"]

    said = _run([sys.executable, "-c", "import json, sys; print(json.dumps(sys.argv[1:]))", *given],
                session_sandbox.SessionBoundary(str(host_path))).stdout

    assert json.loads(said) == given


@needs_session_sandbox
def test_the_longest_accepted_command_runs(host_path):
    assert _run(["true", *["it's" * 160] * 95], session_sandbox.SessionBoundary(str(host_path))).returncode == 0


@pytest.mark.parametrize("arguments", [["x" * 30_000] * 5, ["'" * 30_000]], ids=["long", "long-once-quoted"])
def test_a_command_too_long_for_the_launcher_is_refused_before_it(arguments):
    """The launcher would refuse it with an exit code a job reads as its own command's."""
    with pytest.raises(session_sandbox.SandboxUnavailable, match="bytes long"):
        session_sandbox.build(["true", *arguments], session_sandbox.SessionBoundary("/"))


@needs_session_sandbox
def test_a_session_s_tools_put_their_scratch_where_the_host_s_do(host_path, monkeypatch):
    """A mirrored site in the session's own /tmp is held in memory, and no other process of the run sees it."""
    monkeypatch.setenv("TMPDIR", str(host_path))

    made = _run(["mktemp"], session_sandbox.SessionBoundary(str(host_path))).stdout.strip()

    assert os.path.dirname(made) == str(host_path) and os.path.exists(made)


@needs_session_sandbox
@pytest.mark.parametrize("read_only", [True, False], ids=["read-only-root", "below-tmp"])
def test_a_session_that_cannot_use_the_host_s_scratch_directory_uses_its_own(host_path, tmp_path, monkeypatch,
                                                                              read_only):
    """A tool would otherwise fail on its first temporary file, whichever of the three names it reads."""
    for name in ("TMPDIR", "TMP", "TEMP"):
        monkeypatch.setenv(name, str(host_path if read_only else tmp_path))
    root = session_sandbox.ReadOnlyRoot(()) if read_only else None

    assert _run(["sh", "-c", 'for d in "$TMPDIR" "$TMP" "$TEMP"; do touch "$d/scratch" || exit 1; done'],
                session_sandbox.SessionBoundary(str(host_path)), read_only_root=root).returncode == 0


@needs_session_sandbox
@pytest.mark.parametrize("command", [
    ["ls", "/var/spool/cron"], ["systemd-run", "--user", "--wait", "--quiet", "true"],
    # Without --wait the client asks the manager over its own socket rather than the bus.
    ["systemd-run", "--user", "--quiet", "true"],
], ids=["cron", "service-manager-bus", "service-manager-socket"])
def test_no_host_service_runs_a_command_for_a_session(host_path, command, monkeypatch):
    """Such a command would run outside the boundary, and on after the session ended."""
    monkeypatch.setenv("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    if shutil.which(command[0]) is None or subprocess.run(command, capture_output=True, timeout=30).returncode:
        pytest.skip("this host has no such service for the account")
    assert _run(command, session_sandbox.SessionBoundary(str(host_path))).returncode != 0


def test_a_session_whose_work_lies_in_a_temporary_directory_is_refused(tmp_path):
    """The session has a temporary directory of its own, so it would start in an empty tree and lose its answer."""
    with pytest.raises(session_sandbox.SandboxUnavailable, match="temporary directory"):
        session_sandbox.build(["true"], session_sandbox.SessionBoundary(str(tmp_path)))
