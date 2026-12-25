import os
import shutil
import subprocess

import pytest
from dastlib import model_acceptance
from dastlib.claude_backend import prepare_connection
from dastlib.domain.claude_models import ClaudeSettings
from dastlib.run import repair, session_sandbox
from dastlib.secret_scrub import ProjectRedactor

BWRAP = shutil.which("bwrap")


@pytest.mark.skipif(BWRAP is None, reason="requires the real Linux repair namespace")
def test_repair_can_persist_selected_backend_state_without_modifying_run_evidence(tmp_path, model_url):
    project = tmp_path / "project"
    runs = project / "runs"
    run = runs / "test-run"
    (run / "work").mkdir(parents=True)
    evidence = run / "evidence.txt"
    evidence.write_text("original evidence")
    org = {"claude": {"backends": {"default": {
        "base_url": model_url, "model": "configured-model",
    }}}}
    # A compatible backend serves sessions only once it has passed acceptance.
    model_acceptance.write_record(tmp_path / "history", model_acceptance.AcceptanceRecord(
        identity=model_acceptance.BackendIdentity.of(ClaudeSettings.model_validate(org["claude"]).backends["default"]),
        probes=[model_acceptance.ProbeOutcome(probe=probe, passed=True) for probe in model_acceptance.ProbeName],
    ))
    with prepare_connection(org, state_directory=tmp_path / "model-state", inherited=os.environ,
                            redactor=ProjectRedactor((), ()),
                            acceptance_directory=tmp_path / "history") as connection:
        sandbox = repair.prepare(
            ["/usr/bin/python3", "-c", (
                "import json, os, pathlib, sys\n"
                "settings = json.loads(pathlib.Path(sys.argv[2]).read_text())\n"
                "assert settings['env']['ANTHROPIC_MODEL'] == 'configured-model'\n"
                "pathlib.Path(os.environ['CLAUDE_CONFIG_DIR'], 'session.json').write_text('{}')\n"
                "try: pathlib.Path('runs/test-run/evidence.txt').write_text('changed')\n"
                "except OSError: pass\n"
                "else: raise AssertionError('repair modified authoritative evidence')\n"
            ), *connection.arguments],
            project_root=str(project), runs_dir=str(runs), run_id="test-run", job_id="repair-report",
            session_attempt=1, writable_paths=(str(connection.config_directory),),
        )
        completed = subprocess.run(sandbox.command, env=connection.environment, capture_output=True,
                                   text=True, timeout=30, check=False)
        assert completed.returncode == 0, completed.stderr
        assert (connection.config_directory / "session.json").read_text() == "{}"
        assert evidence.read_text() == "original evidence"
    assert not list((tmp_path / "model-state").rglob("connection-*.json"))


@pytest.mark.skipif(BWRAP is None, reason="the read boundary is a Linux bubblewrap mount namespace")
def test_a_confined_session_cannot_read_a_masked_tree_by_any_means_and_still_writes_its_run(tmp_path):
    """The boundary has to hold against every way a session can read a file, because the session chooses the
    tool: a permission rule that stops `Read` and `cat` is walked straight past by `python3 -c open(...)`.
    So this runs real commands inside the real boundary. It also asserts the other half — evidence, artifacts
    and verdicts are written throughout the run tree, so a boundary that made the tree read-only would stop
    every job instead of stopping one kind of reading.
    """
    hidden = tmp_path / "source-target" / "product"
    hidden.mkdir(parents=True)
    (hidden / "handler.py").write_text("SECRET_SINK = 1\n", encoding="utf-8")
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    sandbox = session_sandbox.build(
        ["/bin/sh", "-c", (
            "cat source-target/product/handler.py 2>&1 | head -1;"
            "python3 -c \"print(open('source-target/product/handler.py').read())\" 2>&1 | tail -1;"
            "find source-target -name '*.py' | wc -l;"
            "cat source-target/READ-BOUNDARY.txt | head -1;"
            "echo evidence > run/probe.txt && cat run/probe.txt"
        )],
        session_sandbox.SessionBoundary(str(tmp_path), str(run_dir), (str(tmp_path / "source-target"),)),
        # The fixture tree lives under /tmp, which the boundary replaces with a fresh tmpfs, so it is bound
        # back explicitly. That also pins the ordering the boundary depends on: a mask is applied after every
        # bind, so a later, wider bind cannot re-expose it.
        writable_paths=(str(tmp_path),),
    )
    completed = subprocess.run(sandbox.command, capture_output=True, text=True, timeout=60, check=False)

    assert "SECRET_SINK" not in completed.stdout, completed.stdout
    assert "No such file" in completed.stdout
    assert "FileNotFoundError" in completed.stdout
    # No file survives the mask, and the note names the reason so a session does not read the empty
    # directory as source that needs fetching.
    assert "\n0\n" in completed.stdout
    assert "does not read what was here" in completed.stdout
    assert completed.stdout.strip().endswith("evidence")
    # The host's own copy is untouched: the mask hides a path for one session, it does not move anything.
    assert (hidden / "handler.py").read_text(encoding="utf-8") == "SECRET_SINK = 1\n"


@pytest.mark.skipif(BWRAP is None, reason="the read boundary is a Linux bubblewrap mount namespace")
def test_a_declared_boundary_holds_before_the_directory_it_hides_exists(tmp_path):
    """The path a scenario declares is masked whether or not the host has populated it yet. Dropping an
    absent path instead is the one failure worse than a refused job: the session launches, the log names an
    empty list, and target source stays readable wherever it actually is.
    """
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    absent = tmp_path / "source-target"

    sandbox = session_sandbox.build(
        ["/bin/sh", "-c", "ls source-target; cat source-target/READ-BOUNDARY.txt | head -1"],
        session_sandbox.SessionBoundary(str(tmp_path), str(run_dir), (str(absent),)), writable_paths=(str(tmp_path),),
    )
    assert sandbox.masked_paths == (str(absent),)
    completed = subprocess.run(sandbox.command, capture_output=True, text=True, timeout=60, check=False)
    # The note is the only thing in it: nothing of the host's content is reachable.
    assert completed.stdout.splitlines()[0] == "READ-BOUNDARY.txt", completed.stdout
    assert "does not read what was here" in completed.stdout
    # The mount point is created rather than the mask being dropped, and it is empty on the host too.
    assert absent.is_dir() and list(absent.iterdir()) == []


def test_a_job_session_is_not_killed_with_the_runner_that_started_it(tmp_path):
    """`KillMode=process` and A92: a scan session outlives a release restart, and hours of work with it.
    Only the late-phase repair session, which is short and authors into staging, dies with its parent.

    `--new-session` travels with `--die-with-parent` and only with it, which is measured rather than argued:
    it puts the confined process in its own session, so `os.killpg` on the launched pid — the runner's stop
    escalation — no longer reaches it. Paired the other way round, a stop kills the wrapper and leaves the
    agent probing the target.
    """
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    job = session_sandbox.build(
        ["/bin/true"], session_sandbox.SessionBoundary(str(tmp_path), str(run_dir)), bwrap=BWRAP or "/bin/true")
    assert "--die-with-parent" not in job.command
    assert "--new-session" not in job.command, (
        "a job session in its own session leaves the group the stop escalation signals")

    confined_repair = session_sandbox.build(
        ["/bin/true"], session_sandbox.SessionBoundary(str(tmp_path), str(run_dir)), die_with_parent=True,
        bwrap=BWRAP or "/bin/true")
    assert "--die-with-parent" in confined_repair.command
    assert "--new-session" in confined_repair.command


def test_a_boundary_that_cannot_be_built_refuses_instead_of_launching_unconfined(tmp_path):
    """A boundary that degrades to none is the one outcome worse than a refused job: the job runs and
    nothing says it was unconfined.
    """
    with pytest.raises(session_sandbox.SandboxUnavailable):
        session_sandbox.build(
            ["/bin/true"], session_sandbox.SessionBoundary(str(tmp_path), str(tmp_path)),
            bwrap=str(tmp_path / "absent-bwrap"),
        )
    with pytest.raises(session_sandbox.SandboxUnavailable):
        session_sandbox.build(
            ["/bin/true"], session_sandbox.SessionBoundary(str(tmp_path), str(tmp_path / "absent-run")),
            bwrap=BWRAP or os.devnull,
        )
