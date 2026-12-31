"""What `dast job` answers, and what it refuses to answer.

A shared methodology (`endpoint-discovery`, `session-auth`) arrives at a check as a file the runtime
READS, so the argument substitution performed on a check's body never reaches it. It cannot be handed
the job's work dir or target, and it may not go looking for them in the repository or a session file —
so it asks the engine. Each case below is one claim that seam makes, and each fails on its own defect:
the path is the one `$work_dir` substitutes to, the target is the JOB's rather than the run's, and a
question the engine cannot answer is refused instead of guessed.

The refusals are the load-bearing half. A guessed answer would hand the methodology a directory
belonging to nothing; it would write there, its consumers would read their own and find it empty, and
their silence would read as the product having no such route — which is the failure the whole seam
exists to remove.
"""

import json
import os
import shlex
import sqlite3
import subprocess
import time
from argparse import Namespace
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from dastlib import kernel, org_config, run_folder
from dastlib.cli import registry as cli_registry_mod
from dastlib.domain.workflow_models import AgentContractName, JobStatus, WorkflowJob
from dastlib.org_config import RelayTransport
from dastlib.workflow import facts

from tests.conftest import write_sealed_launch

API_SPEC = """\
name: api
description: Synthetic API target whose host carries a port and a path.
component_type: spa-frontend
product_family: api
environments:
  default_tier: prod
  prod: {rules: controlled-write, addresses: {api: "https://api.example.test:8443/path"}}
auth:
  methods:
    - {id: login, type: bearer, token_url: "https://api.example.test/token", note: "account required"}
  accounts:
    - {ref: api-user, role: "standard user"}
schema_urls: {}
assets:
  - id: api
    required_checks:
      - {id: chosen-row, skill: idor, scope: "object access across users"}
"""


def test_job_cli_reads_persisted_plan_target_and_auth_descriptors(isolated_dast):
    """A methodology asks `dast job` for the running job's target, host, work dir and auth descriptors.

    The run is armed from the spec above and the job claims the plan row `plan-build` made of its one
    required check, so every answer comes from what the run persisted rather than from the spec again.
    """
    from dastlib.secret_scrub import ProjectRedactor
    from dastlib.workflow.store import WorkflowStore

    run_id = "2026-08-20_prod_deep_api"
    isolated_dast.run("init")
    isolated_dast.add_target("api", API_SPEC)
    run = isolated_dast.arm(run_id, "api", env_rules="controlled-write")
    store = WorkflowStore(str(isolated_dast.history_dir / "runs"), redactor=ProjectRedactor((), ()))
    store.add_job(run_id, WorkflowJob(
        job_id="grouped-job", purpose="check", objective="object access", scope=["grouping-key"],
        plan_rows=["chosen-row"], agent_contract="check", agent_execution_version=1, env_rules="controlled-write",
    ))
    store.claim(run_id, "probe-session", job_id="grouped-job")
    for selector, expected in (
        ("target_url", "https://api.example.test:8443/path"),
        ("target_host", "api.example.test"),
        ("work_dir", str(run / "artifacts/check-work/grouped-job")),
        ("env_rules", "controlled-write"),
        ("scope_hosts", "api.example.test"),
        ("resources", ""),
        ("auth_methods", "login\tbearer\thttps://api.example.test/token\t\taccount required"),
    ):
        result = isolated_dast.run("job", selector, "--run", run_id)
        assert result.stdout.strip() == expected


@pytest.mark.parametrize(("mode", "policy", "allowed"), [
    ("attended", {}, True), ("unattended", {"sqlmap": {"allow": True}}, True),
    ("unattended", {"sqlmap": {"allow": False}}, False), ("unattended", {}, False),
])
def test_an_unattended_run_uses_sqlmap_only_where_its_registered_policy_allows_it(tmp_path, mode, policy, allowed):
    runs_dir = tmp_path / "runs"
    write_sealed_launch(runs_dir, "run-1", mode=mode)
    kernel.jdump(run_folder.integration_context_file(str(runs_dir), "run-1"),
                 {"contract_version": "2.0", "autonomous_policy": policy})

    assert facts.sqlmap_allowed(str(runs_dir), "run-1") is allowed


def _runtime(tmp_path):
    return SimpleNamespace(layout=SimpleNamespace(
        runs_dir=str(tmp_path / "runs"),
        history_dir=str(tmp_path / "history"),
        project_root=str(tmp_path),
    ))


def _store(jobs):
    class _Store:
        @staticmethod
        def ledger(run_id):
            assert run_id == "run-1"
            return SimpleNamespace(jobs=jobs)
    return _Store()


def _job(job_id="row-floor-EXEC", status=JobStatus.RUNNING, scope=("https://target.example/api",)):
    """A running job uses the persisted lifecycle status, not the display label for a claim."""
    return WorkflowJob(job_id=job_id, status=status, scope=list(scope))


def test_work_dir_is_the_path_the_runtime_substitutes_for_that_job(monkeypatch, tmp_path, capsys):
    """The answer has to be the SAME path, or the writer and the reader disagree in silence."""
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store([_job()]))
    runtime = _runtime(tmp_path)

    assert cli_registry_mod._run_job(
        Namespace(what="work_dir", run="run-1", job=""), runtime) is None

    printed = capsys.readouterr().out.strip()
    assert printed == run_folder.check_work_dir(runtime.layout.runs_dir, "run-1", "row-floor-EXEC")


def test_the_target_answered_is_the_jobs_own_asset_in_both_shapes(monkeypatch, tmp_path, capsys):
    """A run holds many assets and a check job runs against one, so the job's scope is the source.

    Both shapes come from the engine's own `target_shapes`, the same helper that builds the
    `$target_url`/`$target_host` a check body receives — so a target carrying a path cannot mean one
    thing to the check and another to the methodology it resolves.
    """
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store([_job()]))
    runtime = _runtime(tmp_path)

    assert cli_registry_mod._run_job(
        Namespace(what="target_url", run="run-1", job=""), runtime) is None
    assert capsys.readouterr().out.strip() == "https://target.example/api"

    assert cli_registry_mod._run_job(
        Namespace(what="target_host", run="run-1", job=""), runtime) is None
    assert capsys.readouterr().out.strip() == "target.example"


def test_the_job_in_flight_is_found_without_being_named(monkeypatch, tmp_path, capsys):
    """Nothing passes the job in, so the engine picks the one whose work has started."""
    jobs = [_job("done-earlier", status=JobStatus.COMPLETED), _job("in-flight", status=JobStatus.RUNNING),
            _job("queued-later", status=JobStatus.PENDING)]
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store(jobs))

    assert cli_registry_mod._run_job(
        Namespace(what="work_dir", run="run-1", job=""), _runtime(tmp_path)) is None
    assert capsys.readouterr().out.strip().endswith("/in-flight")


def test_a_job_waiting_for_its_script_still_answers_that_script(monkeypatch, tmp_path, capsys):
    """The host runs a script a session handed over while the session waits, and the script asks for its job."""
    jobs = [_job("waiting", status=JobStatus.WAITING), _job("queued-later", status=JobStatus.PENDING)]
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store(jobs))

    assert cli_registry_mod._run_job(
        Namespace(what="work_dir", run="run-1", job=""), _runtime(tmp_path)) is None
    assert capsys.readouterr().out.strip().endswith("/waiting")


def test_no_job_in_flight_is_refused_rather_than_picked(monkeypatch, tmp_path, capsys):
    """With nothing in flight there is no right answer, and a wrong one is silent downstream."""
    jobs = [_job("a", status=JobStatus.PENDING), _job("b", status=JobStatus.COMPLETED)]
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store(jobs))

    assert cli_registry_mod._run_job(
        Namespace(what="work_dir", run="run-1", job=""), _runtime(tmp_path)) == 4
    assert "0 investigating job(s) in flight" in capsys.readouterr().err


def test_two_jobs_in_flight_are_refused_rather_than_ordered(monkeypatch, tmp_path, capsys):
    """Checks run one at a time; more than one in flight means the question has no single answer."""
    jobs = [_job("first", status=JobStatus.RUNNING), _job("second", status=JobStatus.RUNNING)]
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store(jobs))

    assert cli_registry_mod._run_job(
        Namespace(what="work_dir", run="run-1", job=""), _runtime(tmp_path)) == 4
    assert "2 investigating job(s) in flight" in capsys.readouterr().err


def test_work_that_reaches_no_target_does_not_make_the_asking_job_ambiguous(monkeypatch, tmp_path, capsys):
    """Only an investigating session asks this: a methodology resolving the target it is testing. The
    run holds one of those at a time whatever the session capacity is, while reports, repairs and the
    growth of the checks run beside it and read nothing from here. Counting those would mean a report landing
    mid-check takes the check's own target away from it."""
    jobs = [
        _job("in-flight", status=JobStatus.RUNNING),
        WorkflowJob(job_id="queue-report-1", status=JobStatus.RUNNING,
                    agent_contract=AgentContractName.REPORT),
        WorkflowJob(job_id="skill-audit-1", status=JobStatus.RUNNING,
                    agent_contract=AgentContractName.SKILL_AUDIT),
    ]
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store(jobs))

    assert cli_registry_mod._run_job(
        Namespace(what="work_dir", run="run-1", job=""), _runtime(tmp_path)) is None
    assert capsys.readouterr().out.strip().endswith("/in-flight")


def test_a_job_the_ledger_does_not_carry_is_refused_for_the_path_too(monkeypatch, tmp_path, capsys):
    """Building a path needs only strings, so this one would otherwise print a plausible directory.

    That is the shape the seam exists to prevent: an answer that looks right and belongs to nothing.
    """
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store([_job()]))

    assert cli_registry_mod._run_job(
        Namespace(what="work_dir", run="run-1", job="never-existed"), _runtime(tmp_path)) == 4
    assert "no job" in capsys.readouterr().err


def test_an_asset_that_is_not_an_address_has_no_target_to_answer(monkeypatch, tmp_path, capsys):
    """A drained backlog lead carries prose as its scope; parsed loosely it became a hostname once."""
    jobs = [_job(scope=("ownership comparison across toy readers and bookmarks",))]
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store(jobs))

    assert cli_registry_mod._run_job(
        Namespace(what="target_host", run="run-1", job=""), _runtime(tmp_path)) == 4
    assert "plan row's target" in capsys.readouterr().err


def test_a_run_wide_value_is_answered_for_any_job_and_none_is_an_answer(monkeypatch, tmp_path, capsys):
    """The run's exclusions and accounts are the same for every job, so a job naming several assets is
    answered too; a run that excludes nothing answers with nothing, which a methodology reads as "none"."""
    jobs = [_job(scope=("https://a.example", "https://b.example"))]
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store(jobs))
    runtime = _runtime(tmp_path)
    (tmp_path / "runs" / "run-1").mkdir(parents=True)

    assert cli_registry_mod._run_job(Namespace(what="excluded_hosts", run="run-1", job=""), runtime) is None
    assert capsys.readouterr().out.strip() == ""

    kernel.jdump(run_folder.workflow_launch_spec_file(runtime.layout.runs_dir, "run-1"),
                 {"name": "t", "exclude": ["*.example.org", "help.example.net"]})
    assert cli_registry_mod._run_job(Namespace(what="excluded_hosts", run="run-1", job=""), runtime) is None
    assert capsys.readouterr().out.split() == ["*.example.org", "help.example.net"]


def test_a_job_about_to_propose_a_check_can_list_the_ones_it_may_name(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store([_job()]))
    runtime = _runtime(tmp_path)
    (tmp_path / "runs" / "run-1").mkdir(parents=True)
    checks = Path(runtime.layout.project_root) / ".claude/commands/checks"
    checks.mkdir(parents=True)
    (checks / "idor.md").write_text(
        "---\nname: idor\ndescription: |-\n  Read what belongs\n  to another account\n---\nbody\n")
    (checks / "README.md").write_text("not a check\n")

    assert cli_registry_mod._run_job(Namespace(what="checks", run="run-1", job=""), runtime) is None
    assert capsys.readouterr().out.splitlines() == ["idor\tRead what belongs to another account"]


def test_a_run_that_resolved_no_auth_method_is_refused_rather_than_answered_empty(monkeypatch, tmp_path, capsys):
    """`session-auth` stops on this refusal: an empty answer would send its authenticated half in anonymously,
    and a 401 there would then read as a control that holds."""
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime, writes=False: _store([_job()]))
    (tmp_path / "runs" / "run-1").mkdir(parents=True)

    assert cli_registry_mod._run_job(Namespace(what="auth_methods", run="run-1", job=""), _runtime(tmp_path)) == 4
    assert "has no auth_methods" in capsys.readouterr().err


def test_no_armed_run_is_refused_with_the_reason(monkeypatch, tmp_path, capsys):
    """Outside a run there is no job at all — a check skill invoked by hand has no work dir."""
    monkeypatch.setattr(cli_registry_mod.current_run_mod, "read_for_session", lambda history_dir: None)

    assert cli_registry_mod._run_job(
        Namespace(what="work_dir", run="", job=""), _runtime(tmp_path)) == 4
    assert "no run is armed" in capsys.readouterr().err


@pytest.mark.parametrize("status", ["running", "completed"])
@pytest.mark.parametrize("clock_offset", [0, 73, -73])
def test_ntlm_read_includes_late_capture_without_exporting_hashes(monkeypatch, tmp_path, capsys, status, clock_offset):
    from dastlib import oob

    job = WorkflowJob(job_id="job-1", status=status, claimed_at="2026-09-01T10:00:00Z",
                      updated_at="2026-09-01T11:00:00Z")
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime: _store([job]))
    monkeypatch.setattr(kernel, "now_iso", lambda: "2026-09-02T12:00:00Z")
    monkeypatch.setattr(org_config, "load_org_config", lambda root: {})
    transport = RelayTransport(host="relay.invalid", user="svc", key="/dev/null", root=str(tmp_path),
                               ntlm_logs=str(tmp_path / "logs"))
    monkeypatch.setattr(org_config, "stage_transport", lambda *args: transport)
    with sqlite3.connect(tmp_path / "Responder.db") as db:
        db.execute("CREATE TABLE responder(timestamp TEXT,module TEXT,type TEXT,client TEXT,user TEXT,hash TEXT)")
        observations = [
            ("2026-09-01 09:00:00", "before-claim"),
            ("2026-09-02 11:59:50", "late-callback"),
            ("2026-09-02 13:00:00", "after-observation"),
        ]
        db.executemany("INSERT INTO responder VALUES (?, 'SMB', 'NTLMv2-SSP', ?, 'account', 'secret-hash')",
                       [((datetime.fromisoformat(at) + timedelta(seconds=clock_offset)).isoformat(sep=" "), peer)
                        for at, peer in observations])

    def relay(argv, what):
        if argv[-1] == "date -u +%s.%N":
            return str(time.time() + clock_offset)
        return subprocess.check_output(shlex.split(argv[-1]), text=True)

    monkeypatch.setattr(oob, "_run_transport", relay)

    result = cli_registry_mod._run_oob_capture(
        Namespace(run_id="run-1", job="job-1", action="hashes"), _runtime(tmp_path))

    assert result is None
    printed = capsys.readouterr().out
    assert "late-callback" in printed
    assert "before-claim" not in printed
    assert "after-observation" not in printed
    assert "secret-hash" not in printed


def test_a_connection_the_raw_listener_recorded_reaches_the_job(monkeypatch, tmp_path, capsys):
    """No row here reads as "the target never called back"."""
    from dastlib import oob

    job = WorkflowJob(job_id="job-1", status="running", claimed_at="2026-09-01T10:00:00Z",
                      updated_at="2026-09-01T11:00:00Z")
    monkeypatch.setattr(cli_registry_mod, "_workflow_store", lambda runtime: _store([job]))
    monkeypatch.setattr(org_config, "load_org_config", lambda root: {})
    monkeypatch.setattr(kernel, "now_iso", lambda: "2026-09-02T12:00:00Z")
    transport = RelayTransport(host="relay.invalid", user="svc", key="/dev/null", root=str(tmp_path),
                               listener_unit="raw listener.service")
    monkeypatch.setattr(org_config, "stage_transport", lambda *args: transport)
    # Answers only for the unit it is asked about, as the relay's journal does.
    journal = tmp_path / "journalctl"
    journal.write_text('#!/bin/sh\n[ "$2" = "raw listener.service" ] && cat "$0.rows"\n')
    journal.chmod(0o755)
    (tmp_path / "journalctl.rows").write_text(json.dumps({
        "MESSAGE": "N accepting connection from AF=2 198.51.100.7:40000 on AF=2 192.0.2.1:4444"}))
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(oob, "_run_transport",
                        lambda argv, what: subprocess.check_output(shlex.split(argv[-1]), text=True))

    result = cli_registry_mod._run_oob_capture(
        Namespace(run_id="run-1", job="job-1", action="connections"), _runtime(tmp_path))

    assert result is None
    assert json.loads(capsys.readouterr().out)["peer"] == "198.51.100.7"
