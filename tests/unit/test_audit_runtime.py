import contextlib
import datetime
import io
import json
import os
from argparse import Namespace

import pytest
from dastlib.domain import analysis_models as analysis_models_mod
from dastlib.domain.check_result_models import AUDITED_STATUS_SQL
from dastlib.domain.retest_models import RetestSubject
from dastlib.findings import (
    agent_ingest as agent_ingest_mod,
    audit_runtime as audit_runtime_mod,
    check_publication as check_publication_mod,
    decision_backfill as decision_backfill_mod,
    transcript_reader as transcript_reader_mod,
)
from dastlib.gateway import stream_log as stream_log_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    activity_writer as activity_writer_mod,
    runner_host,
    session_registry as session_registry_mod,
)
from dastlib.run.retest_planning import RecordedFindings
from dastlib.scenarios import registry as scenarios_registry
from dastlib.scenarios.network import assets as assets_mod
from dastlib.workflow import facts as facts_mod, launch_authority as launch_authority_mod

from tests.conftest import result_identity, write_check_plan, write_sealed_launch

#: The creation stamp `_write_run_fixture` writes by default, which the audit reads as the start of the
#: run window.
_FIXTURE_CREATED_AT = "2026-06-30T12:00:00"

#: A product scanned from outside, with a two-stand test tier and a controlled-write production tier —
#: the shape that owes a production verdict and has somewhere to record one. Invented here: no case may
#: name a target this product really scans, so a registry edit cannot rewrite what a gate asserts.
TWO_STAND_SPEC = """\
name: twostand
description: Synthetic two-stand product whose prod tier is controlled-write.
component_type: api-backend
product_family: twostand
environments:
  default_tier: test
  test: {stands: [qa, qa2], rules: full, addresses: {api: "https://{stand}.example.test"}}
  prod: {rules: controlled-write, addresses: {api: "https://live.example.test"}}
schema_urls: {}
assets:
  - id: api
    required_checks:
      - {id: AUTHN, skill: auth, scope: "the login gate"}
"""

#: An estate of discovered hosts: the network scenario, no production tier, nothing to prod-validate on.
ESTATE_SPEC = """\
name: estate
description: Synthetic external estate discovered fresh each run.
component_type: network-perimeter
product_family: estate
environments:
  default_tier: external
  external: {rules: read-only}
scenario_type: network
schema_urls: {}
required_checks: []
network_checks:
  - {skill: network-services}
"""


def _transcript_ts(offset_seconds, created_at=_FIXTURE_CREATED_AT):
    """A transcript timestamp `offset_seconds` into the window of a run created at `created_at`.

    Transcript rows carry UTC with a "Z" while the engine writes a run's own stamps as naive local
    time, so this anchors on the same local-to-UTC conversion the engine applies and the window maths
    holds wherever the suite runs.
    """
    window_start = datetime.datetime.fromisoformat(created_at).astimezone().timestamp()
    return datetime.datetime.fromtimestamp(window_start + offset_seconds, tz=datetime.UTC).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


#: The synthetic specs this file's runs are armed against, by the name a fixture names them with.
_SPECS = {"twostand": TWO_STAND_SPEC, "estate": ESTATE_SPEC}

#: The two hosts `TWO_STAND_SPEC` declares, spelled so a case can name one without asking the resolver
#: the code under test asks.
_TWO_STAND_QA_HOST = "https://qa.example.test"
_TWO_STAND_PROD_HOST = "https://live.example.test"


def registered_target(isolated_dast, name):
    """Make `name` a target this workspace's engine loads, from the synthetic spec declared above."""
    if name in _SPECS:
        isolated_dast.add_target(name, _SPECS[name])


def _write_run_fixture(
    isolated_dast,
    run_id,
    *,
    target_name="twostand",
    created_at=_FIXTURE_CREATED_AT,
    check_results=None,
    activity_rows=None,
    transcript_rows=None,
    cve_sweep_evidenced=False,
    plan_floor=(),
):
    registered_target(isolated_dast, target_name)
    run_dir = isolated_dast.history_dir / "runs" / run_id
    snapshot_dir = run_dir / "snapshot"
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    (snapshot_dir / "baseline.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "run_date": "2026-06-30",
                "stand": "qa",
                "run_type": "deep",
                "type_basis": "override",
                "connection": "direct",
                "created_at": created_at,
                "source_heads": {},
                "target": target_name,
                "note": "",
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "check_results.json").write_text(json.dumps(check_results or []), encoding="utf-8")
    # The plan `plan-build` materialised: the floor a run is held to is its plan's, and a run that never
    # built one owes a floor nobody knows. `plan_floor=None` leaves the run without a built plan.
    if plan_floor is not None:
        (run_dir / "plan").mkdir(parents=True, exist_ok=True)
        (run_dir / "plan" / "check-plan.json").write_text(json.dumps({
            "built_at": "2026-06-30T00:00:00Z",
            "floor": [{"id": check_id, "skill": "auth"} for check_id in plan_floor]}), encoding="utf-8")
    if activity_rows is not None:
        (run_dir / "activity.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in activity_rows),
            encoding="utf-8",
        )
    if cve_sweep_evidenced:
        # The audit holds a run WITH a target to an evidenced CVE sweep. A fixture that asserts a
        # PASS has to satisfy that gate for the same reason a real run does; the shape is the
        # discovery artifact's own (`version_fingerprints` + `cves_checked`), not a flag the audit invents.
        artifacts_dir = run_dir / "artifacts"
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        (artifacts_dir / "discovery.json").write_text(
            json.dumps(
                {
                    "version_fingerprints": {"fixture-component": "1.2.3"},
                    "cves_checked": [{"id": "CVE-2026-0001", "status": "not-affected", "reason": "patched in 1.2.3"}],
                }
            ),
            encoding="utf-8",
        )
    if transcript_rows is not None:
        transcript_path = isolated_dast.root / f"{run_id}-transcript.jsonl"
        transcript_path.write_text(
            "".join(json.dumps(row) + "\n" for row in transcript_rows),
            encoding="utf-8",
        )
        session_registry_mod.register(
            str(run_dir.parent),
            run_id,
            session_id="fixture-session",
            facts=session_registry_mod.SessionUpdate(transcript=str(transcript_path)),
        )
    return run_dir


def test_audit_fails_a_run_whose_authorising_facts_moved_since_it_was_launched(isolated_dast):
    """The last gate, and the only one whose answer decides delivery: `audit_done` is what the gateway
    reads as "this run may be handed over". A run that edited what authorises it must not reach that.

    Driven through the `audit` command rather than the helper, because the helper answering correctly
    while `cmd_audit` never called it, or never folded the answer into `hard_fail`, would leave the run
    delivered and every unit test green.
    """
    isolated_dast.run("init")
    run_id = "drifted-run"
    fixture = dict(
        target_name="probe-target",
        cve_sweep_evidenced=True,
        check_results=[_check_row("Header trust candidate", status="safe")],
        activity_rows=[
            {"seq": 1, "ts": "2026-06-30T12:00:10", "tool": "Bash", "agent": "agent-1",
             "command": "curl -ks https://qa.example/api", "exit_code": 0, "out_bytes": 10,
             "out_sha1": "123456789abc", "evidence_file": "evidence/auto/0001.txt"},
            {"seq": 2, "ts": "2026-06-30T12:00:20", "tool": "Bash", "agent": "agent-1",
             "command": ("python3 dast/engine/dast_engine.py check --target twostand "
                         "--item Header trust candidate --status safe"),
             "exit_code": 0, "out_bytes": 10, "out_sha1": "abcdef123456",
             "evidence_file": "evidence/auto/0002.txt"},
        ],
    )
    _write_run_fixture(isolated_dast, run_id, **fixture)
    isolated_dast.run("reindex")
    # Everything this run owes is answered, so the only thing that can fail it below is the gate.
    assert isolated_dast.run("audit", run_id, check=False).returncode == 0

    runtime = isolated_dast.load_runtime()
    launched = {
        "name": "probe-target",
        "description": "a target this test owns, so only the gate under test can decide the outcome",
        "component_type": "api-backend",
        "product_family": "acme-cloud",
        "environments": {"default_tier": "test", "test": {"addresses": {"api": "https://qa.example"}, "rules": "full"}},
        "assets": [{"id": "api", "required_checks": [{"id": "AUTHN", "skill": "auth", "scope": "session"}]}],
    }
    work_dir = isolated_dast.history_dir / "runs" / run_id / "work"
    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "target-spec.json").write_text(json.dumps(launched), encoding="utf-8")
    launch_authority_mod.seal_spec(
        runtime.layout.runs_dir, run_id, launched, database_path=runtime.layout.database_path)

    moved = json.loads(json.dumps(launched))
    moved["environments"]["test"]["addresses"]["api"] = "https://elsewhere.test"
    # Driven through `cmd_audit` rather than the helper: the helper answering correctly while the audit
    # never called it, or never folded the answer into `hard_fail`, would deliver the run with the suite
    # green. The registry is what moved, so it is the loader the audit consults that carries the move.
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed), pytest.raises(SystemExit) as exited:
        audit_runtime_mod.cmd_audit(
            Namespace(run_id=run_id, target="probe-target", fix=False, json=False),
            layout=runtime.layout,
            history_db=runtime.history_db(),
            load_spec=lambda _name: targets_mod.TargetSpec.from_mapping(moved),
            known_families=(),
        )

    assert exited.value.code == 1
    assert "SPEC-DRIFT FAIL" in printed.getvalue()
    assert "environments.test.addresses.api" in printed.getvalue()
    # What the outcome is actually for: the integration gateway reads `audit_done` as "this run may be
    # delivered", so a printed FAIL that left it true would hand the run over anyway.
    run_state = json.loads(
        (isolated_dast.history_dir / "runs" / run_id / "run-state.json").read_text(encoding="utf-8"))
    assert run_state["audit_done"] is False


def test_audit_downgrades_unbacked_verdicts_and_fails(isolated_dast):
    isolated_dast.run("init")
    run_id = "fixture-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=[
            _check_row("Header trust candidate", status="safe")
        ],
        activity_rows=[],
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert result.returncode == 1
    # The reason as well as the verdict: the two downgrade arms differ only in this string, so asserting
    # "UNVERIFIED" alone leaves a swap of the two reasons — and `DowngradedRow`'s field order with it —
    # held by nothing.
    assert "(was 'safe', no logged action/response)" in result.stdout
    assert isolated_dast.db_rows(
        f"SELECT {AUDITED_STATUS_SQL},audited,evidence_seqs FROM check_results WHERE run_id=?",
        (run_id,),
    ) == [("UNVERIFIED", 1, "")]


def test_audit_backfills_agent_attributed_evidence_and_passes(isolated_dast):
    isolated_dast.run("init")
    run_id = "fixture-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        # A target this test owns rather than a product one: the audit now resolves the run's
        # target from its own metadata, so a fixture naming a real target inherits that spec's
        # floor and prod tier and would fail on gates this test is not about.
        target_name="probe-target",
        cve_sweep_evidenced=True,
        check_results=[
            _check_row("Header trust candidate", status="safe")
        ],
        activity_rows=[
            {
                "seq": 1,
                "ts": "2026-06-30T12:00:10",
                "tool": "Bash",
                "agent": "agent-1",
                "command": "curl -ks https://qa.example/api",
                "exit_code": 0,
                "out_bytes": 10,
                "out_sha1": "123456789abc",
                "evidence_file": "evidence/auto/0001.txt",
            },
            {
                "seq": 2,
                "ts": "2026-06-30T12:00:20",
                "tool": "Bash",
                "agent": "agent-1",
                "command": (
                    "python3 dast/engine/dast_engine.py check --target twostand "
                    "--item Header trust candidate --status safe"
                ),
                "exit_code": 0,
                "out_bytes": 10,
                "out_sha1": "abcdef123456",
                "evidence_file": "evidence/auto/0002.txt",
            },
        ],
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert result.returncode == 0
    assert "RESULT: PASS" in result.stdout
    # Everything that reports a run's model spend — the metrics scrape and the integrator export —
    # reads the artifact `audit` stores, and every run passes `audit`. Read here through the
    # gateway's own reader, which answers `{}` when the run stored nothing.
    assert stream_log_mod.recorded_token_usage(
        str(isolated_dast.history_dir / "runs"), run_id
    ).get("total") is not None
    assert isolated_dast.db_rows(
        f"SELECT {AUDITED_STATUS_SQL},audited,evidence_seqs FROM check_results WHERE run_id=?",
        (run_id,),
    ) == [("safe", 1, "1")]


def test_audit_attributes_every_verdict_in_one_wrapped_multi_check_call(isolated_dast):
    """A run whose agent recorded its verdicts the way the contracts' own examples show — several
    `dast check` calls in one Bash command, each wrapped across lines — passes its audit.

    Either half of that formatting breaks attribution, and an unattributable verdict is downgraded
    to `UNVERIFIED`, which fails the audit, which leaves `audit_done` false, which is what the integration
    gateway reads to decide the run may be delivered. So the cost of losing either one is a fully evidenced
    run delivering none of its findings.
    """
    isolated_dast.run("init")
    run_id = "fixture-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="probe-target",
        cve_sweep_evidenced=True,
        check_results=[
            _check_row("Header trust candidate", status="safe"),
            _check_row("Second verdict in the same call", status="safe"),
        ],
        activity_rows=[
            {
                "seq": 1,
                "ts": "2026-06-30T12:00:10",
                "tool": "Bash",
                "agent": "agent-1",
                "command": "curl -ks https://qa.example/api",
                "exit_code": 0,
                "out_bytes": 10,
                "out_sha1": "123456789abc",
                "evidence_file": "evidence/auto/0001.txt",
            },
            {
                "seq": 2,
                "ts": "2026-06-30T12:00:20",
                "tool": "Bash",
                "agent": "agent-1",
                "command": (
                    "dast check --target twostand \\\n"
                    '  --item "Header trust candidate" --status safe\n'
                    "dast check --target twostand \\\n"
                    '  --item "Second verdict in the same call" --status safe\n'
                ),
                "exit_code": 0,
                "out_bytes": 10,
                "out_sha1": "abcdef123456",
                "evidence_file": "evidence/auto/0002.txt",
            },
        ],
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert result.returncode == 0
    assert "RESULT: PASS" in result.stdout
    assert sorted(
        isolated_dast.db_rows(
            f"SELECT item,{AUDITED_STATUS_SQL},evidence_seqs FROM check_results WHERE run_id=?",
            (run_id,),
        )
    ) == [
        ("Header trust candidate", "safe", "1"),
        ("Second verdict in the same call", "safe", "1"),
    ]


def test_the_audit_backs_a_verdict_by_the_commands_of_the_job_that_recorded_it(isolated_dast):
    """The job is a recorded fact on both sides, so neither the command's wording nor its host decides.

    The first job reached the host through a variable. The second verdict is on the same host, and its own job
    ran nothing: another job's traffic to that host is not evidence for it.
    """
    isolated_dast.run("init")
    run_id = "fixture-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="estate",
        cve_sweep_evidenced=True,
        check_results=[
            _recorded_by("job-probed", _check_row("Probed by its job", status="safe", target="alias.example.invalid")),
            _recorded_by("job-idle", _check_row("Its job ran nothing", status="safe", target="alias.example.invalid")),
        ],
        activity_rows=[
            _probe(1, 'curl -ks "https://$h/"', job_id="job-probed"),
            _probe(2, "curl -ks https://alias.example.invalid/", job_id="job-other"),
        ],
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert result.returncode == 1
    assert sorted(isolated_dast.db_rows(
        f"SELECT item,{AUDITED_STATUS_SQL},evidence_seqs FROM check_results WHERE run_id=?", (run_id,)
    )) == [("Its job ran nothing", "UNVERIFIED", ""), ("Probed by its job", "safe", "1")]


def test_the_jobs_commands_win_over_the_recording_agents(isolated_dast):
    """What is chosen is written to `evidence_seqs`, which the report shows as the verdict's steps."""
    isolated_dast.run("init")
    run_id = "fixture-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="estate",
        cve_sweep_evidenced=True,
        check_results=[
            _recorded_by("job-a", _check_row("Reachable both ways", status="safe", target="alias.example.invalid"))
        ],
        activity_rows=[
            _probe(1, "curl -ks https://alias.example.invalid/", job_id="job-a", agent="worker"),
            _probe(2, "curl -ks https://unrelated.example.invalid/", agent="recorder"),
            _probe(3, 'dast check --item "Reachable both ways" --status safe', agent="recorder"),
        ],
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert result.returncode == 0
    assert isolated_dast.db_rows("SELECT evidence_seqs FROM check_results WHERE run_id=?", (run_id,)) == [("1",)]


def test_the_audit_keeps_an_agents_own_evidence_citation(isolated_dast):
    """A verdict that cites its confirming command keeps that citation; the audit does not restate it.

    A citation is narrower than anything the resolver derives — the recorder names the command that settled
    the verdict, while the resolver can only say which probes could have. Overwriting it costs the report and
    the decision trace their best steps, and the resolver answers for nearly every asset-scoped row,
    so the row that cites would be the row that loses most.
    """
    isolated_dast.run("init")
    run_id = "fixture-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="probe-target",
        cve_sweep_evidenced=True,
        check_results=[
            _check_row("Cited by its recorder", status="vuln", target="alias.example.invalid", evidence_seqs="2")
        ],
        activity_rows=[
            {
                "seq": seq,
                "ts": f"2026-06-30T12:00:{seq}0",
                "tool": "Bash",
                "agent": "agent-1",
                "command": f"curl -ks https://alias.example.invalid/probe-{seq} -o /dev/null",
                "exit_code": 0,
                "out_bytes": 3,
                "out_sha1": f"aaaa{seq}bbbb{seq}",
                "evidence_file": f"evidence/auto/000{seq}.txt",
            }
            for seq in (1, 2, 3)
        ],
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert isolated_dast.db_rows(
        "SELECT evidence_seqs FROM check_results WHERE run_id=?", (run_id,)
    ) == [("2",)], "the audit replaced the recorder's citation with its own derivation"
    assert "no logged action/response" not in result.stdout


def test_a_ruling_survives_a_reindex_and_a_second_audit_names_the_same_reason(isolated_dast):
    """The audit-fix loop re-runs `audit` on the same run, and every rebuild of the index starts from the run's files.

    The recorded status stays what the check recorded: a re-test finds a finding by it.
    """
    isolated_dast.run("init")
    run_id = "fixture-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=[
            _check_row("Header trust candidate", status="safe")
        ],
        activity_rows=[],
    )
    isolated_dast.run("reindex")
    first = isolated_dast.run("audit", run_id, check=False)

    isolated_dast.run("reindex")
    ruled = isolated_dast.db_rows("SELECT status,audit_status FROM check_results WHERE run_id=?", (run_id,))
    second = isolated_dast.run("audit", run_id, check=False)

    assert ruled == [("safe", "UNVERIFIED")]
    assert first.returncode == 1
    assert second.returncode == 1
    assert "(was 'safe', no logged action/response)" in second.stdout


def test_a_finding_the_audit_downgraded_can_still_be_re_tested(isolated_dast):
    """The audit's mark says the evidence was not logged, not that the finding is gone: a re-test settles that."""
    isolated_dast.run("init")
    run_id = "fixture-run"
    _write_run_fixture(
        isolated_dast, run_id, activity_rows=[],
        check_results=[_check_row("Order read", status="vuln") | {"finding_key": "finding-1"}])
    isolated_dast.run("reindex")
    isolated_dast.run("audit", run_id, check=False)
    isolated_dast.run("reindex")
    ((status, audited, target),) = isolated_dast.db_rows(
        "SELECT c.status, c.audit_status, r.target FROM check_results c JOIN runs r ON c.run_id=r.run_id")

    recorded = RecordedFindings(isolated_dast.load_runtime().history_db(), target, "asking")

    assert (status, audited) == ("vuln", "UNVERIFIED")
    assert recorded.find(RetestSubject(finding_id="finding-1")).source_run == run_id


def test_audit_downgrades_a_row_that_carries_no_status_and_still_counts_the_backed_one(isolated_dast):
    """A verdict row with a blank status is downgraded to `UNVERIFIED` rather than reported as audited.

    Every counter and gate downstream tests a status literal, so a row that keeps a blank one sits in the
    coverage denominator where nothing can see it, and the run reports as audited a check it holds no verdict
    for. The second row is here for the counter: only a downgrade that took a verdict away comes out of the
    evidence-backed count, so one backed verdict beside one blank row is one, not zero. `A144` holds the
    measurement behind both.
    """
    isolated_dast.run("init")
    run_id = "fixture-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=[
            _check_row("Verdict with no status", status=""),
            _check_row("Header trust candidate", status="safe", evidence_files="evidence/auto/0001.txt"),
        ],
        activity_rows=[],
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert result.returncode == 1
    assert "no verdict recorded" in result.stdout
    assert "backed-by-evidence: 1" in result.stdout
    assert sorted(
        isolated_dast.db_rows(
            f"SELECT item,{AUDITED_STATUS_SQL},audited FROM check_results WHERE run_id=?",
            (run_id,),
        )
    ) == [
        ("Header trust candidate", "safe", 1),
        ("Verdict with no status", "UNVERIFIED", 1),
    ]


def _check_row(item, *, status, target="twostand", reasoning="", check_id="", evidence_seqs="",
               evidence_files=""):
    """One recorded verdict as `check_results.json` holds it, which is what the audit reads."""
    return {
        "target": target,
        "item": item,
        "status": status,
        "hypothesis": "",
        "reasoning": reasoning,
        "evidence_seqs": evidence_seqs,
        "evidence_files": evidence_files,
        "check_id": check_id,
    }


def _recorded_by(job_id, row):
    """The verdict as the host stores it when this job settled it."""
    return {**row, "publication": {"revision": 1, "author": job_id}}


def _probe(seq, command, *, job_id="", agent="agent-1"):
    """One logged command, with the job the runner ran it for."""
    return {
        "seq": seq, "ts": f"2026-06-30T12:00:{seq:02d}", "tool": "Bash", "agent": agent, "job_id": job_id,
        "command": command, "exit_code": 0, "out_bytes": 3, "out_sha1": "aaaabbbbcccc",
        "evidence_file": f"evidence/auto/{seq:04d}.txt",
    }


def _not_tested_check(item, *, target="twostand"):
    return _check_row(item, status="not-tested", target=target, reasoning="unreachable in this fixture")


def _write_discovery_artifact(run_dir, payload):
    artifacts_dir = run_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    (artifacts_dir / "discovery.json").write_text(json.dumps(payload), encoding="utf-8")


def test_cve_research_gate_fails_when_discovery_missing(isolated_dast):
    isolated_dast.run("init")
    run_id = "cve-gate-missing"
    _write_run_fixture(isolated_dast, run_id, check_results=[_not_tested_check("Unreachable surface")])
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, "--target", "twostand", check=False)

    assert result.returncode == 1
    assert "CVE-RESEARCH FAIL" in result.stdout


def test_cve_research_gate_fails_when_cves_checked_empty(isolated_dast):
    isolated_dast.run("init")
    run_id = "cve-gate-empty"
    run_dir = _write_run_fixture(isolated_dast, run_id, check_results=[_not_tested_check("Unreachable surface")])
    _write_discovery_artifact(run_dir, {"cves_checked": [], "version_fingerprints": {}})
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, "--target", "twostand", check=False)

    assert result.returncode == 1
    assert "CVE-RESEARCH FAIL" in result.stdout


def test_cve_research_gate_passes_with_populated_sweep_and_versions(isolated_dast):
    isolated_dast.run("init")
    run_id = "cve-gate-populated"
    run_dir = _write_run_fixture(isolated_dast, run_id, check_results=[_not_tested_check("Unreachable surface")])
    _write_discovery_artifact(
        run_dir,
        {
            "version_fingerprints": {"nginx": "1.25.3"},
            "cves_checked": [{"identifier": "CVE-2024-1234", "status": "not-applicable", "reason": "checked"}],
        },
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, "--target", "twostand", check=False)

    # twostand's real required_checks floor is unrelated to this gate and will FAIL on its
    # own with this minimal fixture (no floor rows recorded) — assert the gate's own verdict
    # line rather than the run's overall exit code.
    assert "CVE-RESEARCH OK" in result.stdout
    assert "CVE-RESEARCH FAIL" not in result.stdout


def test_cve_research_gate_passes_with_documented_na_escape(isolated_dast):
    isolated_dast.run("init")
    run_id = "cve-gate-na-escape"
    run_dir = _write_run_fixture(isolated_dast, run_id, check_results=[_not_tested_check("Unreachable surface")])
    _write_discovery_artifact(
        run_dir,
        {
            "version_fingerprints": {},
            "cves_checked": [
                {
                    "identifier": "n/a",
                    "status": "n/a",
                    "reason": "no fingerprintable component on this black-box target",
                }
            ],
        },
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, "--target", "twostand", check=False)

    assert "CVE-RESEARCH OK" in result.stdout
    assert "CVE-RESEARCH FAIL" not in result.stdout


def test_target_scoped_gates_fire_from_the_runs_own_target_without_the_flag(isolated_dast):
    """The run records its own target at arming, so `audit <run_id>` evaluates the target-scoped
    gates without `--target`. Reading the target only from the flag left the floor, exploration/CVE
    and spec-drift gates inert while the audit still printed PASS — a gate that never ran must never
    look like a gate that passed."""
    isolated_dast.run("init")
    run_id = "cve-gate-no-target-arg"
    _write_run_fixture(isolated_dast, run_id, check_results=[_not_tested_check("Unreachable surface")])
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert "CVE-RESEARCH" in result.stdout, "the CVE gate must evaluate for a run that names a target"
    assert result.returncode == 1, "this fixture evidences no CVE sweep, so the gate it just ran must fail"


def test_prod_validation_gate_fails_when_confirmed_vuln_has_no_prodval(isolated_dast):
    isolated_dast.run("init")
    run_id = "prodval-gate-missing"
    registered_target(isolated_dast, "twostand")
    target_spec = isolated_dast.load_runtime().load_spec("twostand")
    qa_asset = target_spec.resolve_environment("qa", tier_override="test").host
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=[
            _check_row(
                "SQLi in /api/orders",
                status="vuln",
                target=qa_asset,
                reasoning="confirmed",
                check_id="SQLI-orders",
                evidence_files="evidence/auto/0001.txt",
            ),
            _check_row(
                "SQLi in /api/orders",
                status="safe",
                target="https://unrelated.example",
                reasoning="re-tested on QA, not production",
                check_id="PRODVAL-SQLI-orders",
                evidence_files="evidence/auto/0002.txt",
            ),
        ],
    )
    (run_dir / "snapshot" / "target-spec.armed.json").write_text(
        json.dumps(target_spec.to_dict()), encoding="utf-8")
    _write_discovery_artifact(
        run_dir,
        {
            "version_fingerprints": {"nginx": "1.25.3"},
            "cves_checked": [{"identifier": "n/a", "status": "n/a", "reason": "n/a"}],
        },
    )
    (run_dir / "decisions.json").write_text(
        json.dumps(
            {
                f"{qa_asset}|SQLi in /api/orders": {
                    "verdict": "vuln",
                    "summary": "SQLi",
                    "conclusion": "High — union-based SQLi.",
                    "flow": [{"seq": 1, "why": "confirmed"}],
                    "origin": "authored",
                }
            }
        ),
        encoding="utf-8",
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, "--target", "twostand", check=False)

    assert result.returncode == 1
    assert "PROD-VALIDATION FAIL" in result.stdout
    assert "pending 1" in result.stdout
    assert "SQLi in /api/orders" in result.stdout


def test_prod_validation_gate_passes_with_recorded_vuln_verdict(isolated_dast):
    isolated_dast.run("init")
    run_id = "prodval-gate-recorded"
    registered_target(isolated_dast, "twostand")
    target_spec = isolated_dast.load_runtime().load_spec("twostand")
    # Spelled, not resolved: the gate under test resolves the production asset through the same owner,
    # so asking it here would move the fixture and the expectation together and assert nothing.
    qa_asset, prod_asset = _TWO_STAND_QA_HOST, _TWO_STAND_PROD_HOST
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=[
            _check_row(
                "SQLi in /api/orders",
                status="vuln",
                target=qa_asset,
                reasoning="confirmed",
                check_id="SQLI-orders",
                evidence_files="evidence/auto/0001.txt",
            ),
            _check_row(
                "SQLi in /api/orders",
                status="vuln",
                target=prod_asset,
                reasoning="reproduced on prod",
                check_id="PRODVAL-SQLI-orders",
                evidence_files="evidence/auto/0002.txt",
            ),
        ],
    )
    (run_dir / "snapshot" / "target-spec.armed.json").write_text(
        json.dumps(target_spec.to_dict()), encoding="utf-8")
    _write_discovery_artifact(
        run_dir,
        {
            "version_fingerprints": {"nginx": "1.25.3"},
            "cves_checked": [{"identifier": "n/a", "status": "n/a", "reason": "n/a"}],
        },
    )
    (run_dir / "decisions.json").write_text(
        json.dumps(
            {
                f"{qa_asset}|SQLi in /api/orders": {
                    "verdict": "vuln",
                    "summary": "SQLi",
                    "conclusion": "High — union-based SQLi.",
                    "flow": [{"seq": 1, "why": "confirmed"}],
                    "origin": "authored",
                }
            }
        ),
        encoding="utf-8",
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, "--target", "twostand", check=False)

    assert "PROD-VALIDATION OK" in result.stdout
    assert "PROD-VALIDATION FAIL" not in result.stdout
    assert "prod-vulnerable 1" in result.stdout


def test_an_unreadable_armed_spec_fails_the_audit_instead_of_ending_it_in_a_traceback(isolated_dast):
    """The audit attests; production standing it cannot read is not standing it may call settled.

    The PROD-VALIDATION gate selects the rows that speak for production by the run's production asset,
    which is read from the armed spec. Passing here would green-light a run whose findings `set-finding`
    then refuses for the same unreadable file, and `audit_done` would hand the run over.

    The message is asserted, not only the code: the no-records branch above leaves by the same 2, so a
    bare code would pass for a run that never got this far.
    """
    isolated_dast.run("init")
    run_id = "prodval-gate-torn-spec"
    registered_target(isolated_dast, "twostand")
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=[
            _check_row(
                "SQLi in /api/orders",
                status="vuln",
                target=_TWO_STAND_QA_HOST,
                reasoning="confirmed",
                check_id="SQLI-orders",
                evidence_files="evidence/auto/0001.txt",
            ),
        ],
    )
    (run_dir / "snapshot" / "target-spec.armed.json").write_text('{"name": "twostand', encoding="utf-8")
    # What an earlier attempt left, before the spec tore. Terminal delivery reads this value.
    (run_dir / "run-state.json").write_text(
        json.dumps({"run_id": run_id, "audit_done": True}), encoding="utf-8")
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, "--target", "twostand", check=False)

    assert result.returncode == 2
    assert "cannot attest production validation" in result.stdout, \
        f"the audit ended without naming what it could not attest: {result.stdout[-400:]!r}"
    assert "target-spec.armed.json" in result.stdout
    assert isolated_dast.read_json(run_dir / "run-state.json")["audit_done"] is False, \
        "the run still reads as audited, so delivery hands it over on an earlier attempt's pass"


def test_a_run_with_no_check_records_fails_the_audit_and_does_not_keep_an_earlier_pass(isolated_dast):
    """No recorded check attests nothing, so a pass an earlier attempt wrote cannot hand the run over."""
    isolated_dast.run("init")
    run_id = "no-records-after-a-pass"
    run_dir = _write_run_fixture(isolated_dast, run_id, check_results=[])
    (run_dir / "run-state.json").write_text(json.dumps({"run_id": run_id, "audit_done": True}), encoding="utf-8")
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert result.returncode == 2
    assert "NO per-check records" in result.stdout
    assert isolated_dast.read_json(run_dir / "run-state.json")["audit_done"] is False


def test_prod_validation_gate_passes_with_not_tested_and_reason(isolated_dast):
    isolated_dast.run("init")
    run_id = "prodval-gate-na-reason"
    registered_target(isolated_dast, "twostand")
    target_spec = isolated_dast.load_runtime().load_spec("twostand")
    qa_asset, prod_asset = _TWO_STAND_QA_HOST, _TWO_STAND_PROD_HOST
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=[
            _check_row(
                "SQLi in /api/orders",
                status="vuln",
                target=qa_asset,
                reasoning="confirmed",
                check_id="SQLI-orders",
                evidence_files="evidence/auto/0001.txt",
            ),
            _check_row(
                "SQLi in /api/orders",
                status="not-tested",
                target=prod_asset,
                reasoning="prod credentials unavailable this run",
                check_id="PRODVAL-SQLI-orders",
            ),
        ],
    )
    (run_dir / "snapshot" / "target-spec.armed.json").write_text(
        json.dumps(target_spec.to_dict()), encoding="utf-8")
    _write_discovery_artifact(
        run_dir,
        {
            "version_fingerprints": {"nginx": "1.25.3"},
            "cves_checked": [{"identifier": "n/a", "status": "n/a", "reason": "n/a"}],
        },
    )
    (run_dir / "decisions.json").write_text(
        json.dumps(
            {
                f"{qa_asset}|SQLi in /api/orders": {
                    "verdict": "vuln",
                    "summary": "SQLi",
                    "conclusion": "High — union-based SQLi.",
                    "flow": [{"seq": 1, "why": "confirmed"}],
                    "origin": "authored",
                }
            }
        ),
        encoding="utf-8",
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, "--target", "twostand", check=False)

    assert "PROD-VALIDATION OK" in result.stdout
    assert "PROD-VALIDATION FAIL" not in result.stdout
    assert "1 confirmed finding(s)" in result.stdout and "pending 0" in result.stdout


def test_prod_validation_gate_never_fires_without_prod_tier(isolated_dast):
    """The `estate` target has no controlled-write prod tier — the gate must not fire even
    with a confirmed, unvalidated vuln."""
    isolated_dast.run("init")
    run_id = "prodval-gate-no-prod-tier"
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="estate",
        check_results=[
            _check_row(
                "Exposed admin console",
                status="vuln",
                target="estate",
                reasoning="confirmed",
                check_id="NET-host-insecure-management-interface",
                evidence_files="evidence/auto/0001.txt",
            )
        ],
    )
    (run_dir / "decisions.json").write_text(
        json.dumps(
            {
                "estate|Exposed admin console": {
                    "verdict": "vuln",
                    "summary": "Exposed console",
                    "conclusion": "High — unauthenticated admin console reachable externally.",
                    "flow": [{"seq": 1, "why": "confirmed"}],
                    "origin": "authored",
                }
            }
        ),
        encoding="utf-8",
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, "--target", "estate", check=False)

    # the informational PROD-VALIDATION: summary may still print (it's unconditional), but the
    # gate's own verdict lines must never appear for a target with no prod tier
    assert "PROD-VALIDATION FAIL" not in result.stdout
    assert "PROD-VALIDATION OK" not in result.stdout


def _result_identity(item, *, check_id="", target="twostand"):
    """The identity a trace for this verdict is stored under, through the suite's own addresser."""
    return result_identity(_vuln_check(item, check_id=check_id, target=target))


def _vuln_check(item, *, check_id="", target="twostand"):
    return _check_row(item, status="vuln", target=target, check_id=check_id)


def _gate_missing(isolated_dast, run_id):
    runtime = isolated_dast.load_runtime()
    return [
        row.item for row in check_publication_mod.findings_missing_decision(runtime.layout.runs_dir, run_id)
    ]


def test_decision_gate_rejects_synthesized_stub_for_confirmed_vuln(isolated_dast):
    isolated_dast.run("init")
    run_id = "gate-stub"
    run_dir = _write_run_fixture(
        isolated_dast, run_id, check_results=[_vuln_check("SQLi in /api/orders")], activity_rows=[]
    )
    # exactly what the old backfill produced: origin=synthesized, blank conclusion, command-label why
    (run_dir / "decisions.json").write_text(
        json.dumps(
            {
                "twostand|SQLi in /api/orders": {
                    "verdict": "vuln",
                    "summary": "",
                    "conclusion": "",
                    "flow": [{"seq": 1, "why": "curl /api/orders"}],
                    "origin": "synthesized",
                }
            }
        ),
        encoding="utf-8",
    )
    isolated_dast.run("reindex")
    assert _gate_missing(isolated_dast, run_id) == ["SQLi in /api/orders"]


def test_decision_gate_accepts_authored_and_ignores_bookkeeping(isolated_dast):
    isolated_dast.run("init")
    run_id = "gate-authored"
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=[
            _vuln_check("SQLi in /api/orders"),
            _vuln_check("PRODVAL: SQLi on prod", check_id="PRODVAL-SQLI"),
            _vuln_check("FIX-COMMIT: SQLi param bind added later"),
        ],
        activity_rows=[],
    )
    (run_dir / "decisions.json").write_text(
        json.dumps(
            {
                "twostand|SQLi in /api/orders": {
                    "verdict": "vuln",
                    "summary": "union-based SQLi dumps the orders table",
                    "conclusion": "High — attacker reads arbitrary rows via a UNION payload.",
                    "flow": [{"seq": 1, "why": "' UNION SELECT ... returned all rows", "observed": "200, 4210 rows"}],
                    "origin": "authored",
                }
            }
        ),
        encoding="utf-8",
    )
    isolated_dast.run("reindex")
    # authored SQLi satisfies the gate; PRODVAL/FIX-COMMIT bookkeeping rows are never required
    assert _gate_missing(isolated_dast, run_id) == []


def test_backfill_anchors_a_verdict_on_the_commands_of_its_job(isolated_dast):
    """The trace cites the commands the audit credits: both ask one owner which commands back a verdict."""
    isolated_dast.run("init")
    run_id = "job-recorded-run"
    item = "NET-alias-example-invalid: alias exposure"
    _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="estate",
        check_results=[_recorded_by("job-a", dict(
            _vuln_check(item, target="alias.example.invalid"),
            reasoning="The alias answers on 443 with the shared listener's response.",
        ))],
        activity_rows=[_probe(4, 'curl -ks "https://$h/"', job_id="job-a"), _probe(5, "id", job_id="job-b")],
    )
    isolated_dast.run("reindex")
    runtime = isolated_dast.load_runtime()

    decision_backfill_mod.backfill_decisions(
        run_id, runs_dir=runtime.layout.runs_dir, history_db=runtime.history_db(), from_reasoning=True)

    traces = analysis_models_mod.DecisionTraceSet.from_dict(
        isolated_dast.read_json(isolated_dast.history_dir / "runs" / run_id / "decisions.json")
    )
    trace = traces.get(_result_identity(item, target="alias.example.invalid"))
    assert trace is not None
    assert [step.seq for step in trace.flow] == [4]


def test_report_says_so_when_the_decision_trace_backfill_fails(isolated_dast, monkeypatch, capsys):
    """A run publishes without its backfill, and never without saying so.

    The traces are what the confirmed-vuln gate reads and what the report's white-box tab shows. A failure there
    costs every synthesized trace of the run at once, and the published report merely looks
    thin — which is how a broken call inside that function survived unnoticed through a green suite.
    """
    isolated_dast.run("init")
    run_id = "backfill-breaks-run"
    _write_run_fixture(
        isolated_dast, run_id, check_results=[_vuln_check("SSRF via image proxy")], activity_rows=[]
    )
    def raise_like_a_conversion_defect(*_args, **_kwargs):
        raise TypeError("replace() should be called on dataclass instances")

    monkeypatch.setattr(decision_backfill_mod, "backfill_decisions", raise_like_a_conversion_defect)
    isolated_dast.load_command("report")(Namespace(run_id=run_id, no_open=True))

    printed = capsys.readouterr().out
    assert "run report ->" in printed, "the report did not publish when its backfill failed"
    assert "decision-trace backfill skipped" in printed
    assert "replace() should be called on dataclass instances" in printed, (
        "the report published without naming what it lost"
    )


def test_a_bash_call_outside_the_run_window_is_not_counted(isolated_dast):
    run_id = "fixture-run"
    created_at = "2026-06-30T08:00:00"

    def transcript_ts(offset_seconds):
        return _transcript_ts(offset_seconds, created_at)

    _write_run_fixture(
        isolated_dast,
        run_id,
        created_at=created_at,
        activity_rows=[
            {
                "seq": 1,
                "ts": "2026-06-30T08:00:10",
                "tool": "Bash",
                "agent": "agent-1",
                "command": "curl -ks https://qa.example/api",
                "exit_code": 0,
                "out_bytes": 10,
                "out_sha1": "123456789abc",
                "evidence_file": "evidence/auto/0001.txt",
            }
        ],
        transcript_rows=[
            {
                "timestamp": transcript_ts(-5),  # before the window -> excluded
                "message": {"content": [{"type": "tool_use", "id": "toolu_before", "name": "Bash"}]},
            },
            {
                "timestamp": transcript_ts(50),  # inside the window -> counted
                "message": {"content": [{"type": "tool_use", "id": "toolu_inside", "name": "Bash"}]},
            },
            {
                "timestamp": transcript_ts(60),  # inside the window, wrong tool -> excluded
                "message": {"content": [{"type": "tool_use", "id": "toolu_read", "name": "Read"}]},
            },
            {
                "timestamp": transcript_ts(200),  # after window end (activity ts + 120s) -> excluded
                "message": {"content": [{"type": "tool_use", "id": "toolu_after", "name": "Bash"}]},
            },
        ],
    )
    runtime = isolated_dast.load_runtime()

    assert audit_runtime_mod.transcript_reconciliation(runtime.layout.runs_dir, run_id).calls == 1


def test_transcript_audit_counts_every_registered_job_session(isolated_dast):
    run_id = "multi-session-run"
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        activity_rows=[
            {"seq": 1, "ts": "2026-06-30T12:00:01Z", "agent": "main", "command": "one"},
            {"seq": 2, "ts": "2026-06-30T12:00:02Z", "agent": "main", "command": "two"},
        ],
    )
    for index in (1, 2):
        transcript = isolated_dast.root / f"job-{index}.jsonl"
        transcript.write_text(json.dumps({
            "timestamp": f"2026-06-30T12:00:0{index}Z",
            "message": {"content": [{"type": "tool_use", "id": f"toolu_job{index}", "name": "Bash"}]},
        }) + "\n", encoding="utf-8")
        session_registry_mod.register(
            str(run_dir.parent),
            run_id,
            session_id=f"s{index}",
            facts=session_registry_mod.SessionUpdate(
                job_id=f"job-{index}",
                attempt=1,
                phase="6",
                transcript=str(transcript),
            ),
        )

    assert audit_runtime_mod.transcript_reconciliation(str(run_dir.parent), run_id).calls == 2


def _bash_tool_use(call_id):
    return {"type": "tool_use", "id": call_id, "name": "Bash"}


def _attested_check():
    """One recorded verdict, so the audit reaches its integrity section instead of refusing the run
    for having nothing to attest. A factory, not a constant: the fixture writes it into a file and a
    shared list would carry one test's edit into the next."""
    return [_check_row("Header trust candidate", status="safe")]


def _logged_bash_row(seq, second, call_id):
    """One activity row as the hook writes it, carrying the id of the call it logged — which is what
    lets transcript reconciliation tell a logged call from one it still has to add.

    Built through `ActivityRow.published()` rather than by hand: the reconciliation under test matches
    the two sides on `session` and `tool_use_id` as that method spells them, so a fixture that spelled
    the row itself would keep passing against rows the product can no longer produce. Only `seq` and
    the evidence path are the fixture's, because it writes the file the writer would otherwise own.
    """
    return activity_writer_mod.ActivityRow(
        ts=f"2026-06-30T12:00:{second:02d}",
        agent="agent-1",
        command=f"curl -ks https://qa.example/api/{seq}",
        exit_code=0,
        tool_use_id=call_id,
        session="fixture-session",
    ).published() | {"seq": seq, "evidence_file": f"evidence/auto/{seq:04d}.txt"}


def test_reconcile_passes_when_the_transcript_repeats_its_assistant_rows(isolated_dast):
    """A transcript carries one assistant message again in an `api-request-blob` row, which bears the
    same tool-use ids and no timestamp of its own. Both calls here were logged, so the hook lost
    nothing and the audit must say so: counting rows instead of calls doubles the transcript side and
    accuses a healthy run of losing half its log.
    """
    run_id = "repeated-rows-run"
    repeated = [_bash_tool_use("toolu_first"), _bash_tool_use("toolu_second")]
    _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=_attested_check(),
        activity_rows=[_logged_bash_row(1, 10, "toolu_first"), _logged_bash_row(2, 20, "toolu_second")],
        transcript_rows=[
            {"type": "assistant", "timestamp": _transcript_ts(10), "message": {"content": [repeated[0]]}},
            {"type": "assistant", "timestamp": _transcript_ts(20), "message": {"content": [repeated[1]]}},
            {"type": "api-request-blob", "message": {"content": repeated}},
        ],
    )
    runtime = isolated_dast.load_runtime()
    isolated_dast.run("reindex")

    assert audit_runtime_mod.transcript_reconciliation(runtime.layout.runs_dir, run_id).calls == 2

    printed = isolated_dast.run("audit", run_id, check=False).stdout
    assert "transcript Bash calls (run-window)=2" in printed, printed
    assert "reconcile OK" in printed, printed
    assert "the hook missed firings" not in printed, printed


def test_a_call_is_stamped_by_its_first_stamped_row_even_when_a_repeat_comes_first(isolated_dast):
    """The run window is the only thing keeping another run's calls out of this run's count, and it can
    only place a call that carries a time. A repeat carries none, so taking the first row's stamp would
    leave the call unstamped whenever the repeat came first — and an unstamped call counts whatever the
    window says, which is how a resumed session's earlier calls would reach this run's total.
    """
    run_id = "repeat-first-run"
    call = _bash_tool_use("toolu_stamped")
    _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=_attested_check(),
        activity_rows=[_logged_bash_row(1, 10, "toolu_stamped")],
        transcript_rows=[
            # The repeat precedes the assistant row that introduces the call.
            {"type": "api-request-blob", "message": {"content": [call]}},
            {"type": "assistant", "timestamp": _transcript_ts(-600), "message": {"content": [call]}},
        ],
    )
    runtime = isolated_dast.load_runtime()

    # Stamped before the window opened, so this run is not answerable for it.
    assert audit_runtime_mod.transcript_reconciliation(runtime.layout.runs_dir, run_id).calls == 0


def test_an_unreadable_transcript_fails_the_audit_instead_of_passing_it(isolated_dast):
    """The audit's only independent check on the hook's log is the transcript it reconciles against,
    and `RESULT: PASS` says in so many words that the log "reconciles with transcript". A transcript
    it could not read is a check that did not happen, so the same run must stop passing.

    Asserted as a before/after on one run, because an exit code of 1 is not attributable: this fixture
    passes the whole audit first, and the damaged transcript is then the only thing that changed.
    """
    isolated_dast.run("init")
    run_id = "unreadable-transcript-run"
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="probe-target",
        cve_sweep_evidenced=True,
        check_results=[_check_row("Header trust candidate", status="safe")],
        activity_rows=[
            _logged_bash_row(1, 10, "toolu_sound"),
            {"seq": 2, "ts": "2026-06-30T12:00:20", "tool": "Bash", "agent": "agent-1",
             "command": ("python3 dast/engine/dast_engine.py check --target twostand "
                         "--item Header trust candidate --status safe"),
             "exit_code": 0, "out_bytes": 10, "out_sha1": "abcdef123456",
             "evidence_file": "evidence/auto/0002.txt"},
        ],
        transcript_rows=[
            {"type": "assistant", "timestamp": _transcript_ts(10),
             "message": {"content": [_bash_tool_use("toolu_sound")]}},
        ],
    )
    isolated_dast.run("reindex")
    assert isolated_dast.run("audit", run_id, check=False).returncode == 0, "the fixture must pass first"

    damaged = isolated_dast.root / f"{run_id}-damaged.jsonl"
    damaged.write_text(
        "{ this line is not json\n"
        + json.dumps({"type": "assistant", "timestamp": _transcript_ts(20),
                      "message": {"content": [_bash_tool_use("toolu_damaged")]}}) + "\n",
        encoding="utf-8")
    session_registry_mod.register(
        str(run_dir.parent),
        run_id,
        session_id="damaged-session",
        facts=session_registry_mod.SessionUpdate(transcript=str(damaged)),
    )
    runtime = isolated_dast.load_runtime()

    reconciliation = audit_runtime_mod.transcript_reconciliation(runtime.layout.runs_dir, run_id)
    assert reconciliation.calls == 1, "the readable transcript's calls were discarded"
    assert [row.split(":")[0] for row in reconciliation.unreadable] == [damaged.name]
    assert reconciliation.countable is False

    answer = isolated_dast.run("audit", run_id, check=False)

    assert answer.returncode == 1, answer.stdout
    assert damaged.name in answer.stdout
    assert "log intact & reconciles with transcript" not in answer.stdout, answer.stdout


def test_a_spawn_that_wrote_no_transcript_is_named_and_does_not_fail_the_audit(isolated_dast):
    """A child agent that stops before its first turn still reaches the stop hook, which reports the
    path the platform would have written. It logged no command, so there is nothing to reconcile and
    the run must still pass — but an operator has to be able to see that it happened, or "the platform
    wrote no transcript" becomes the one event this reconciliation cannot report.
    """
    isolated_dast.run("init")
    run_id = "unwritten-transcript-run"
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="probe-target",
        cve_sweep_evidenced=True,
        check_results=[_check_row("Header trust candidate", status="safe")],
        activity_rows=[
            _logged_bash_row(1, 10, "toolu_sound"),
            {"seq": 2, "ts": "2026-06-30T12:00:20", "tool": "Bash", "agent": "agent-1",
             "command": ("python3 dast/engine/dast_engine.py check --target twostand "
                         "--item Header trust candidate --status safe"),
             "exit_code": 0, "out_bytes": 10, "out_sha1": "abcdef123456",
             "evidence_file": "evidence/auto/0002.txt"},
        ],
        transcript_rows=[
            {"type": "assistant", "timestamp": _transcript_ts(10),
             "message": {"content": [_bash_tool_use("toolu_sound")]}},
        ],
    )
    isolated_dast.run("reindex")

    session_registry_mod.register(
        str(run_dir.parent),
        run_id,
        session_id="parent-session",
        agent_id="sub-aborted",
        facts=session_registry_mod.SessionUpdate(
            agent_type="dast-check-runner",
            transcript=str(isolated_dast.root / f"{run_id}-agent-never-written.jsonl"),
        ),
    )

    answer = isolated_dast.run("audit", run_id, check=False)

    assert answer.returncode == 0, answer.stdout
    assert "no transcript written" in answer.stdout, answer.stdout
    assert f"{run_id}-agent-never-written.jsonl" in answer.stdout, answer.stdout
    assert "coverage is unverified" not in answer.stdout, answer.stdout


def test_a_registered_transcript_whose_file_is_gone_fails_the_audit(isolated_dast):
    """A transcript the registry names and the host no longer holds is a check that was prevented,
    not a run that registered no session — and only the second of those may pass.

    The registry's own reader answers with the files that still exist, so a transcript removed,
    rotated or archived off this host drops out of it silently. Reported as "none registered" it
    switches off the audit's only independent check of the hook's log while `RESULT: PASS` still says
    the log reconciles. Asserted as a before/after on one run, so the exit code is attributable.
    """
    isolated_dast.run("init")
    run_id = "missing-transcript-run"
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="probe-target",
        cve_sweep_evidenced=True,
        check_results=[_check_row("Header trust candidate", status="safe")],
        activity_rows=[
            _logged_bash_row(1, 10, "toolu_sound"),
            {"seq": 2, "ts": "2026-06-30T12:00:20", "tool": "Bash", "agent": "agent-1",
             "command": ("python3 dast/engine/dast_engine.py check --target twostand "
                         "--item Header trust candidate --status safe"),
             "exit_code": 0, "out_bytes": 10, "out_sha1": "abcdef123456",
             "evidence_file": "evidence/auto/0002.txt"},
        ],
        transcript_rows=[
            {"type": "assistant", "timestamp": _transcript_ts(10),
             "message": {"content": [_bash_tool_use("toolu_sound")]}},
        ],
    )
    isolated_dast.run("reindex")
    assert isolated_dast.run("audit", run_id, check=False).returncode == 0, "the fixture must pass first"

    vanished = isolated_dast.root / f"{run_id}-rotated.jsonl"
    vanished.write_text("", encoding="utf-8")
    session_registry_mod.register(
        str(run_dir.parent),
        run_id,
        session_id="rotated-session",
        facts=session_registry_mod.SessionUpdate(transcript=str(vanished)),
    )
    vanished.unlink()
    runtime = isolated_dast.load_runtime()

    reconciliation = audit_runtime_mod.transcript_reconciliation(runtime.layout.runs_dir, run_id)
    assert reconciliation.calls == 1, "the transcript still on disk was not counted"
    assert [row.split(":")[0] for row in reconciliation.unreadable] == [vanished.name]

    answer = isolated_dast.run("audit", run_id, check=False)

    assert answer.returncode == 1, answer.stdout
    assert vanished.name in answer.stdout
    assert "log intact & reconciles with transcript" not in answer.stdout, answer.stdout

    # A deep run registers a transcript per subagent, so a host that has cleaned them loses them in
    # one go. Naming every one buries the sentence that says what the failure means, which is the
    # only part an operator acts on.
    for index in range(4):
        rotated = isolated_dast.root / f"{run_id}-rotated-{index}.jsonl"
        rotated.write_text("", encoding="utf-8")
        session_registry_mod.register(
            str(run_dir.parent),
            run_id,
            session_id=f"rotated-{index}",
            facts=session_registry_mod.SessionUpdate(transcript=str(rotated)),
        )
        rotated.unlink()

    crowded = isolated_dast.run("audit", run_id, check=False)

    assert crowded.returncode == 1, crowded.stdout
    fail_line = next(line for line in crowded.stdout.splitlines() if "registered transcript is missing" in line)
    assert fail_line.count("registered transcript is missing") == 3, fail_line
    assert "and 2 more" in fail_line, fail_line
    assert "coverage is unverified rather than clean" in fail_line, fail_line


def test_reconcile_names_a_session_the_platform_wrote_no_transcript_for(isolated_dast, capsys):
    """`reconcile` answers one question — does this run's log hold what the run did. A spawn that
    stopped before its first turn logged nothing, so the answer stays OK; folding it into that OK
    would make the command that exists to report on the log the one place it goes unmentioned."""
    run_id = "reconcile-unwritten-run"
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=_attested_check(),
        activity_rows=[_logged_bash_row(1, 10, "toolu_sound")],
        transcript_rows=[
            {"type": "assistant", "timestamp": _transcript_ts(10),
             "message": {"content": [_bash_tool_use("toolu_sound")]}},
        ],
    )
    isolated_dast.run("reindex")
    session_registry_mod.register(
        str(run_dir.parent),
        run_id,
        session_id="parent-session",
        agent_id="sub-aborted",
        facts=session_registry_mod.SessionUpdate(
            transcript=str(isolated_dast.root / f"{run_id}-agent-never-written.jsonl")),
    )
    reconcile = isolated_dast.load_command("reconcile")
    capsys.readouterr()

    reconcile(Namespace(cmd="reconcile", run_id=run_id))

    printed = capsys.readouterr().out
    assert "NO TRANSCRIPT WRITTEN" in printed, printed
    assert f"{run_id}-agent-never-written.jsonl" in printed, printed
    assert "OK (or no transcript registered)." in printed, printed


def test_reconcile_refuses_to_answer_ok_for_a_transcript_it_could_not_read(isolated_dast, capsys):
    """`reconcile` answers one question — does this run's log hold what the run did — and a transcript
    it could not read is the evidence that question is answered against.

    Before the damaged transcript the same run answers OK and returns; after it the command names the
    file, says the count it did reach was not compared, and exits non-zero.
    """
    run_id = "reconcile-unreadable-run"
    run_dir = _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=_attested_check(),
        activity_rows=[_logged_bash_row(1, 10, "toolu_sound")],
        transcript_rows=[
            {"type": "assistant", "timestamp": _transcript_ts(10),
             "message": {"content": [_bash_tool_use("toolu_sound")]}},
        ],
    )
    isolated_dast.run("reindex")
    reconcile = isolated_dast.load_command("reconcile")
    capsys.readouterr()

    reconcile(Namespace(cmd="reconcile", run_id=run_id))

    assert "OK (or no transcript registered)." in capsys.readouterr().out

    damaged = isolated_dast.root / f"{run_id}-damaged.jsonl"
    damaged.write_text(
        "{ this line is not json\n"
        + json.dumps({"type": "assistant", "timestamp": _transcript_ts(20),
                      "message": {"content": [_bash_tool_use("toolu_damaged")]}}) + "\n",
        encoding="utf-8")
    session_registry_mod.register(
        str(run_dir.parent),
        run_id,
        session_id="damaged-session",
        facts=session_registry_mod.SessionUpdate(transcript=str(damaged)),
    )

    with pytest.raises(SystemExit) as refused:
        reconcile(Namespace(cmd="reconcile", run_id=run_id))

    printed = capsys.readouterr().out
    assert refused.value.code == 1, printed
    assert damaged.name in printed, printed
    assert "1 call(s) counted across the transcripts that could be read, not compared" in printed, printed
    assert "OK (or no transcript registered)." not in printed, printed


def test_the_stamped_row_settles_a_repeated_call_whichever_order_it_arrives_in(isolated_dast):
    """One call carried by two rows: the trail must record the command the platform sent, and the
    stamped assistant row is that record — the repeat is a copy of it.

    Both orders are asserted and so is the gap case, because the stamp and the command are read off
    the same row and a rule keyed on either alone gets one of them wrong: freezing an empty command
    when the stamped row arrives first, or letting an unstamped repeat overwrite the real one when it
    does not. The published command is what a repro step quotes, so a wrong one is a trail that says
    the run did something other than what it did.
    """
    def _call(command, *, stamped):
        block = dict(_bash_tool_use("toolu_one"), input={"command": command} if command else {})
        row = {"type": "assistant" if stamped else "api-request-blob", "message": {"content": [block]}}
        return row | {"timestamp": _transcript_ts(10)} if stamped else row

    full, abbreviated = "curl -ks https://probe.example.test/login", "curl …"
    stamp = _transcript_ts(10)
    cases = {
        "stamped first": ([_call(full, stamped=True), _call(abbreviated, stamped=False)], stamp),
        "repeat first": ([_call(abbreviated, stamped=False), _call(full, stamped=True)], stamp),
        # The stamped row carried no command, so the repeat's fills the gap rather than the call
        # being published with none.
        "stamped row carries none": ([_call("", stamped=True), _call(full, stamped=False)], stamp),
        # No stamped row at all: the first repeat to carry a command holds it, so a later one cannot
        # overwrite it. The call stays unstamped, which is what keeps it inside the run window.
        "no stamped row": ([_call(full, stamped=False), _call(abbreviated, stamped=False)], ""),
    }
    for name, (rows, expected_ts) in cases.items():
        transcript = isolated_dast.root / f"{name.replace(' ', '-')}.jsonl"
        transcript.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

        calls = transcript_reader_mod.shell_calls(str(transcript))

        assert [(call.ts, call.command) for call in calls] == [(expected_ts, full)], name


def test_a_call_no_row_stamps_is_counted_rather_than_dropped(isolated_dast):
    """The deliberate direction of the window's bias, stated as a test so it cannot be reversed by
    accident. A call the transcript never stamps cannot be placed, and the reconciliation counts it:
    an unplaceable call is still a call the hook's log has to account for, and dropping it would move
    the check toward reporting a lost firing as OK.
    """
    run_id = "unstamped-call-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=_attested_check(),
        activity_rows=[_logged_bash_row(1, 10, "toolu_logged")],
        transcript_rows=[{"type": "api-request-blob", "message": {"content": [_bash_tool_use("toolu_unstamped")]}}],
    )
    runtime = isolated_dast.load_runtime()

    assert audit_runtime_mod.transcript_reconciliation(runtime.layout.runs_dir, run_id).calls == 1


def test_a_tool_use_block_with_no_id_is_not_counted(isolated_dast):
    """The reader identifies a call by the platform's `tool_use.id`, and a block without one cannot be
    told from a repeat of a call already counted. Counting it is worse than dropping it: the logged
    side dedupes on the same id (`activity_writer._is_duplicate` treats an empty one as never seen),
    so reconciliation would append that row again on every pass. This pins the trade rather than
    leaving it to be rediscovered from a count that does not add up.
    """
    run_id = "unidentified-call-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=_attested_check(),
        activity_rows=[_logged_bash_row(1, 10, "toolu_identified")],
        transcript_rows=[
            {"type": "assistant", "timestamp": _transcript_ts(10),
             "message": {"content": [_bash_tool_use("toolu_identified")]}},
            {"type": "assistant", "timestamp": _transcript_ts(20),
             "message": {"content": [{"type": "tool_use", "name": "Bash"}]}},
        ],
    )
    runtime = isolated_dast.load_runtime()

    assert audit_runtime_mod.transcript_reconciliation(runtime.layout.runs_dir, run_id).calls == 1


def test_the_transcript_count_is_not_deflated_to_what_the_log_holds(isolated_dast):
    """The repeat-tolerant count must not become a tolerant count: four calls ran and one was logged,
    and the count has to say four. This is the half of the reconciliation that can only ever be
    weakened — a count clamped to the logged number, or one that skips a call the log has no row for,
    reports a healthy run while the hook is losing firings.

    Driven through `cmd_audit` rather than the `audit` command, because that command reconciles the
    transcript into the log first and so repairs the very gap under test. A gap that survives
    reconciliation is what the audit refuses on, and what its FAIL line has to describe.
    """
    run_id = "lost-firings-run"
    executed = [_bash_tool_use(f"toolu_{index}") for index in range(4)]
    _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=_attested_check(),
        activity_rows=[_logged_bash_row(1, 10, "toolu_0")],
        transcript_rows=[
            {"type": "assistant", "timestamp": _transcript_ts(10 + index), "message": {"content": [block]}}
            for index, block in enumerate(executed)
        ] + [{"type": "api-request-blob", "message": {"content": executed}}],
    )
    runtime = isolated_dast.load_runtime()
    isolated_dast.run("reindex")

    assert audit_runtime_mod.transcript_reconciliation(runtime.layout.runs_dir, run_id).calls == 4

    printed = io.StringIO()
    with contextlib.redirect_stdout(printed), pytest.raises(SystemExit) as exited:
        audit_runtime_mod.cmd_audit(
            Namespace(run_id=run_id, target="twostand", fix=False, json=False),
            layout=runtime.layout,
            history_db=runtime.history_db(),
            load_spec=runtime.load_spec,
            known_families=lambda: (),
        )

    assert exited.value.code == 1
    assert (
        "transcript has 4 run-window Bash calls but only 1 logged "
        "— the hook missed firings and transcript reconciliation did not record them"
    ) in printed.getvalue(), printed.getvalue()


def test_canary_selfcheck_arms_then_verifies_ok(isolated_dast):
    """E3: one subcommand, two separate tool calls — no token to invent or repeat."""
    isolated_dast.run("init")
    run_id = "canary-selfcheck-ok"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    armed = isolated_dast.run("canary-selfcheck", run_id, check=False)
    assert armed.returncode == 0
    assert "ARMED" in armed.stdout

    # Simulate the PostToolUse hook having logged the arm call itself.
    (run_dir / "activity.jsonl").write_text(
        json.dumps({"seq": 1, "command": f"dast canary-selfcheck {run_id}"}) + "\n",
        encoding="utf-8",
    )

    verified = isolated_dast.run("canary-selfcheck", run_id, check=False)
    assert verified.returncode == 0
    assert "CANARY-SELFCHECK OK" in verified.stdout
    assert not (run_dir / ".canary_selfcheck_armed").exists()


def test_canary_selfcheck_fails_when_logging_is_dead(isolated_dast):
    isolated_dast.run("init")
    run_id = "canary-selfcheck-dead"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    isolated_dast.run("canary-selfcheck", run_id, check=False)
    # No activity.jsonl written at all — the hook never fired.
    result = isolated_dast.run("canary-selfcheck", run_id, check=False)

    assert result.returncode == 3
    assert "CANARY-SELFCHECK FAIL" in result.stdout


def _valid_aist_envelope():
    return {
        "name": "DAST", "type": "DAST Autonomous Scan",
        "dast_run_metadata": {"source_commits": {"app": "a" * 40}},
        "findings": [{
            "title": "Cross-tenant BOLA", "severity": "High", "description": "redacted",
            "unique_id_from_tool": "AUTHZ-bookmark-toy-owner-check",
            "references": "https://triage.example.invalid/twostand/x.html",
        }],
    }


def test_aist_report_gate_accepts_clean_scan_with_source_audit_metadata(isolated_dast):
    import os

    runtime = isolated_dast.load_runtime()
    run_id = "gateway-run-clean"
    run_dir = os.path.join(runtime.layout.runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "integration-context.json"), "w", encoding="utf-8") as handle:
        handle.write('{"contract_version": "2"}')
    envelope = _valid_aist_envelope()
    envelope["findings"] = []
    with open(os.path.join(run_dir, "generic-aist-report.json"), "w", encoding="utf-8") as handle:
        json.dump(envelope, handle)

    assert audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id) == (True, True, "")


def test_the_audit_an_operator_reads_says_the_envelope_is_short(isolated_dast):
    """The gate's answer has to reach the line the operator actually reads.

    A schema-valid envelope can still omit findings; the operator must see that distinction.
    """
    isolated_dast.run("init")
    run_id = "fixture-run-partial-envelope"
    _write_run_fixture(
        isolated_dast,
        run_id,
        check_results=[_check_row(
                "Header trust candidate",
                status="safe",
                evidence_seqs="1",
                evidence_files="evidence/auto/0001.txt",
            )],
        activity_rows=[
            {
                "seq": 1, "ts": "2026-06-30T12:00:10", "tool": "Bash", "agent": "agent-1",
                "command": "curl -ks https://qa.example/api", "exit_code": 0, "out_bytes": 10,
                "out_sha1": "123456789abc", "evidence_file": "evidence/auto/0001.txt",
            },
            {
                "seq": 2, "ts": "2026-06-30T12:00:20", "tool": "Bash", "agent": "agent-1",
                "command": (
                    "python3 dast/engine/dast_engine.py check --target twostand "
                    "--item Header trust candidate --status safe"
                ),
                "exit_code": 0, "out_bytes": 10, "out_sha1": "abcdef123456",
                "evidence_file": "evidence/auto/0002.txt",
            },
        ],
    )
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "integration-context.json").write_text('{"contract_version": "2"}', encoding="utf-8")
    envelope = _valid_aist_envelope()
    envelope["dast_run_metadata"].update({
        "excluded_findings": [{"finding_ref": "agent-1", "validation_codes": ["MISSING_REQUIRED_FIELD"]}],
        "excluded_findings_total": 1,
        "excluded_findings_truncated": False,
    })
    (run_dir / "generic-aist-report.json").write_text(json.dumps(envelope), encoding="utf-8")
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert "AIST-REPORT PARTIAL" in result.stdout
    assert "1 finding(s) the run recorded are absent from the envelope" in result.stdout
    assert "AIST-REPORT OK" not in result.stdout


def test_aist_report_gate_calls_a_short_envelope_partial_rather_than_complete(isolated_dast):
    """Checking that each finding present is well formed never answers whether they are all here.

    Report incompleteness without discarding the available findings and their audit.
    """
    import os

    runtime = isolated_dast.load_runtime()
    run_id = "gateway-run-partial"
    run_dir = os.path.join(runtime.layout.runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "integration-context.json"), "w", encoding="utf-8") as handle:
        handle.write('{"contract_version": "2"}')
    envelope = _valid_aist_envelope()
    envelope["dast_run_metadata"].update({
        "excluded_findings": [{"finding_ref": "agent-1", "validation_codes": ["MISSING_REQUIRED_FIELD"]}],
        "excluded_findings_total": 1,
        "excluded_findings_truncated": False,
    })
    with open(os.path.join(run_dir, "generic-aist-report.json"), "w", encoding="utf-8") as handle:
        json.dump(envelope, handle)

    applies, ok, reason = audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id)

    assert applies is True and ok is True
    assert "1 finding(s)" in reason and "absent from the envelope" in reason


def test_the_policy_a_host_records_for_its_own_run_awaits_no_report(isolated_dast):
    """The runner writes the same file for a run nobody requested, and that run owes no envelope."""
    runtime = isolated_dast.load_runtime()
    run_id = "2026-08-20_prod_deep_console"
    runner_host.record_execution_policy(
        os.path.join(runtime.layout.runs_dir, run_id), 3, context_filename="integration-context.json")

    assert audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id) == (False, True, "")
    assert facts_mod.needs_envelope(runtime.layout.runs_dir, run_id) is False


def test_aist_report_gate_skips_non_gateway_runs(isolated_dast):
    import os

    runtime = isolated_dast.load_runtime()
    run_id = "interactive-run"
    os.makedirs(os.path.join(runtime.layout.runs_dir, run_id), exist_ok=True)

    applies, ok, reason = audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id)
    assert applies is False
    assert ok is True


def test_aist_report_gate_fails_when_report_missing(isolated_dast):
    import os

    runtime = isolated_dast.load_runtime()
    run_id = "gateway-run-missing"
    run_dir = os.path.join(runtime.layout.runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "integration-context.json"), "w", encoding="utf-8") as fh:
        fh.write('{"contract_version": "2"}')

    applies, ok, reason = audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id)
    assert applies is True
    assert ok is False
    assert "missing" in reason


def test_aist_report_gate_fails_on_malformed_json(isolated_dast):
    import os

    runtime = isolated_dast.load_runtime()
    run_id = "gateway-run-malformed"
    run_dir = os.path.join(runtime.layout.runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "integration-context.json"), "w", encoding="utf-8") as fh:
        fh.write('{"contract_version": "2"}')
    with open(os.path.join(run_dir, "generic-aist-report.json"), "w", encoding="utf-8") as fh:
        fh.write("{not json")

    applies, ok, reason = audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id)
    assert applies is True
    assert ok is False
    assert "not valid JSON" in reason


def test_aist_report_gate_fails_on_missing_required_field(isolated_dast):
    import os

    runtime = isolated_dast.load_runtime()
    run_id = "gateway-run-incomplete"
    run_dir = os.path.join(runtime.layout.runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "integration-context.json"), "w", encoding="utf-8") as fh:
        fh.write('{"contract_version": "2"}')
    envelope = _valid_aist_envelope()
    del envelope["findings"][0]["unique_id_from_tool"]
    with open(os.path.join(run_dir, "generic-aist-report.json"), "w", encoding="utf-8") as fh:
        json.dump(envelope, fh)

    applies, ok, reason = audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id)
    assert applies is True
    assert ok is False
    assert "unique_id_from_tool" in reason


def test_aist_report_gate_passes_with_valid_envelope(isolated_dast):
    import os

    runtime = isolated_dast.load_runtime()
    run_id = "gateway-run-ok"
    run_dir = os.path.join(runtime.layout.runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "integration-context.json"), "w", encoding="utf-8") as fh:
        fh.write('{"contract_version": "2"}')
    with open(os.path.join(run_dir, "generic-aist-report.json"), "w", encoding="utf-8") as fh:
        json.dump(_valid_aist_envelope(), fh)

    applies, ok, reason = audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id)
    assert (applies, ok, reason) == (True, True, "")


def test_aist_report_gate_accepts_any_non_empty_type_string(isolated_dast):
    # "type" is cosmetic on both the DAST and AIST sides (the actual scan_type is decided by
    # AIST's analyzers.yaml output_type + its dedicated parser) — the gate must never hardcode
    # one exact literal here, or it silently breaks the next time that value changes upstream,
    # exactly as it once did when the envelope moved from "Generic Findings Import" to a
    # dedicated "DAST Autonomous Scan" scan_type.
    import os

    runtime = isolated_dast.load_runtime()
    run_id = "gateway-run-any-type"
    run_dir = os.path.join(runtime.layout.runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "integration-context.json"), "w", encoding="utf-8") as fh:
        fh.write('{"contract_version": "2"}')
    envelope = _valid_aist_envelope()
    envelope["type"] = "Some Future Scan Type Name"
    with open(os.path.join(run_dir, "generic-aist-report.json"), "w", encoding="utf-8") as fh:
        json.dump(envelope, fh)

    applies, ok, reason = audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id)
    assert (applies, ok, reason) == (True, True, "")


def test_aist_report_gate_fails_on_empty_type_string(isolated_dast):
    import os

    runtime = isolated_dast.load_runtime()
    run_id = "gateway-run-empty-type"
    run_dir = os.path.join(runtime.layout.runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "integration-context.json"), "w", encoding="utf-8") as fh:
        fh.write('{"contract_version": "2"}')
    envelope = _valid_aist_envelope()
    envelope["type"] = ""
    with open(os.path.join(run_dir, "generic-aist-report.json"), "w", encoding="utf-8") as fh:
        json.dump(envelope, fh)

    applies, ok, reason = audit_runtime_mod._aist_report_gate(runtime.layout.runs_dir, run_id)
    assert applies is True
    assert ok is False


def test_cmd_audit_fails_and_reports_missing_aist_report(isolated_dast):
    isolated_dast.run("init")
    run_id = "gate-aist-missing"
    run_dir = _write_run_fixture(
        isolated_dast, run_id,
        check_results=[_vuln_check("SQLi in /api/orders")], activity_rows=[],
    )
    (run_dir / "decisions.json").write_text(
        json.dumps({
            "twostand|SQLi in /api/orders": {
                "verdict": "vuln", "summary": "…", "conclusion": "…",
                "flow": [{"seq": 1, "why": "…", "observed": "…"}], "origin": "authored",
            }
        }),
        encoding="utf-8",
    )
    (run_dir / "integration-context.json").write_text('{"contract_version": "2"}', encoding="utf-8")
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)
    assert result.returncode == 1
    assert "AIST-REPORT FAIL" in result.stdout


def test_cmd_audit_passes_with_valid_aist_report(isolated_dast):
    isolated_dast.run("init")
    run_id = "gate-aist-ok"
    # evidence_files (not evidence_seqs) backs this verdict — see
    # test_prod_validation_gate_passes_with_recorded_vuln_verdict for the same pattern —
    # so the pre-existing unbacked-verdict downgrade doesn't fail this test for an unrelated reason.
    run_dir = _write_run_fixture(
        isolated_dast, run_id,
        # A target this test owns rather than a product one: the audit now resolves the run's
        # target from its own metadata, so a fixture naming a real target inherits that spec's
        # floor and prod tier and would fail on gates this test is not about.
        target_name="probe-target",
        cve_sweep_evidenced=True,
        check_results=[_check_row(
                "SQLi in /api/orders",
                status="vuln",
                reasoning="confirmed",
                evidence_files="evidence/auto/0001.txt",
            )],
    )
    (run_dir / "decisions.json").write_text(
        json.dumps({
            "twostand|SQLi in /api/orders": {
                "verdict": "vuln", "summary": "…", "conclusion": "…",
                "flow": [{"seq": 1, "why": "…", "observed": "…"}], "origin": "authored",
            }
        }),
        encoding="utf-8",
    )
    (run_dir / "integration-context.json").write_text('{"contract_version": "2"}', encoding="utf-8")
    (run_dir / "generic-aist-report.json").write_text(json.dumps(_valid_aist_envelope()), encoding="utf-8")
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)
    assert result.returncode == 0
    assert "AIST-REPORT OK" in result.stdout


def test_a_status_outside_the_verdict_vocabulary_is_downgraded_rather_than_audited_as_one(isolated_dast):
    """A row whose status no gate can read is downgraded, not written back as audited.

    Every counter and gate past the audit compares a status LITERAL, so `"totally-made-up"` written
    `audited=1` with its value kept is a row that claims a verdict nothing downstream can see — `A144`'s
    consequence reached by a value rather than by an absence, which is `A148`. The second row is the
    near-miss case and it goes the other way: `"SAFE "` names a status this engine has, so it is normalised
    into the vocabulary and keeps its verdict rather than being thrown away with the unreadable one.
    """
    isolated_dast.run("init")
    run_id = "vocabulary-run"
    _write_run_fixture(
        isolated_dast,
        run_id,
        target_name="probe-target",
        cve_sweep_evidenced=True,
        check_results=[
            _check_row(
                "Unreadable status",
                status="totally-made-up",
                evidence_files="evidence/auto/0001.txt",
            ),
            _check_row("Near-miss spelling", status="SAFE ", evidence_files="evidence/auto/0002.txt"),
        ],
        activity_rows=[],
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", run_id, check=False)

    assert result.returncode == 1
    assert "(was 'totally-made-up', status outside the verdict vocabulary)" in result.stdout
    # The summary counts the NORMALISED status: the `"SAFE "` row keeps its verdict, so it is one
    # evidence-backed check. Counted raw it appears in no bucket at all and the three numbers do not
    # account for a row the audit passed.
    assert "backed-by-evidence: 1" in result.stdout, result.stdout
    assert dict(
        isolated_dast.db_rows(f"SELECT item,{AUDITED_STATUS_SQL} FROM check_results WHERE run_id=?", (run_id,))
    ) == {"Unreadable status": "UNVERIFIED", "Near-miss spelling": "safe"}


def test_a_run_that_never_built_its_plan_fails_its_floor_as_unknown(isolated_dast):
    """A run that stopped before plan-build owes a floor nobody knows: no spec-wide list stands in for it, and
    the audit fails it rather than holding it to every tier's rows or to none."""
    isolated_dast.run("init")
    for run_id, plan_floor in (("never-planned", None), ("planned", ())):
        _write_run_fixture(
            isolated_dast, run_id, cve_sweep_evidenced=True, plan_floor=plan_floor,
            check_results=[_check_row("A recorded verdict", status="safe", evidence_files="evidence/auto/0001.txt")],
            activity_rows=[],
        )
    isolated_dast.run("reindex")

    unplanned = isolated_dast.run("audit", "never-planned", check=False)
    planned = isolated_dast.run("audit", "planned", check=False)

    assert "FLOOR UNKNOWN FAIL" in unplanned.stdout and unplanned.returncode == 1
    assert "FLOOR UNKNOWN" not in planned.stdout and "FLOOR OK" in planned.stdout


def test_a_generated_floor_is_still_a_floor_the_run_is_held_to(isolated_dast):
    """A run whose worklist its own plan-build materialised is held to those rows, whatever its scenario.

    `floor_check_ids` reads the plan first and the spec second, so both kinds of scenario already have an
    answer: a static floor equals the spec's `required_checks[]`, and a generated one is the
    `NET-<asset>-<skill>` rows the plan wrote. Asking the scenario instead — via
    `AuditRequirements.static_floor` — held a network-scenario run to nothing at all while `audit_done`
    still went true, so unprobed assets were booked as covered and the next run's slice skipped them.

    Both runs here record a verdict under a check_id that is NOT in their plan's floor, so each is short by
    exactly one row; they differ only in scenario. A gate conditional on the scenario passes one of them.
    """
    import json as _json

    isolated_dast.run("init")
    for run_id, target_name in (("floor-static", "twostand"), ("floor-generated", "estate")):
        run_dir = _write_run_fixture(
            isolated_dast,
            run_id,
            target_name=target_name,
            cve_sweep_evidenced=True,
            check_results=[_check_row(
                "A recorded verdict", status="safe", target=target_name,
                check_id="SOMETHING-ELSE", evidence_files="evidence/auto/0001.txt",
            )],
            activity_rows=[],
        )
        plan_dir = run_dir / "plan"
        plan_dir.mkdir(parents=True, exist_ok=True)
        (plan_dir / "check-plan.json").write_text(
            _json.dumps({"built_at": "2026-08-20T00:00:00Z", "floor": [{"id": "FLOOR-1", "skill": "checks:auth"}]}),
            encoding="utf-8",
        )
        isolated_dast.run("reindex")

        result = isolated_dast.run("audit", run_id, check=False)

        assert "FLOOR FAIL" in result.stdout, f"{target_name}: the plan's floor row was not gated on\n{result.stdout}"
        assert "FLOOR-1" in result.stdout, f"{target_name}: the failing row is not named"
        assert result.returncode == 1


def test_the_prod_verdict_is_owed_only_when_the_scenario_asks_and_the_target_can_answer(isolated_dast):
    """Both halves of the prod-validation gate, each varied alone against the real scenarios.

    The scenario decides whether a confirmed finding owes re-validation on a second environment; the
    target decides whether there is one to record it against. Requiring either alone fails a run for a
    verdict it cannot give, or lets one through that owes it — and on a network estate both operands are
    False together, so a case driven only through it holds neither.
    """
    registered_target(isolated_dast, "twostand")
    registered_target(isolated_dast, "estate")
    runtime = isolated_dast.load_runtime()
    applies = audit_runtime_mod.prod_validation_applies

    def requirements_for(spec):
        """The scenario's own requirements, through the registry every caller resolves them by."""
        return scenarios_registry.resolve(
            scenarios_registry.scenario_type_for(spec.to_dict())
        ).audit_requirements()

    with_tier, without_tier = runtime.load_spec("twostand"), runtime.load_spec("estate")
    source_driven, network = requirements_for(with_tier), requirements_for(without_tier)
    assert source_driven.prod_validation is True and network.prod_validation is False, (
        "this case rests on the two SCENARIOS differing about production; they no longer do"
    )

    assert applies(source_driven, with_tier) is True
    # The scenario asks, the target cannot answer — no PRODVAL row is recordable, so none is owed.
    assert applies(source_driven, without_tier) is False
    # The target could answer, the scenario does not ask.
    assert applies(network, with_tier) is False
    assert applies(network, without_tier) is False
    # A run whose spec cannot be resolved owes nothing, because there is no tier to record against.
    assert applies(source_driven, None) is False


def test_the_audit_says_what_it_lost_when_the_subagent_ingest_fails(isolated_dast, monkeypatch, capsys):
    """A run may still audit when the backfill fails; it may not audit without saying so.

    The ingest is the safety net that attributes a subagent's probes to the verdicts it recorded. When it
    fails silently, every one of those verdicts downgrades to `UNVERIFIED` and the run fails a gate for a
    reason nothing in its output names — which is the class this repository has already paid for once on
    the report path.
    """

    def explode(_layout, _run_id):
        raise PermissionError("/runs/x/.activity.lock")

    monkeypatch.setattr(agent_ingest_mod, "ingest_run_transcripts", explode)
    capsys.readouterr()
    try:
        isolated_dast.load_command("audit")(Namespace(run_id="no-such-run", target=None))
    except SystemExit:
        pass
    out = capsys.readouterr().out

    assert "subagent ingest skipped: PermissionError: /runs/x/.activity.lock" in out, out
    assert "UNVERIFIED" in out, "the message does not say what the failure costs"


def test_the_prod_validation_summary_says_why_a_pending_finding_is_final(isolated_dast, capsys):
    """Three outcomes, three sentences — because the reason a pending finding is final differs.

    Two facts decide this and they are not the same question: the scenario decides whether a prod verdict is
    owed, the target whether it declares a prod endpoint where one can be recorded. A target without such an
    endpoint (for example an external read-only estate) must not be described as though its tested host
    were production. A source finding already recorded on a declared prod endpoint is removed from this
    pending summary by the per-finding cross-validation rule.

    The third branch is unreachable from the shipped specs — it needs a prod tier under a scenario that
    declines prod validation, and no target declares that pairing — so it is exercised here directly rather
    than through a run. That is what the conjunction now permits, which is why the branch exists.
    """
    pending = audit_runtime_mod.ProdValidationAssessment.model_validate(
        {
            "findings": 1,
            "counts": {"prod-vulnerable": 0, "prod-safe": 0, "prod-not-validated": 0, "pending": 1},
            "gaps": ["a finding"],
            "items": [],
        }
    )

    def summary(required, has_tier):
        capsys.readouterr()
        audit_runtime_mod._print_prod_validation_summary(pending, required, has_tier)
        return capsys.readouterr().out

    assert "Phase 7b requires a prod verdict" in summary(True, True)
    assert "declares no production endpoint" in summary(False, False)
    scenario_declined = summary(False, True)
    assert "scenario does not require one" in scenario_declined
    assert "declares no production endpoint" not in scenario_declined, (
        "a run whose scenario declined the verdict is told its target has no prod endpoint, a different claim"
    )


def test_only_a_verdict_naming_the_target_itself_fails_the_run(isolated_dast):
    """A finding recorded against the program name is on no asset, so no later run can tell whether it is on
    the surface that run selected. The run that records it is the only place with the answer.

    An asset the pool does not hold is reported and not gated: the run may have found it mid-sweep, or the
    pool may be older than the run. Failing those would leave a recorder one way out — attach the finding to
    some pooled asset it is not on — and that wrong asset is what later runs settle out of scope forever.
    """
    import json as _json
    import os

    isolated_dast.run("init")
    # Addressed through the engine's own resolver: the recon directory is the product's, not a name a
    # test may spell for itself.
    pool = assets_mod.pool_file(isolated_dast.env["DAST_OPERATOR_WORKSPACE"])
    os.makedirs(os.path.dirname(pool), exist_ok=True)
    with open(pool, "w") as fh:
        _json.dump({"all": ["real.example.com"], "domains": ["real.example.com"], "ips": []}, fh)

    outcomes = {}
    for run_id, target_name, recorded_target, asset, status in (
        ("asset-named", "estate", "https://real.example.com/admin", "real.example.com", "safe"),
        ("asset-missing", "estate", "estate", "", "safe"),
        ("asset-unpooled", "estate", "found-mid-run.example.com", "", "safe"),
        # A row that makes no claim is outside the gate, so a run cannot be failed for not naming an asset
        # it never tested — the pressure that would otherwise produce a wrong asset.
        ("not-tested-row", "estate", "estate", "", "not-tested"),
        ("single-host", "twostand", "twostand", "", "safe"),
    ):
        _write_run_fixture(
            isolated_dast,
            run_id,
            target_name=target_name,
            cve_sweep_evidenced=True,
            check_results=[{"asset": asset, **_check_row(
                "anonymous upload", status=status, target=recorded_target,
                evidence_files="evidence/auto/0001.txt",
            )}],
            activity_rows=[],
        )
        isolated_dast.run("reindex")
        outcomes[run_id] = isolated_dast.run("audit", run_id, check=False)

    assert "ASSET FAIL" in outcomes["asset-missing"].stdout
    assert "anonymous upload" in outcomes["asset-missing"].stdout
    assert outcomes["asset-missing"].returncode == 1
    # The URL form the contract permits places on its host, so this run differs from the failing one only in
    # which asset its verdict named — the exit code carries the gate rather than some other one.
    assert "ASSET OK" in outcomes["asset-named"].stdout
    assert outcomes["asset-named"].returncode == 0
    assert "ASSET UNPLACED" in outcomes["asset-unpooled"].stdout
    assert outcomes["asset-unpooled"].returncode == 0
    assert "ASSET" not in outcomes["single-host"].stdout
    assert "ASSET FAIL" not in outcomes["not-tested-row"].stdout
    assert outcomes["not-tested-row"].returncode == 0


def test_a_run_whose_target_cannot_be_resolved_fails_instead_of_crashing(isolated_dast):
    """The audit's own failure path: a run holding a plan but no resolvable target skips every target-scoped
    gate, so it must say so and fail rather than raise while trying to report why.
    """
    import json as _json

    isolated_dast.run("init")
    run_dir = _write_run_fixture(
        isolated_dast, "no-target", target_name="", cve_sweep_evidenced=True,
        check_results=[_check_row(
                "a recorded verdict",
                status="safe",
                target="somewhere",
                evidence_files="evidence/auto/0001.txt",
            )],
        activity_rows=[],
    )
    plan_dir = run_dir / "plan"
    plan_dir.mkdir(parents=True, exist_ok=True)
    (plan_dir / "check-plan.json").write_text(
        _json.dumps({"built_at": "2026-06-30T00:00:00Z", "floor": []}), encoding="utf-8")
    isolated_dast.run("reindex")

    result = isolated_dast.run("audit", "no-target", check=False)

    assert "TARGET UNRESOLVED FAIL" in result.stdout
    assert result.returncode == 1


@pytest.mark.parametrize(("answered", "passes"), [(("R-1", "R-2"), True), (("R-1",), False)])
def test_a_re_test_passes_its_audit_on_its_answers_alone_and_fails_on_a_missing_one(isolated_dast, answered, passes):
    """Its findings were researched, verified and reported by the run that found them; what it owes is an
    answer to each."""
    isolated_dast.run("init")
    run_id = "2026-06-30_retest"
    run_dir = _write_run_fixture(isolated_dast, run_id, target_name="probe-target", check_results=[
        {**_check_row(f"Finding {row}", status="inconclusive", reasoning="the stand was down",
                      evidence_files="evidence/auto/0001.txt"), "check_id": row} for row in answered])
    write_check_plan(run_dir, retest=[
        {"id": row, "item": f"Finding {row}", "origin": "retest"} for row in ("R-1", "R-2")])
    write_sealed_launch(isolated_dast.history_dir / "runs", run_id, target="probe-target",
                        prepared={"run_type": "retest"})
    isolated_dast.run("reindex")

    audited = isolated_dast.run("audit", run_id, check=False)

    assert (audited.returncode == 0) is passes, audited.stdout
    assert ("R-2" in audited.stdout) is not passes
