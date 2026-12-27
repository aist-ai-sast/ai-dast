"""The read-only workflow status, and the workflow commands that settle and drive a run.

Every run here is armed by the operator's own commands — `snapshot` and `plan-build` against a target spec
stated below — and moved forward only through the engine's writers, so what the status reports is what
those writers left behind.
"""

import hashlib
import json
import shutil

import pytest
from dastlib import kernel
from dastlib.domain.workflow_models import AGENT_EXECUTION_VERSION, ScopePublication, ScopeRelation, WorkflowJob
from dastlib.recon import collector
from dastlib.run import activity_writer
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import launch_authority
from dastlib.workflow.store import JobInvalid, WorkflowRunInvalid, WorkflowStore

TARGET = "workflow-source"
RUN = "2026-08-01_qa_deep_workflow-source"
HOST = "https://qa.example.test"

#: A single-tier black-box target: one fixed host, one required check, one exploration skill. The plan the
#: engine builds from it therefore has exactly two rows, `AUTHN` and `XPL-xss`.
SPEC = f"""\
name: {TARGET}
description: Synthetic black-box web target for the workflow status cases.
component_type: spa-frontend
product_family: workflow
environments:
  default_tier: qa
  qa: {{rules: controlled-write, addresses: {{app: "{HOST}"}}}}
auth:
  methods:
    - {{id: form-login, type: form}}
  accounts:
    - {{ref: workflow-user, role: "standard user"}}
schema_urls: {{}}
assets:
  - id: app
    required_checks:
      - {{id: AUTHN, skill: auth, scope: "login/session handling"}}
    explore:
      - {{id: XPL-xss, skill: xss, scope: "reflected/stored in app inputs"}}
"""

PLAN_ROWS = ("AUTHN", "XPL-xss")
DEGRADABLE_GATE = "blackbox:aws-sso-login"

#: The same target with source, which is what makes it a source-driven one — the scenario a dispatcher may
#: drive unattended. Its repository is not checked out, so arming it pins no revision.
SOURCE_TARGET = "workflow-service"
SOURCE_RUN = "2026-08-01_qa_deep_workflow-service"
SOURCE_SPEC = SPEC.replace(f"name: {TARGET}", f"name: {SOURCE_TARGET}") + """\
sources:
  - {repo: workflow-service, path: ., role: "service source"}
"""


def _writing_store(runs_dir):
    """A store that settles jobs: a result is redacted at the write, so a writer carries the redactor."""
    return WorkflowStore(str(runs_dir), redactor=ProjectRedactor((), ()))


def _runs(isolated_dast):
    return str(isolated_dast.history_dir / "runs")


def _armed(isolated_dast, run_id=RUN, *, target=TARGET, spec=SPEC):
    """`init`, the target, then `snapshot` and `plan-build` — a run as an operator arms it, at phase 2."""
    isolated_dast.run("init")
    isolated_dast.add_target(target, spec)
    return isolated_dast.arm(run_id, target, tier="qa", env_rules="controlled-write")


def _settle(isolated_dast, run_id, check_id, status="safe", item=None):
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", HOST, "--item", item or check_id, "--check-id", check_id,
        "--status", status, "--reasoning", f"{check_id} exercised",
    )


def _collect_recon(isolated_dast, monkeypatch, run_id=RUN, *, target=TARGET, scenario_type="blackbox"):
    """Phase 0 research through its own writers: the passive collector, then `set-recon`.

    The collector's process edge is closed — no index client is installed and no public resolver answers —
    so it records each source as unavailable and contacts nothing.
    """
    monkeypatch.setattr(collector.shutil, "which", lambda _name: None)
    monkeypatch.setattr(collector.internet_view_mod, "resolve_public", lambda _name: ([], []))
    collector.collect(
        runs_dir=_runs(isolated_dast), run_id=run_id, target=target, scenario_type=scenario_type,
        hosts=(HOST,), redactor=ProjectRedactor((), ()),
    )
    recon = isolated_dast.root / "recon.json"
    recon.write_text(
        json.dumps({
            "target": "qa.example.test",
            "summary": "The login page is the only unauthenticated surface",
            "observations": [{"surface": "/login", "kind": "page", "detail": "form login, no captcha"}],
        }),
        encoding="utf-8",
    )
    isolated_dast.run("set-recon", run_id, "--file", str(recon))


def _finished(isolated_dast, monkeypatch, run_id=RUN, *, unsettled=()):
    """A run every obligation of which is met: both plan rows checked, Phase 0 research stored, and the
    handlers through phase 9 recorded. A row named in `unsettled` is left pending."""
    run_dir = _armed(isolated_dast, run_id)
    for check_id in PLAN_ROWS:
        if check_id not in unsettled:
            _settle(isolated_dast, run_id, check_id)
    _collect_recon(isolated_dast, monkeypatch, run_id)
    isolated_dast.run(
        "state-set", run_id, "--phase", "9", "--runbook-done", "true", "--change-analysis-done", "true",
        "--audit-done", "true",
    )
    return run_dir


def _launch(isolated_dast, run_id, launch):
    """The two Phase 0 launch artifacts — the launch record and the frozen spec — and the launch's seal.

    Their one writer is the Phase 0 bootstrap, which resolves stands and raises the connection; here the
    launch states only what each case needs, the frozen spec is the target's own as the product loader
    reads it, and the seal is the engine's.
    """
    work = isolated_dast.history_dir / "runs" / run_id / "work"
    kernel.jdump(str(work / "launch.json"), launch)
    kernel.jdump(str(work / "target-spec.json"), isolated_dast.load_runtime().load_spec(launch["target"]).to_dict())
    launch_authority.seal(_runs(isolated_dast), run_id, launch, database_path=str(isolated_dast.db_path))


def _logged(isolated_dast, run_id, command, output):
    """One activity row through the activity log's writer, returning its seq."""
    appended = activity_writer.append(
        _runs(isolated_dast), run_id,
        activity_writer.ActivityRow(
            ts="2026-08-01T10:00:00Z", agent="main", command=command, exit_code=0, output=output),
        evidence_text=f"$ {command}\n\n{output}",
    )
    assert appended.appended
    return appended.seq


@pytest.mark.integration
def test_required_dynamic_child_keeps_a_terminal_legacy_run_open(isolated_dast, monkeypatch):
    _finished(isolated_dast, monkeypatch)
    store = _writing_store(isolated_dast.history_dir / "runs")
    assert store.status(RUN).completion.complete is True
    parent = store.add_job(
        RUN,
        WorkflowJob(
            job_id="late-lead",
            phase="8",
            objective="Investigate a lead found while the phase was closing",
            origin="agent",
            agent_contract="research",
            agent_execution_version=1,
        ),
    )
    parent_claim = store.claim(RUN, "agent", job_id=parent.job_id)
    store.complete(RUN, parent.job_id, parent_claim.claim_token, {"outcome": "settled", "detail": "lead found"})
    store.add_job(
        RUN,
        WorkflowJob(
            job_id="late-required-validation",
            phase="8",
            purpose="validate",
            objective="Independently validate the late lead",
            parent_job_id=parent.job_id,
            origin="agent",
            required=True,
            agent_contract="verify",
            agent_execution_version=1,
        ),
    )

    status = store.status(RUN)

    assert status.completion.required_jobs_open == 1
    assert status.completion.complete is False


def _curated_finding(item):
    return {
        "target": TARGET,
        "title": "Session fixation on login",
        "asset": HOST,
        "severity": {"label": "High", "score": 8.1, "cvss_vector": "CVSS:3.1/AV:N/AC:L"},
        "summary": "The pre-login session id survives authentication.",
        "impact": ["An attacker who plants a session id rides the victim's login."],
        "steps": [
            {"action": "Log in with a planted id", "request": "POST /login", "expect": "same id", "from_seqs": [1]},
        ],
        "evidence": [{"label": "Response", "snippet": "Set-Cookie unchanged across login"}],
        "prod_status": "prod-not-validated",
        "remediation": "Rotate the session id at login.",
        "references": ["CWE-384"],
        "cwe": 384,
        "endpoints": [{"protocol": "https", "host": "qa.example.test", "path": "login"}],
        "source_item": item,
    }


def _inconclusive_finding(item):
    return {
        "target": TARGET,
        "title": "Reflected input in the search page, unconfirmed in a browser",
        "asset": HOST,
        "confidence": "medium",
        "severity_estimate": "Medium",
        "summary": "The search term is reflected unescaped; execution was not observed.",
        "business_impact": ["Script in a victim's session if it executes."],
        "why_not_confirmed": "No browser was available to observe execution.",
        "blocking_precondition": ["A headless browser on the run host"],
        "cwe": 79,
        "endpoints": [{"protocol": "https", "host": "qa.example.test", "path": "search"}],
        "source_item": item,
    }


@pytest.mark.integration
def test_workflow_status_cli_reloads_the_same_machine_status_after_a_crash(isolated_dast):
    """The findings assertion is what proves the CLI row binds the report tree: without it the command
    reads 0/0 for a run with stored findings and every other assertion here still passes."""
    _armed(isolated_dast)
    seq = str(_logged(isolated_dast, RUN, "curl -i https://qa.example.test/login", "HTTP 302"))
    isolated_dast.run(
        "check", "--run-id", RUN, "--target", HOST, "--item", "AUTHN: session fixation", "--check-id", "AUTHN",
        "--status", "vuln", "--evidence-seqs", seq, "--reasoning", "the id survives login",
    )
    isolated_dast.run(
        "check", "--run-id", RUN, "--target", HOST, "--item", "XPL-xss: search reflection", "--check-id",
        "XPL-xss", "--status", "inconclusive", "--evidence-seqs", seq, "--reasoning", "execution not observed",
    )
    confirmed = isolated_dast.root / "confirmed.json"
    confirmed.write_text(json.dumps(_curated_finding("AUTHN: session fixation")), encoding="utf-8")
    isolated_dast.run("set-finding", RUN, "--file", str(confirmed))
    lead = isolated_dast.root / "lead.json"
    lead.write_text(json.dumps(_inconclusive_finding("XPL-xss: search reflection")), encoding="utf-8")
    isolated_dast.run("set-inconclusive-finding", RUN, "--file", str(lead))

    first = isolated_dast.run("workflow-status", RUN, "--json")
    second = isolated_dast.run("workflow-status", RUN, "--json")

    assert json.loads(first.stdout) == json.loads(second.stdout)
    assert json.loads(first.stdout)["completion"]["complete"] is False
    assert "scenario postconditions are incomplete" in json.loads(first.stdout)["completion"]["reasons"]
    assert json.loads(first.stdout)["findings"] == {"confirmed": 1, "inconclusive": 1}
    assert json.loads(first.stdout)["scenario_type"] == "blackbox"


@pytest.mark.integration
def test_the_machine_status_carries_every_field_even_where_a_run_recorded_nothing(isolated_dast):
    """A launcher reads a zero, never a missing key: the projection is computed in full, so a section a
    run never recorded is emitted with its defaults rather than dropped. A freshly armed run has recorded
    no coverage and stored no finding."""
    _armed(isolated_dast)

    payload = json.loads(isolated_dast.run("workflow-status", RUN, "--json").stdout)

    assert payload["coverage"] == {
        "unit": "",
        "discovered": 0,
        "reachable": 0,
        "analysed": 0,
        "planned": 0,
        "analysed_names": [],
        "beyond_plan_names": [],
    }
    assert payload["findings"] == {"confirmed": 0, "inconclusive": 0}


@pytest.mark.integration
def test_shadow_status_is_read_only_and_a_torn_legacy_write_is_refused(isolated_dast):
    run_dir = _armed(isolated_dast)
    store = WorkflowStore(_runs(isolated_dast))
    lock = "work/.lifecycle.lock"

    def tree_digest():
        return {
            path.relative_to(run_dir).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(run_dir.rglob("*"))
            if path.is_file()
        }

    before = tree_digest()
    before.pop(lock, None)
    store.status(RUN)
    store.status(RUN)
    after = tree_digest()
    assert after.pop(lock) == hashlib.sha256(b"").hexdigest()
    assert after == before

    (run_dir / "run-state.json").write_text('{"phase": "9"')
    with pytest.raises(WorkflowRunInvalid):
        store.status(RUN)
    assert not (run_dir / "workflow-state.json").exists()


@pytest.mark.integration
def test_completion_waits_for_a_plan_row_nothing_has_settled(isolated_dast, monkeypatch):
    """An unsettled plan row keeps a run open even once every handler and job is done.

    It is the scenario's own postcondition, so it reports as that one factor and not also as an open job —
    one cause, one unmet obligation.
    """
    _finished(isolated_dast, monkeypatch, unsettled=("XPL-xss",))

    status = WorkflowStore(_runs(isolated_dast)).status(RUN)

    assert status.plan.pending == 1
    assert status.completion.complete is False
    assert status.completion.scenario_postconditions_complete is False
    assert status.completion.required_jobs_open == 0
    assert status.completion.reasons == ["scenario postconditions are incomplete"]


@pytest.mark.integration
def test_a_degraded_gate_is_reported_without_holding_the_run_open(isolated_dast, monkeypatch):
    """`gate-degraded` is the one command that records a gate outcome, and a gate a run passed by
    degrading is a finished gate: it belongs in the operator's view of the run, not in what blocks it."""
    _finished(isolated_dast, monkeypatch)
    _launch(isolated_dast, RUN, {"version": 1, "run_id": RUN, "target": TARGET, "mode": "attended",
                                 "phase_0_prepared": True})
    isolated_dast.run(
        "gate-degraded", RUN, "--gate", DEGRADABLE_GATE, "--detail", "no AWS session was available",
    )

    status = WorkflowStore(_runs(isolated_dast)).status(RUN)

    assert [(row.gate, row.detail) for row in status.gates] == [
        (DEGRADABLE_GATE, "no AWS session was available")
    ]
    assert status.completion.complete is True


@pytest.mark.integration
def test_a_blocked_plan_row_is_counted_and_names_the_run_s_outcome(isolated_dast):
    """`outcome` is what a launcher branches on, and a run holding a blocked row is neither running nor
    complete. The per-status counts are the same answer in detail, so both are read from one row."""
    _armed(isolated_dast)
    isolated_dast.run("plan-mark", RUN, "--section", "explore", "--id", "XPL-xss", "--status", "blocked")

    status = WorkflowStore(_runs(isolated_dast)).status(RUN)

    assert status.plan.blocked == 1
    assert status.outcome == "blocked"
    assert status.completion.complete is False


@pytest.mark.integration
def test_workflow_status_refuses_a_missing_run_with_query_exit_code(isolated_dast):
    result = isolated_dast.run("workflow-status", "missing-run", "--json", check=False)

    assert result.returncode == 3
    assert result.stdout == ""
    assert "not found" in result.stderr


@pytest.mark.integration
def test_a_run_scenario_is_read_from_the_spec_the_run_was_armed_with(isolated_dast):
    """The run's own armed copy answers, so the type is the one it ran under even after the registry
    spec changes. A run whose snapshot never wrote one falls back to the spec as it stands today."""
    run_dir = _armed(isolated_dast)
    armed_path = run_dir / "snapshot" / "target-spec.armed.json"
    runs_dir = _runs(isolated_dast)

    from_armed_spec = WorkflowStore(runs_dir).status(RUN).scenario_type

    armed_path.unlink()

    class _CurrentSpec:
        @staticmethod
        def to_dict():
            return {"scenario_type": "network"}

    fallback = WorkflowStore(runs_dir, load_spec=lambda _name: _CurrentSpec()).status(RUN)

    assert from_armed_spec == "blackbox"
    assert fallback.scenario_type == "network"
    assert WorkflowStore(runs_dir).status(RUN).scenario_type == ""


@pytest.mark.integration
def test_a_torn_armed_spec_costs_the_scenario_name_and_not_the_status(isolated_dast, monkeypatch):
    """A run interrupted mid-write leaves that file truncated. It answers one field, so reading it strictly
    would make an unreadable spec refuse the whole status."""
    run_dir = _finished(isolated_dast, monkeypatch)
    armed_path = run_dir / "snapshot" / "target-spec.armed.json"
    armed_path.write_text(armed_path.read_text()[: len(armed_path.read_text()) // 2])

    status = WorkflowStore(_runs(isolated_dast)).status(RUN)

    assert status.scenario_type == ""
    assert status.completion.complete is True
    assert status.plan.total == len(PLAN_ROWS)


@pytest.mark.integration
def test_state_set_refuses_a_run_that_does_not_exist_instead_of_creating_one(isolated_dast):
    """A mistyped run id must not mint a folder, where a run's work would be recorded with nothing reading
    it. The refusal has to be the project's query code: the orchestrator halts on any non-zero, and a
    traceback is indistinguishable from an engine fault it should escalate differently."""
    result = isolated_dast.run("state-set", "no-such-run", "--phase", "8", check=False)

    assert result.returncode == 3
    assert "no-such-run" in result.stderr
    assert not (isolated_dast.history_dir / "runs" / "no-such-run").exists()


@pytest.mark.integration
def test_state_set_announces_a_phase_while_the_ledger_is_unreadable(isolated_dast):
    """A phase announcement is every phase's first engine call, and it touches no queue, so an unreadable
    ledger must not stop the run recording a phase — while a call that does carry a queue flag still
    refuses, because that one cannot be applied."""
    run_dir = _armed(isolated_dast)
    (run_dir / "work" / "jobs.json").write_text('{"jobs": [', encoding="utf-8")

    announced = isolated_dast.run("state-set", RUN, "--phase", "8", check=False)
    queued = isolated_dast.run("state-set", RUN, "--report-add", "finding-a", check=False)

    assert announced.returncode == 0
    assert json.loads((run_dir / "run-state.json").read_text())["phase"] == "8"
    assert queued.returncode == 3


@pytest.mark.integration
def test_workflow_next_refuses_a_missing_run_through_the_row_that_wires_it(isolated_dast):
    """The CLI row builds the dispatcher's arguments, and nothing else executes it — a row whose call
    does not match the engine's signature raises a TypeError that every unit test around it misses. This
    reaches the engine with a real invocation, so the wiring itself is what is under test."""
    result = isolated_dast.run("workflow-next", "no-such-run", "--json", check=False)

    assert result.returncode == 3
    assert "not found" in json.loads(result.stdout)["refusal"]
    assert "not found" in result.stderr


@pytest.mark.integration
def test_workflow_next_refuses_a_run_without_a_workflow_launch(isolated_dast):
    """A run armed by hand has no immutable workflow launch and is not adopted by the dispatcher."""
    _armed(isolated_dast)

    refused = isolated_dast.run("workflow-next", RUN, "--json", check=False)

    assert refused.returncode == 3
    assert "has no complete Phase 0 launch authority" in refused.stderr
    assert "has no complete Phase 0 launch authority" in json.loads(refused.stdout)["refusal"]
    assert not (isolated_dast.history_dir / "runs" / RUN / "work" / "results").exists()


def _driven_run(isolated_dast, monkeypatch):
    """A run in the state a dispatcher-driven one reaches by phase 8: an unattended sealed launch, the
    mechanical rows of the phases already done, a confirmed finding whose report is queued, and both core
    gates answered. Returns its id.

    Shared because two cases need the same run in the same state and differ only in what they then ask the
    dispatcher for; a second copy of this block would drift from the first.
    """
    run_id = SOURCE_RUN
    _driver_owned(isolated_dast, run_id)
    seq = _logged(isolated_dast, run_id, "curl -i https://qa.example.test/login", "HTTP 302 session id unchanged")
    _settle(isolated_dast, run_id, "AUTHN", status="vuln", item="CHANGE")
    _settle(isolated_dast, run_id, "XPL-xss")
    isolated_dast.run(
        "set-decision", run_id, "--item", "CHANGE", "--target", HOST, "--verdict", "vuln",
        "--summary", "The changed login path keeps the pre-login session",
        "--conclusion", "The session id survives authentication on the tested path.",
        "--flow", f"{seq}:the response keeps the planted session id",
    )
    _collect_recon(isolated_dast, monkeypatch, run_id, target=SOURCE_TARGET, scenario_type="source-driven")
    analysis = isolated_dast.root / "analysis.json"
    analysis.write_text(json.dumps({"summary": "The login handler changed since the previous run."}))
    isolated_dast.run("set-analysis", run_id, "--file", str(analysis))
    isolated_dast.run("state-set", run_id, "--report-add", "CHANGE")
    # What arming records, through the command that records it: the core's own gates are answered, so the
    # dispatcher drives instead of stopping for the operator's confirmation.
    for gate, given in (("connection", "direct"), ("operator-confirmation", "approved")):
        answered = isolated_dast.run("gate-answer", run_id, "--gate", gate, "--answer", given)
        assert json.loads(answered.stdout)["answer"] == given
    return run_id


def _driver_owned(isolated_dast, run_id):
    """A source-driven run under an unattended sealed launch, carrying the mechanical rows of the phases a
    dispatcher has already performed — so this dispatcher recognises the run as its own."""
    _armed(isolated_dast, run_id, target=SOURCE_TARGET, spec=SOURCE_SPEC)
    _launch(isolated_dast, run_id, {
        "version": 1,
        "run_id": run_id,
        "target": SOURCE_TARGET,
        "mode": "unattended",
        "phase_0_prepared": True,
        "prepared": {"env_rules": "full"},
    })
    # An unattended run is an integrator's request, and the context it was admitted with is the third launch
    # artifact a job's input is built from. This request registers no autonomous policy.
    kernel.jdump(str(isolated_dast.history_dir / "runs" / run_id / "integration-context.json"),
                 {"autonomous_policy": {}})
    store = _writing_store(isolated_dast.history_dir / "runs")
    for handler_id, phase in (("phase-2-selftest", "2"), ("phase-4-plan-build", "4")):
        store.add_job(
            run_id,
            WorkflowJob(
                job_id=handler_id,
                executor="engine",
                purpose="mechanical",
                objective=f"already performed: {handler_id}",
                phase=phase,
            ),
        )
        claim = store.claim(run_id, "engine", job_id=handler_id)
        store.complete(run_id, handler_id, claim.claim_token, {"outcome": "settled"})
    isolated_dast.run(
        "state-set", run_id, "--phase", "9", "--runbook-done", "true", "--change-analysis-done", "true",
        "--audit-done", "true",
    )


@pytest.mark.integration
def test_workflow_next_hands_out_the_report_job_a_run_it_drove_still_owes(isolated_dast, monkeypatch):
    """A run this dispatcher has been driving answers `RUN_AGENT` for its queued report, and no stage of
    an earlier phase runs again — the ledger's own rows are what say those phases are done."""
    isolated_dast.env["DAST_REQUIRE_DURABLE"] = "0"
    run_id = _driven_run(isolated_dast, monkeypatch)

    answer = isolated_dast.run("workflow-next", run_id, "--json", check=False)
    assert answer.returncode == 0, answer.stderr
    decision = json.loads(answer.stdout)

    assert decision["kind"] == "RUN_AGENT"
    assert decision["performed"] == [], "no stage runs again, and none runs before the work"
    # The run carries a confirmed finding, so the dispatcher also owes it the challenge its phase asks for —
    # the queued report is handed out among that work, and every item is one of the run's own verdicts
    # rather than something invented here.
    handed = {decision["work_order"]["purpose"]: decision["work_order"]["inputs"]}
    while decision["kind"] == "RUN_AGENT":
        isolated_dast.run(
            "workflow-complete",
            run_id,
            "--job",
            decision["job_id"],
            "--claim",
            decision["claim_token"],
            "--result",
            str(_settled_result(isolated_dast, run_id, decision)),
        )
        answer = isolated_dast.run("workflow-next", run_id, "--json", check=False)
        decision = json.loads(answer.stdout)
        if decision["kind"] == "RUN_AGENT":
            handed.setdefault(decision["work_order"]["purpose"], decision["work_order"]["inputs"])

    assert handed.get("report") == ["CHANGE"]
    assert set(handed) <= {"report", "validate", "custom"}


@pytest.mark.integration
def test_a_job_whose_packet_cannot_be_built_costs_that_job_and_not_the_run(isolated_dast, monkeypatch):
    """One unbuildable packet must not end a run that still has work it can do.

    The dispatcher already settles such a job terminally — it is failed, unretryable, and recorded. What
    it answers with afterwards decides the rest: a refusal exit is what the host driver ends the whole
    run on, so every remaining check is lost for one of them. `call_again` says the same thing about the
    job and leaves the run to be driven.
    """
    run_id = _driven_run(isolated_dast, monkeypatch)
    store = _writing_store(isolated_dast.history_dir / "runs")
    # A check job pointing at a plan row the plan does not carry: the packet builder refuses the exact
    # assignment, which is the same class of refusal as a methodology file it cannot read.
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="row-floor-NO-SUCH-ROW",
            agent_contract="check",
            agent_execution_version=AGENT_EXECUTION_VERSION,
            purpose="check",
            objective="Execute plan row NO-SUCH-ROW",
            inputs=["NO-SUCH-ROW"],
            plan_section="floor",
            plan_rows=["NO-SUCH-ROW"],
            required_outputs=["verdicts:inputs"],
            origin="floor",
            phase="8",
            required=False,
        ),
    )

    settled_elsewhere = 0
    for _ in range(8):
        answer = isolated_dast.run("workflow-next", run_id, "--json", check=False)
        assert answer.returncode == 0, f"the dispatcher refused to advance: {answer.stderr}"
        decision = json.loads(answer.stdout)
        if decision.get("call_again"):
            break
        if decision["kind"] != "RUN_AGENT":
            continue
        isolated_dast.run(
            "workflow-complete",
            run_id,
            "--job",
            decision["job_id"],
            "--claim",
            decision["claim_token"],
            "--result",
            str(_settled_result(isolated_dast, run_id, decision)),
        )
        settled_elsewhere += 1
    else:
        pytest.fail("the dispatcher never reached the job whose packet cannot be built")

    dead = next(row for row in store.ledger(run_id).jobs if row.job_id == "row-floor-NO-SUCH-ROW")
    assert dead.status == "failed"
    # The run kept going: the work it could still hand out was handed out, not lost with the bad job.
    assert settled_elsewhere >= 1


@pytest.mark.integration
def test_a_run_held_at_a_gate_says_so_in_the_log_the_operator_reads(isolated_dast):
    """A gate block reaches the operator, not only the host's own process log.

    The dispatch answer travels over the machine protocol, which nobody reads; the run's ledger is what
    the gateway mirrors into the operator's log stream. A run that stopped before its first job would go
    quiet there and be delivered as a failure with no findings and no reason.
    """
    isolated_dast.env["DAST_REQUIRE_DURABLE"] = "0"
    run_id = SOURCE_RUN
    _driver_owned(isolated_dast, run_id)
    isolated_dast.run("state-set", run_id, "--report-add", "CORS-1")
    # The connection is answered and the confirmation is not, and this run carries no registered policy
    # to answer it from — so the dispatcher holds it exactly where an unattended run with no authority
    # stops.
    isolated_dast.run("gate-answer", run_id, "--gate", "connection", "--answer", "direct")

    answer = isolated_dast.run("workflow-next", run_id, "--json", check=False)
    assert answer.returncode == 0, f"exit={answer.returncode} out={answer.stdout!r} err={answer.stderr!r}"
    decision = json.loads(answer.stdout)
    assert decision["kind"] == "WAIT_GATE"
    assert decision["gate"] == "operator-confirmation"

    events = WorkflowStore(_runs(isolated_dast)).ledger(run_id).events
    held = [event for event in events if event.operation == "dispatch-decision"]
    assert len(held) == 1
    assert held[0].level == "ERROR"
    assert "operator-confirmation" in held[0].message
    assert "stand_confirmation.mode" in held[0].message, "the line names what would answer the gate"

    # Called again while nothing has changed, the standing blocker is not repeated: the dispatcher is
    # polled, and one line per pass would bury everything around it.
    isolated_dast.run("workflow-next", run_id, "--json", check=False)
    repeated = [
        event
        for event in WorkflowStore(_runs(isolated_dast)).ledger(run_id).events
        if event.operation == "dispatch-decision"
    ]
    assert len(repeated) == 1


def _settled_result(isolated_dast, run_id, decision):
    """Materialise the durable output the handed-out job owns, then return its result."""
    work = decision["work_order"]
    inputs = work.get("inputs") or []
    run_dir = isolated_dast.history_dir / "runs" / run_id
    required = work.get("required_outputs") or []
    if "verification:inputs" in required:
        verify_dir = run_dir / "artifacts" / "verify"
        verify_dir.mkdir(parents=True, exist_ok=True)
        scope = work.get("scope") or []
        target = scope[0] if len(scope) == 1 else ""
        for index, item in enumerate(inputs):
            (verify_dir / f"test-{index}.json").write_text(
                json.dumps(
                    {
                        "item": item,
                        "target": target,
                        "verdict": "CONFIRMED",
                    }
                ),
                encoding="utf-8",
            )
    if "prod-validation:inputs" in required:
        results = json.loads((run_dir / "check_results.json").read_text(encoding="utf-8"))
        scope = work.get("scope") or []
        for item in inputs:
            source = next(row for row in results if row.get("item") == item)
            isolated_dast.run(
                "check", "--run-id", run_id, "--target", scope[0] if len(scope) == 1 else HOST, "--item", item,
                "--check-id", f"PRODVAL-{source['check_id']}", "--status", "safe",
                "--reasoning", "the production stand does not reproduce it",
                "--evidence-files", "evidence/production.txt",
            )
    if "findings:inputs" in required:
        for item in inputs:
            finding = isolated_dast.root / f"finding-{hashlib.sha256(item.encode()).hexdigest()[:10]}.json"
            finding.write_text(json.dumps(_curated_finding(item)), encoding="utf-8")
            isolated_dast.run("set-finding", run_id, "--file", str(finding))
    if "artifacts/cleanup.json" in required:
        cleanup = run_dir / "artifacts" / "cleanup.json"
        cleanup.parent.mkdir(parents=True, exist_ok=True)
        cleanup.write_text(
            json.dumps(
                {
                    "version": 1,
                    "run_id": run_id,
                    "job_id": decision["job_id"],
                    "attempt": decision["attempt"],
                    "resources": [],
                }
            ),
            encoding="utf-8",
        )
    if "artifacts/skill-growth.json" in required:
        growth = run_dir / "artifacts" / "skill-growth.json"
        growth.parent.mkdir(parents=True, exist_ok=True)
        growth.write_text(
            json.dumps(
                {
                    "version": 1,
                    "run_id": run_id,
                    "proposals": [],
                }
            ),
            encoding="utf-8",
        )
    path = isolated_dast.history_dir / "settled-result.json"
    path.write_text(
        json.dumps(
            {
                "outcome": "settled",
                "outputs": [
                    "verify-result",
                    "prodval-result",
                    "report-result",
                    "artifacts/skill-growth.json",
                ],
            }
        ),
        encoding="utf-8",
    )
    return path


@pytest.mark.integration
def test_state_set_refuses_a_ledger_that_belongs_to_another_run(isolated_dast):
    """A copied or renamed run folder carries the ledger of the run it came from. Writing this run's
    jobs into it would attribute work to the wrong run, so the command refuses and says whose it is."""
    _armed(isolated_dast)
    isolated_dast.run("state-set", RUN, "--verify-add", "candidate")
    copied = isolated_dast.history_dir / "runs" / "renamed-run"
    shutil.copytree(isolated_dast.history_dir / "runs" / RUN, copied)

    result = isolated_dast.run("state-set", "renamed-run", "--verify-add", "candidate", check=False)

    assert result.returncode == 3
    assert RUN in result.stderr


@pytest.mark.integration
def test_workflow_status_without_json_says_the_phase_and_why_a_run_is_not_finished(isolated_dast):
    """The line an operator reads. It has to name the unmet obligation: "not complete" alone sends
    them to the artifacts to work out which of the five is outstanding."""
    _armed(isolated_dast)
    isolated_dast.run("state-set", RUN, "--phase", "9", "--audit-done", "false")

    result = isolated_dast.run("workflow-status", RUN)

    assert RUN in result.stdout
    assert "phase 9" in result.stdout
    assert "handler postconditions" in result.stdout


@pytest.mark.integration
def test_workflow_status_refuses_a_torn_ledger_with_the_query_exit_code(isolated_dast):
    run_dir = _armed(isolated_dast)
    (run_dir / "work" / "jobs.json").write_text('{"jobs": [', encoding="utf-8")

    result = isolated_dast.run("workflow-status", RUN, "--json", check=False)

    assert result.returncode == 3
    assert result.stdout == ""


@pytest.mark.integration
def test_workflow_add_scope_admits_a_related_asset_and_refuses_one_outside_the_engagement(isolated_dast):
    """The one refusal standing between what the operator armed and what the run treats as authorised. An
    inverted check here writes a third party's host into the run as accepted, so both directions are here."""
    run_dir = _armed(isolated_dast)
    inside = isolated_dast.root / "inside.json"
    inside.write_text(
        json.dumps(
            {
                "asset": "api.qa.example.test",
                "seed_asset": "qa.example.test",
                "relation": "same TLS SAN",
                "evidence": "SAN list quoted in seq 41",
            }
        ),
        encoding="utf-8",
    )
    outside = isolated_dast.root / "outside.json"
    outside.write_text(
        json.dumps({"asset": "prod.other-company.example", "relation": "linked from the same page"}), encoding="utf-8"
    )

    admitted = isolated_dast.run("workflow-add-scope", RUN, "--file", str(inside), check=False)
    refused = isolated_dast.run("workflow-add-scope", RUN, "--file", str(outside), check=False)

    assert admitted.returncode == 0
    assert json.loads(admitted.stdout)["asset"] == "api.qa.example.test"
    assert refused.returncode == 4
    assert "outside this run's engagement" in refused.stderr
    stored = json.loads((run_dir / "work" / "scope-relations.json").read_text())["relations"]
    assert [row["asset"] for row in stored] == ["api.qa.example.test"]


@pytest.mark.integration
def test_the_settle_commands_answer_this_project_s_codes_rather_than_a_traceback(isolated_dast):
    """A caller gates its next step on the exit code, so a refusal that escapes as a traceback is
    indistinguishable from an engine fault. Every refusal of these three rows is 3 or 4."""
    _armed(isolated_dast)
    isolated_dast.run("state-set", RUN, "--report-add", "CORS-1")
    result = isolated_dast.root / "result.json"
    result.write_text(json.dumps({"outcome": "settled"}), encoding="utf-8")
    malformed = isolated_dast.root / "malformed.json"
    # An id the ledger cannot address a result file by. `scope: "not-a-list"` would NOT do: the models are
    # deliberately tolerant on read and coerce it, so that order is valid work and is accepted.
    malformed.write_text(json.dumps({"job_id": "../escape"}), encoding="utf-8")
    no_claim = isolated_dast.run(
        "workflow-complete", RUN, "--job", "queue-report-x", "--result", str(result), check=False
    )
    unknown_job = isolated_dast.run(
        "workflow-fail", RUN, "--job", "no-such-job", "--claim", "t", "--result", str(result), check=False
    )
    bad_order = isolated_dast.run("workflow-add-job", RUN, "--file", str(malformed), check=False)
    missing_run = isolated_dast.run("workflow-add-job", "no-such-run", "--file", str(result), check=False)

    assert no_claim.returncode == 3 and "--claim" in no_claim.stderr
    assert unknown_job.returncode == 3 and "no-such-job" in unknown_job.stderr
    assert bad_order.returncode in (3, 4) and "workflow-add-job" in bad_order.stderr
    assert missing_run.returncode == 3 and "not found" in missing_run.stderr


@pytest.mark.integration
def test_attended_workflow_add_job_keeps_its_public_identity_and_executable_contract(isolated_dast):
    """A repeated attended declaration addresses one durable check, and the next agent receives the
    contract that can settle it, without accepting the caller's choice as its public identity."""
    run_dir = _armed(isolated_dast)
    _launch(isolated_dast, RUN, {"run_id": RUN, "target": TARGET, "mode": "attended", "phase_0_prepared": True})
    store = _writing_store(isolated_dast.history_dir / "runs")
    store.add_scope_relation(
        RUN,
        ScopeRelation(
            asset="qa.example.test",
            seed_asset=TARGET,
            relation="the armed test asset",
            evidence="the attended case declares this exact test asset",
        ),
        accepted_because="boundary for an attended child check",
    )
    work_order = run_dir / "attended-check.json"
    # The shape a result's `new_jobs` entry has: the command builds the job that entry would.
    work_order.write_text(
        json.dumps(
            {
                "objective": "Investigate delegated access",
                "skill": "auth",
                "inputs": ["delegated access"],
                "scope": ["qa.example.test"],
            }
        ),
        encoding="utf-8",
    )

    first = isolated_dast.run("workflow-add-job", RUN, "--file", str(work_order))
    repeated = isolated_dast.run("workflow-add-job", RUN, "--file", str(work_order))

    created = json.loads(first.stdout)
    # Pinned, not derived: computing the expectation through the same identity code would let a change
    # to that code bless itself. This id is the one an operator sees and a later run's handoff matches
    # on, so changing it is a public-identity change that owes a migration, not a refactor.
    # Re-pinned when this command began deriving the id as a result's `new_jobs` entry derives it, so one
    # lead reaching the run by both routes is one job.
    assert created["job_id"] == "agent-f84a3398facf464d86eb5416"
    assert created["status"] == "pending"
    assert json.loads(repeated.stdout) == json.loads(first.stdout)
    jobs = [
        row
        for row in _writing_store(isolated_dast.history_dir / "runs").ledger(RUN).jobs
        if row.job_id == created["job_id"]
    ]
    assert len(jobs) == 1
    assert jobs[0].origin == "agent"
    assert jobs[0].purpose == "check"
    assert jobs[0].agent_contract == "check"
    assert jobs[0].agent_execution_version == AGENT_EXECUTION_VERSION
    assert jobs[0].required_outputs == ["verdicts:inputs"]


@pytest.mark.integration
def test_a_lead_proposed_before_plan_build_becomes_work_once_the_plan_is_built(isolated_dast):
    """Recon, preparation and change analysis propose check work before the run knows what it can
    perform. Such a lead is retained with that reason rather than admitted unjudged, and `plan-build`
    — the step that learns it — offers it again, so it becomes work without anyone restating it."""
    from dastlib.domain.workflow_models import RejectedProposal
    from dastlib.workflow import agent_check_admission, application

    isolated_dast.run("init")
    isolated_dast.add_target(TARGET, SPEC)
    isolated_dast.run(
        "snapshot", "--run-id", RUN, "--type", "deep", "--stand", "qa", "--target", TARGET,
        "--tier", "qa", "--env-rules", "controlled-write", "--hosts", "",
    )
    runtime = isolated_dast.load_runtime()
    store = application.workflow_store(
        runtime.layout, load_spec=runtime.load_spec, redactor=ProjectRedactor((), ()), validate_authority=False,
    )
    store.ensure_ledger(RUN)
    lead = agent_check_admission.proposed_check(
        store, parent_job_id="", objective="Investigate delegated access", skill="auth", scope=[HOST],
        inputs=["delegated access"],
    )
    retained = store.prepare_proposal(RUN, lead)
    assert isinstance(retained, RejectedProposal) and "plan-time values" in retained.reason
    store.add_scope_relations_and_jobs(RUN, ScopePublication(rejected=(retained,)))

    isolated_dast.run("plan-build", RUN)

    ledger = store.ledger(RUN)
    assert [job.job_id for job in ledger.jobs if job.job_id == lead.job_id] == [lead.job_id]
    assert [row.admitted_job_id for row in ledger.rejected_proposals] == [lead.job_id]


@pytest.mark.integration
def test_arm_activity_points_one_session_at_a_run_and_nothing_else(isolated_dast):
    """The activity hook resolves a run by the session's own id, so a launcher that starts a session has to
    arm it — and must not touch the pointer a hand-run engine command reads."""
    other = "2026-08-02_qa_deep_workflow-source"
    _armed(isolated_dast)
    _armed(isolated_dast, other)
    hand_pointer = isolated_dast.history_dir / ".current_run"
    assert hand_pointer.read_text(encoding="utf-8").strip() == other

    armed = isolated_dast.run("arm-activity", RUN, "--session", "sess-x")
    pointer = isolated_dast.history_dir / ".current_run.sess-x"

    assert armed.returncode == 0
    assert pointer.read_text(encoding="utf-8").strip() == RUN
    assert hand_pointer.read_text(encoding="utf-8").strip() == other

    disarmed = isolated_dast.run("arm-activity", RUN, "--session", "sess-x", "--disarm")

    assert disarmed.returncode == 0
    assert not pointer.exists()

    # A run nobody armed and a session id that is not a token are refusals, not silent no-ops: a caller
    # gates its next step on the code, and a session that logs nowhere produces unbacked verdicts.
    assert isolated_dast.run("arm-activity", "no-such-run", "--session", "sess-x", check=False).returncode == 3
    assert isolated_dast.run("arm-activity", RUN, "--session", "../../etc/passwd", check=False).returncode == 3


@pytest.mark.integration
def test_workflow_job_answers_with_the_work_order_and_the_claim_the_session_needs(isolated_dast):
    """This is how the session performing a job learns what the work is and what settles it. A missing
    `open` or a dropped token means a session nothing can end, or a job nothing can settle."""
    _armed(isolated_dast)
    _launch(isolated_dast, RUN, {"version": 1, "run_id": RUN, "target": TARGET, "mode": "attended",
                                 "phase_0_prepared": True})
    isolated_dast.run(
        "gate-degraded", RUN, "--gate", DEGRADABLE_GATE, "--detail", "no AWS session was available",
    )
    store = _writing_store(isolated_dast.history_dir / "runs")
    store.add_job(
        RUN,
        WorkflowJob(
            job_id="lead-1",
            purpose="check",
            objective="chase the lead",
            phase="6",
            required_outputs=["verdict"],
            agent_contract="check",
            agent_execution_version=1,
        ),
    )

    pending = json.loads(isolated_dast.run("workflow-job", RUN, "--job", "lead-1", "--json").stdout)

    expected_keys = {
        "agent_contract",
        "agent_execution_version",
        "caveats",
        "claim_token",
        "concurrency_key",
        "env_rules",
        "error_ref",
        "executor",
        "inputs",
        "job_id",
        "launch_mode",
        "objective",
        "open",
        "operator_note",
        "origin",
        "parent_job_id",
        "phase",
        "plan_section",
        "purpose",
        "queue_item",
        "queue_name",
        "source_verdict_id",
        "repair_decision_keys",
        "repair_destinations",
        "repair_scope",
        "repair_source",
        "repository",
        "required",
        "required_outputs",
        "result_ref",
        "run_id",
        "scope",
        "skill",
        "status",
        "attempt",
        "validation_asset",
        "validation_requirements",
        "work_unit",
        "workflow_open",
        "deferred_from_run",
        "deferred_from_job",
    }

    assert set(pending) == expected_keys
    assert pending["open"] is True
    assert pending["status"] == "pending"
    assert pending["purpose"] == "check"
    assert pending["objective"] == "chase the lead"
    assert pending["required_outputs"] == ["verdict"]
    assert pending["caveats"] == [
        f"{DEGRADABLE_GATE} [operator; aws_session.on_unavailable=skip-aws]: "
        "no AWS session was available"
    ]
    assert pending["claim_token"] == ""

    claim = store.claim(RUN, "agent", job_id="lead-1")
    running = json.loads(isolated_dast.run("workflow-job", RUN, "--job", "lead-1", "--json").stdout)

    assert running["status"] == "running"
    assert set(running) == expected_keys
    assert running["claim_token"] == claim.claim_token
    assert running["attempt"] == 1

    store.complete(RUN, "lead-1", claim.claim_token, {"outcome": "completed", "outputs": ["verdict"]})
    settled = json.loads(isolated_dast.run("workflow-job", RUN, "--job", "lead-1", "--json").stdout)

    assert set(settled) == expected_keys
    assert settled["open"] is False and settled["status"] == "completed"
    unknown = isolated_dast.run("workflow-job", RUN, "--job", "no-such-job", check=False)
    assert unknown.returncode == 3 and "no-such-job" in unknown.stderr


@pytest.mark.integration
def test_a_job_whose_scope_names_an_asset_this_run_never_admitted_is_refused(isolated_dast):
    """An agent-authored work order is minted with THIS run's authority, so a session reads its scope as
    authorised. An asset the run never admitted reaching one is testing outside the engagement with no
    failing signal anywhere."""
    _armed(isolated_dast)
    store = _writing_store(isolated_dast.history_dir / "runs")

    def lead():
        return WorkflowJob(
            job_id="outside",
            purpose="check",
            objective="a lead on someone else's host",
            origin="agent",
            phase="6",
            skill="trusted-headers",
            inputs=["The related host accepts the same forged role header"],
            scope=["prod.other-company.example"],
            agent_contract="check",
            agent_execution_version=1,
        )

    with pytest.raises(JobInvalid, match="engagement"):
        store.add_job(RUN, lead())

    # And the same job after the asset has been admitted as a proved relation.
    store.add_scope_relation(
        RUN,
        ScopeRelation(
            asset="prod.other-company.example",
            seed_asset="seed",
            relation="same certificate",
            evidence="the leaf certificate covers both",
        ),
        accepted_because="admitted for this test",
    )
    store.add_job(RUN, lead())

    assert any(job.job_id == "outside" for job in store.ledger(RUN).jobs)
