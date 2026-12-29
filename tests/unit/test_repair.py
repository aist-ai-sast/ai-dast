import hashlib
import json
import os
import pathlib
from types import SimpleNamespace

import pytest
from dastlib import finding_sidecar, report_tree, run_folder, secret_scrub
from dastlib.domain import check_result_models
from dastlib.domain.workflow_models import REPAIR_SCOPE, ExecutionFailure, FailureCause, WorkflowJob
from dastlib.registry.target_spec import TargetSpec
from dastlib.run import lifecycle, repair, repair_staging, session_sandbox
from dastlib.run.runner_models import PreparedJobDecision
from dastlib.workflow import agent_input, agent_input_context, agent_input_projection, engine
from dastlib.workflow.store import JobInvalid, WorkflowStore

from tests.conftest import result_identity


class _Redactor:
    def __call__(self, value):
        return value

    def payload(self, value):
        return value

    def operation(self):
        return self


def test_a_repair_staging_directory_stays_inside_its_run(tmp_path):
    with pytest.raises(ValueError):
        repair_staging.staging_dir(str(tmp_path / "runs"), "run-1", "../source", 1)


def test_a_repair_is_staged_inside_a_run_directory_shared_with_the_gateway(tmp_path):
    """A gateway's run directories carry the set-group-ID bit, and what is created in them inherits it."""
    work = tmp_path / "runs" / "run-1" / "work"
    work.mkdir(parents=True)
    work.chmod(0o2770)

    stage = repair_staging.secure_staging_dir(str(tmp_path / "runs"), "run-1", "repair-1", 1, create=True)

    assert os.stat(stage).st_mode & 0o077 == 0


def test_a_repair_staging_directory_another_account_can_enter_is_refused(tmp_path):
    staging = tmp_path / "runs" / "run-1" / "work" / "repair-staging"
    staging.mkdir(parents=True)
    staging.chmod(0o2750)

    with pytest.raises(session_sandbox.SandboxUnavailable):
        repair_staging.secure_staging_dir(str(tmp_path / "runs"), "run-1", "repair-1", 1, create=True)


def test_repair_sandbox_rejects_a_preplanted_staging_symlink(tmp_path):
    project = tmp_path / "project"
    work = project / "runs" / "run-1" / "work"
    work.mkdir(parents=True)
    root = work / "repair-staging"
    root.mkdir(mode=0o700)
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "repair-1-1").symlink_to(outside, target_is_directory=True)

    with pytest.raises(session_sandbox.SandboxUnavailable, match="safe directory"):
        repair_staging.prepare(
            ["claude"],
            session_sandbox.SessionBoundary(str(project)),
            runs_dir=str(project / "runs"),
            run_id="run-1",
            job_id="repair-1",
            session_attempt=1,
        )


def _primary_finding(*, asset="api.example.test", summary="Description", payload=""):
    finding = {
        "target": "target-spec",
        "title": "Finding One",
        "asset": asset,
        "severity": {"label": "High", "score": 8.0},
        "summary": summary,
        "cwe": 639,
        "endpoints": [
            {
                # Written with the separator the URL grammar puts outside the value, because every write
                # boundary has to settle that without judgement — this one refused it until the rule moved
                # onto the field itself.
                "protocol": "https",
                "host": asset,
                "path": "/records/{id}",
            }
        ],
        "source_item": "Finding One",
    }
    if payload:
        finding["payload"] = payload
    return finding


def _freeze_program(runs, run_id, *, target_name="target-spec", product_family="program"):
    """Freeze the run's resolved target, so its report program resolves the way a real run's does.

    The two differ on purpose, and that is the whole point of writing it: a report is filed under the
    target's PRODUCT FAMILY, which can differ from the target's name. A fixture
    that lets the two coincide passes whether the matcher reads the family or the name.
    """
    resolved_target = run_folder.resolved_target_file(str(runs), run_id)
    os.makedirs(os.path.dirname(resolved_target), exist_ok=True)
    with open(resolved_target, "w", encoding="utf-8") as handle:
        json.dump({"target_name": target_name, "product_family": product_family}, handle)
    return product_family


def _completed_repair(
    tmp_path,
    *,
    candidate,
    previous=None,
    destination="",
    initial_publication=True,
    continued=False,
    required_outputs=(),
):
    runs = tmp_path / "runs"
    reports = tmp_path / "reports"
    run_id = "run-1"
    (runs / run_id / "work").mkdir(parents=True)
    _freeze_program(runs, run_id)
    asset = str((previous or candidate).get("asset") or "")
    base = report_tree.finding_base_name(run_id, source_item="Finding One", asset=asset)
    destination = destination or f"finding-reports/program/{base}.json"
    published = reports / "program" / f"{base}.json"
    published.parent.mkdir(parents=True, exist_ok=True)
    source_payload = previous or candidate
    if initial_publication:
        published.write_text(json.dumps(source_payload), encoding="utf-8")
    else:
        (runs / run_id / "_finding_source.json").write_text(json.dumps(source_payload), encoding="utf-8")
    store = WorkflowStore(str(runs), reports_dir=str(reports), redactor=_Redactor())
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="report-1",
            purpose="report",
            queue_name="report",
            inputs=["Finding One"],
            scope=[asset],
            phase="8",
            agent_contract="report",
            agent_execution_version=1,
        ),
    )
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="repair-phase-8-audit-1",
            purpose="troubleshoot",
            phase="8",
            repair_scope=REPAIR_SCOPE,
            repair_destinations=[destination],
            required_outputs=list(required_outputs),
            agent_contract="repair",
            agent_execution_version=1,
        ),
    )
    claimed = store.claim(run_id, "engine", job_id="repair-phase-8-audit-1")
    stage = repair_staging.staging_dir(str(runs), run_id, claimed.job_id, claimed.attempt)
    if continued:
        store.fail(run_id, claimed.job_id, claimed.claim_token, {"error": "the session was cut off"},
                   cause=FailureCause(execution=ExecutionFailure()))
        store.requeue(run_id, claimed.job_id)
        claimed = store.claim(run_id, "engine", job_id=claimed.job_id)
    os.makedirs(stage, exist_ok=True)
    os.chmod(os.path.dirname(stage), 0o700)
    os.chmod(stage, 0o700)
    with open(os.path.join(stage, "candidate.json"), "w", encoding="utf-8") as handle:
        json.dump(candidate, handle)
    before_sha256 = hashlib.sha256(published.read_bytes()).hexdigest() if initial_publication else "absent"
    result = {
        "outcome": "settled",
        "repair_publications": [
            {
                "staged_path": "candidate.json",
                "destination": destination,
                "before_sha256": before_sha256,
                "reason": "regenerate a schema-valid derived artifact",
            }
        ],
    }
    store.complete(run_id, claimed.job_id, claimed.claim_token, result)

    def publish_primary(_run_id, finding, expected_path):
        assert _run_id == run_id
        assert expected_path == str(published)
        # The publisher's own recipe: the ledger hashes the bytes it expects to be written, so a double
        # that spells them for itself makes that assertion hold by coincidence.
        published.write_text(finding_sidecar.published_text(finding), encoding="utf-8")
        published.with_suffix(".html").write_text("<html>repaired</html>", encoding="utf-8")
        return str(published)

    return store, run_id, claimed, publish_primary, published


def test_completed_repair_is_validated_and_atomically_published_with_audit(tmp_path):
    candidate = _primary_finding()
    previous = _primary_finding()
    previous["cwe"] = 0
    store, run_id, claimed, publisher, published = _completed_repair(tmp_path, candidate=candidate, previous=previous)

    committed = repair.commit_completed(
        store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor(), publish_primary=publisher
    )

    # Canonical, not verbatim: the endpoint separator is settled on the field, so this boundary stores
    # the same location the report boundary would rather than refusing the authored form.
    stored = json.loads(published.read_text(encoding="utf-8"))
    assert stored["endpoints"][0]["path"] == "records/{id}"
    assert stored == {**candidate, "endpoints": [{**candidate["endpoints"][0], "path": "records/{id}"}]}
    assert len(committed.publications[0].before_sha256) == 64
    assert len(committed.publications[0].after_sha256) == 64
    assert "Finding One" in committed.publications[0].diff
    result = json.loads(
        (tmp_path / "runs" / run_id / "work" / "results" / "repair-phase-8-audit-1.json").read_text(encoding="utf-8")
    )
    assert result["repair_commit"] == committed.model_dump(mode="json")
    # Re-entry is an idempotent read of the same publication record.
    assert repair.commit_completed(store, run_id, claimed.job_id, claimed.attempt) == committed


def test_a_continued_repair_publishes_what_its_session_staged_before_it_was_cut_off(tmp_path):
    """The session is told to build on what it already wrote, so the host looks where it wrote it."""
    store, run_id, claimed, publisher, published = _completed_repair(
        tmp_path, candidate=_primary_finding(), previous={**_primary_finding(), "cwe": 0}, continued=True)
    assert (claimed.attempt, claimed.session_attempt) == (2, 1)
    assert repair.judge_handed_in(
        store, run_id, claimed, _handed_in(claimed, published), redactor=_Redactor())

    committed = repair.commit_completed(
        store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor(), publish_primary=publisher)

    assert len(committed.publications) == 1


def _handed_in(claimed, published):
    return {"outcome": "settled", "repair_publications": [{
        "staged_path": "candidate.json", "destination": claimed.repair_destinations[0],
        "before_sha256": hashlib.sha256(published.read_bytes()).hexdigest(), "reason": "regenerate"}]}


@pytest.mark.parametrize("candidate", [
    _primary_finding(payload="CONNECT\n\n\x00"),
    _primary_finding(summary="Another conclusion"),
])
def test_a_repair_that_could_not_be_published_is_refused_when_it_is_handed_in(tmp_path, candidate):
    """A refusal after its session has gone leaves nobody to answer it, and the run stops on it."""
    store, run_id, claimed, _publisher, published = _completed_repair(
        tmp_path, candidate=candidate, previous={**_primary_finding(), "cwe": 0})

    with pytest.raises(repair.RepairPublicationError):
        repair.judge_handed_in(
            store, run_id, claimed, _handed_in(claimed, published), redactor=_Redactor())


def test_a_repair_is_told_what_is_wrong_with_the_report_it_was_given(tmp_path):
    """The run records which report was left out; its session has to know why to correct it."""
    def told(root, stored, *, rendered):
        store, run_id, claimed, _publisher, published = _completed_repair(root, candidate=stored)
        if rendered:
            published.with_suffix(".html").write_text("<html></html>", encoding="utf-8")
        return _packet(root, store, run_id, claimed).validation_failures

    assert len(told(tmp_path / "refused", _primary_finding(payload="CONNECT\n\n\x00"), rendered=True)) == 1
    assert len(told(tmp_path / "unpublished", _primary_finding(), rendered=False)) == 1
    assert told(tmp_path / "deliverable", _primary_finding(), rendered=True) == ()


@pytest.mark.parametrize("initial_publication", [True, False])
def test_a_repair_built_from_its_own_packet_is_accepted(tmp_path, initial_publication):
    corrected = _primary_finding()
    store, run_id, claimed, _publisher, _published = _completed_repair(
        tmp_path, candidate=corrected, previous={**corrected, "cwe": 0}, initial_publication=initial_publication)
    packet = _packet(tmp_path, store, run_id, claimed)
    (record,) = packet.authoritative_source.records
    changed = {field for field in corrected if corrected[field] != record.current[field]}

    assert changed == {"cwe"}
    assert changed <= set(packet.repairable_fields)
    assert repair.judge_handed_in(store, run_id, claimed, {
        "outcome": "settled", "repair_publications": [{
            "staged_path": "candidate.json", "destination": record.ref, "before_sha256": record.before_sha256,
            "reason": "name the weakness"}]}, redactor=_Redactor())


def test_a_repair_session_starts_from_the_reports_its_own_packet_carries(tmp_path):
    """The engine adds sections of its own to a packet, and a repair of traces carries no report."""
    stored = _primary_finding(payload="CONNECT\n\n\x00")
    report = _completed_repair(tmp_path / "report", candidate=stored)
    traces = _decision_repair(tmp_path / "traces", candidate_for=lambda _key: [],
                              authorized_key="api.example.test|Finding One", existing_traces=[])

    staged = _handed_out(tmp_path / "report", *report[:3]).reports_to_repair()

    assert staged == {report[4].name: stored}
    assert _handed_out(tmp_path / "traces", *traces[:3]).reports_to_repair() == {}


def _handed_out(root, store, run_id, claimed):
    """The decision a runner is given for this repair, with the packet the engine builds for it."""
    contract = root / ".claude" / "commands" / "scenario-blackbox.md"
    contract.parent.mkdir(parents=True)
    contract.write_text("# Scenario\n", encoding="utf-8")
    pathlib.Path(run_folder.workflow_launch_file(store.runs_dir, run_id)).write_text(
        json.dumps({"run_id": run_id, "target": "program", "mode": "attended"}), encoding="utf-8")
    invocation = agent_input.build_agent_invocation(
        decision=engine.Decision(
            kind="RUN_AGENT", run_id=run_id, phase=claimed.phase, job_id=claimed.job_id, attempt=claimed.attempt,
            claim_token=claimed.claim_token, agent_contract=claimed.agent_contract),
        job=claimed, target_spec=TargetSpec.from_mapping({"name": "program", "scenario_type": "blackbox"}),
        runs_dir=store.runs_dir, project_root=str(root), reports_dir=store.reports_dir,
        scenario=SimpleNamespace(scenario_type="blackbox", contract=".claude/commands/scenario-blackbox.md"),
        session_read_boundary=(), redactor=secret_scrub.ProjectRedactor((), ()))
    return PreparedJobDecision(
        run_id=run_id, job_id=claimed.job_id, attempt=claimed.attempt, claim_token=claimed.claim_token,
        agent_contract=claimed.agent_contract, agent_profile=invocation.agent_profile,
        agent_input=invocation.agent_input, result_schema=invocation.result_schema, work_order=claimed)


def _packet(root, store, run_id, claimed):
    return agent_input_projection.project_repair(agent_input_context._Projection(
        runs_dir=store.runs_dir, run_id=run_id, project_root=str(root), reports_dir=store.reports_dir,
        boundary=(), target_spec=None), claimed).context


def _adequate_trace(conclusion):
    """A trace the engine judges adequate for a confirmed finding: authored, real conclusion, real why."""
    return {
        "verdict": "vuln",
        "summary": "One anonymous request yields a working credential.",
        "conclusion": conclusion,
        "origin": "authored",
        "flow": [{"seq": 54, "why": "the sweep produced exactly one true hit, so it was taken forward"}],
    }


def _decision_repair(tmp_path, *, candidate_for, authorized_key, existing_traces):
    """One publication_pending decision repair, with `existing_traces` already on the destination.

    `authorized_key` names the verdict as `target|item`; the engine authorizes repair by the result
    identity that verdict carries, which is what the job and the staged candidate are keyed on.
    """
    runs = tmp_path / "runs"
    run_id = "run-1"
    (runs / run_id / "work").mkdir(parents=True)
    verdict = {
        "target": authorized_key.split("|", 1)[0],
        "item": authorized_key.split("|", 1)[1],
        "check_id": "CHECK-REPAIR", "status": "vuln",
    }
    (runs / run_id / "check_results.json").write_text(json.dumps([verdict]), encoding="utf-8")
    decisions = run_folder.decisions_file(str(runs), run_id)
    os.makedirs(os.path.dirname(decisions), exist_ok=True)
    with open(decisions, "w", encoding="utf-8") as handle:
        json.dump(existing_traces, handle, indent=2)
    store = WorkflowStore(str(runs), reports_dir=str(tmp_path / "reports"), redactor=_Redactor())
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="repair-phase-6-wave-1-decisions-1",
            purpose="troubleshoot",
            phase="6",
            repair_scope=REPAIR_SCOPE,
            repair_destinations=["decisions.json"],
            repair_decision_keys=[
                {
                    "key": result_identity(verdict),
                    "target": authorized_key.split("|", 1)[0],
                    "item": authorized_key.split("|", 1)[1],
                }
            ],
            agent_contract="repair",
            agent_execution_version=1,
        ),
    )
    claimed = store.claim(run_id, "engine", job_id="repair-phase-6-wave-1-decisions-1")
    stage = repair_staging.staging_dir(str(runs), run_id, claimed.job_id, claimed.attempt)
    os.makedirs(stage, exist_ok=True)
    os.chmod(os.path.dirname(stage), 0o700)
    os.chmod(stage, 0o700)
    with open(os.path.join(stage, "decisions.json"), "w", encoding="utf-8") as handle:
        json.dump(candidate_for(result_identity(verdict)), handle, indent=2)
    store.complete(
        run_id,
        claimed.job_id,
        claimed.claim_token,
        {
            "outcome": "settled",
            "repair_publications": [
                {
                    "staged_path": "decisions.json",
                    "destination": "decisions.json",
                    "before_sha256": hashlib.sha256(pathlib.Path(decisions).read_bytes()).hexdigest(),
                    "reason": "author the missing trace for the confirmed finding",
                }
            ],
        },
    )
    return store, run_id, claimed, decisions, result_identity(verdict)


def test_a_decision_repair_publishes_its_own_trace_and_keeps_one_the_engine_added_meanwhile(tmp_path):
    """The engine writes traces of its own while a candidate is staged, so a candidate that reproduced
    the whole file would go stale through no fault of its author and the run would die at the commit.
    Publication is per authorized key: the candidate carries the trace it owes, and a trace it never
    saw survives."""
    authorized = "https://pages.example.test|the confirmed finding"
    synthesized = "https://pages.example.test|a safe row the engine judged on its own"
    engine_wrote = {
        "verdict": "safe",
        "summary": "",
        "conclusion": "",
        "origin": "synthesized",
        "flow": [{"seq": 219, "why": ""}],
    }
    store, run_id, claimed, decisions, identity = _decision_repair(
        tmp_path,
        # The candidate holds ONLY the authorized identity, as an agent that staged before the engine
        # wrote would produce.
        candidate_for=lambda key: {key: _adequate_trace("Confirmed: the credential is live.")},
        authorized_key=authorized,
        existing_traces={synthesized: engine_wrote},
    )

    committed = repair.commit_completed(store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor())

    published = json.loads(pathlib.Path(decisions).read_text(encoding="utf-8"))
    assert published[identity]["conclusion"] == "Confirmed: the credential is live."
    assert synthesized in published, "a trace the candidate never carried was removed"
    assert published[synthesized] == engine_wrote
    assert len(committed.publications[0].after_sha256) == 64


def test_a_decision_repair_may_not_alter_a_trace_it_was_not_authorized_to_touch(tmp_path):
    """The narrower rule the per-key check keeps: omitting a trace changes nothing, but carrying one
    with different content is an edit the job was never authorized to make."""
    authorized = "https://pages.example.test|the confirmed finding"
    other = "https://pages.example.test|someone else's row"
    store, run_id, claimed, decisions, identity = _decision_repair(
        tmp_path,
        candidate_for=lambda key: {
            key: _adequate_trace("Confirmed: the credential is live."),
            other: _adequate_trace("rewritten behind the engine's back"),
        },
        authorized_key=authorized,
        existing_traces={other: _adequate_trace("the conclusion its own author recorded")},
    )

    with pytest.raises(repair.RepairPublicationError, match="unauthorized trace"):
        repair.commit_completed(store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor())

    kept = json.loads(pathlib.Path(decisions).read_text(encoding="utf-8"))
    assert kept[other]["conclusion"] == "the conclusion its own author recorded"
    assert identity not in kept


def test_repair_cannot_rewrite_a_finding_conclusion_or_evidence(tmp_path):
    previous = _primary_finding(summary="Original evidence-backed conclusion")
    candidate = _primary_finding(summary="Replacement conclusion")
    store, run_id, claimed, publisher, published = _completed_repair(tmp_path, previous=previous, candidate=candidate)

    with pytest.raises(repair.RepairPublicationError, match="conclusions and evidence are immutable"):
        repair.commit_completed(
            store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor(), publish_primary=publisher
        )

    assert json.loads(published.read_text(encoding="utf-8")) == previous


def test_repair_recovers_a_missing_primary_from_its_unique_report_writer_source(tmp_path):
    candidate = _primary_finding()
    source = _primary_finding()
    source["cwe"] = 0
    store, run_id, claimed, publisher, published = _completed_repair(
        tmp_path,
        candidate=candidate,
        previous=source,
        initial_publication=False,
    )

    # Another check reported the same item on the same asset; its report is filed under its own verdict.
    (tmp_path / "runs" / run_id / "_finding_other_check.json").write_text(
        json.dumps({**source, "source_verdict_id": "other-verdict"}), encoding="utf-8")

    committed = repair.commit_completed(
        store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor(), publish_primary=publisher
    )

    assert committed.publications[0].before_sha256 == "absent"
    # Canonical, not verbatim: the endpoint separator is settled on the field, so this boundary stores
    # the same location the report boundary would rather than refusing the authored form.
    stored = json.loads(published.read_text(encoding="utf-8"))
    assert stored["endpoints"][0]["path"] == "records/{id}"
    assert stored == {**candidate, "endpoints": [{**candidate["endpoints"][0], "path": "records/{id}"}]}
    assert published.with_suffix(".html").is_file()


def test_repair_input_refuses_to_guess_between_duplicate_raw_finding_sources(tmp_path):
    runs = tmp_path / "runs"
    reports = tmp_path / "reports"
    run_id = "run-1"
    run = runs / run_id
    run.mkdir(parents=True)
    # Frozen, so both candidates resolve to the destination's own program and the refusal is about the
    # two of them rather than about an address that matched neither.
    program = _freeze_program(runs, run_id)
    payload = _primary_finding()
    for name in ("_finding_first.json", "_finding_second.json"):
        (run / name).write_text(json.dumps(payload), encoding="utf-8")
    base = report_tree.finding_base_name(run_id, source_item=payload["source_item"], asset=payload["asset"])

    with pytest.raises(repair.RepairPublicationError, match="exactly one matching"):
        repair.authoritative_primary_source_path(
            str(runs), run_id, str(reports), f"finding-reports/{program}/{base}.json"
        )


def test_a_finding_with_no_source_item_is_found_under_the_name_its_publisher_gives_it(tmp_path):
    """The destination is named from five fields, and both sides must read the same five.

    `finding_base_name` falls back `source_item or title or target`, so a report that names no source
    item is published under its title. A matcher reading fewer fields names such a report `"finding"`
    and finds no source for a file it has in hand — a repair that cannot run against a report that
    exists.
    """
    runs = tmp_path / "runs"
    reports = tmp_path / "reports"
    run_id = "run-1"
    run = runs / run_id
    run.mkdir(parents=True)
    program = _freeze_program(runs, run_id)
    payload = {**_primary_finding(), "source_item": ""}
    staged = run / "_finding_only.json"
    staged.write_text(json.dumps(payload), encoding="utf-8")
    # Spelled out rather than asked of `sidecar_base_name`, which is the call the matcher itself makes:
    # computed with that owner, this case asserts only that the matcher calls it, and stays green while
    # the fallback order or the field list moves every published file.
    published_name = f"{run_id}_finding-one-{hashlib.sha256(b'api.example.test').hexdigest()[:10]}"

    resolved = repair.authoritative_primary_source_path(
        str(runs), run_id, str(reports), f"finding-reports/{program}/{published_name}.json"
    )

    assert resolved == str(staged)


def test_a_torn_armed_spec_does_not_hide_the_candidate_a_repair_would_rewrite(tmp_path):
    """A fact about the RUN must not be read as a fact about every candidate.

    A report's address is its own fields; production standing is not one of them. Asked together, a
    spec this engine could not read made every candidate fail to bind and the matcher answered "no
    matching report-writer source" — sending an operator after a missing finding file instead of the
    run artifact that is damaged. So the lookup answers, and the refusal stays where the run's
    production standing is actually attested: the write.
    """
    runs = tmp_path / "runs"
    reports = tmp_path / "reports"
    run_id = "run-1"
    run = runs / run_id
    (run / "snapshot").mkdir(parents=True)
    (run / "snapshot" / "target-spec.armed.json").write_text('{"name": "target-spec', encoding="utf-8")
    # The report program is frozen in the resolved target, not in the armed spec, so a torn armed spec
    # leaves the address resolvable — which is the distinction this case exists to hold.
    program = _freeze_program(runs, run_id)
    payload = _primary_finding()
    # The canonical verdict the candidate was written up from: the address is bound from it.
    (run / "check_results.json").write_text(
        json.dumps([{
            "target": payload["asset"], "item": payload["source_item"], "status": "vuln", "check_id": "BOLA",
        }]),
        encoding="utf-8",
    )
    staged = run / "_finding_only.json"
    staged.write_text(json.dumps(payload), encoding="utf-8")
    base = report_tree.finding_base_name(
        run_id,
        source_item=payload["source_item"],
        asset=payload["asset"],
        source_verdict_id=check_result_models.assigned_verdict_id(payload["asset"], "BOLA"),
    )

    assert repair.authoritative_primary_source_path(
        str(runs), run_id, str(reports), f"finding-reports/{program}/{base}.json"
    ) == str(staged)


CAMS_SPEC = """\
name: cams
description: Synthetic target whose program folder is its product family.
component_type: spa-frontend
product_family: cams
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {cams: "https://cams.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: cams-user, role: "standard user"}
schema_urls: {}
assets:
  - id: cams
    required_checks:
      - {id: AUTHZ, skill: idor, scope: "bookmark ownership"}
"""


@pytest.mark.integration
@pytest.mark.parametrize(
    ("kind", "graded", "staged_prefix", "name_suffix"),
    (
        ("curated", {"severity": {"label": "High", "score": 8.1}}, "_finding_", ""),
        # The inconclusive half publishes through its own owner, under its own name, and is what a
        # repair of a lead rewrites. Driven here because every artifact in the ledger — the published
        # bytes, their hash, the diff — is produced by a different call than the curated one's.
        (
            "inconclusive",
            {"severity_estimate": "High", "why_not_confirmed": "the callback never arrived"},
            "_inconclusive_",
            report_tree.INCONCLUSIVE_SUFFIX,
        ),
    ),
)
def test_workflow_repair_commit_recovers_the_primary_through_its_real_owner(
    isolated_dast, kind, graded, staged_prefix, name_suffix,
):
    run_id = "2026-08-20_prod_deep_cams"
    source_item = "AUTHZ: toy bookmark service exposes another sample user's label"
    asset = "https://cams.example.test"
    isolated_dast.run("init")
    isolated_dast.add_target("cams", CAMS_SPEC)
    run_directory = isolated_dast.arm(run_id, "cams")
    isolated_dast.run(
        "check", "--run-id", run_id, "--target", asset, "--item", source_item, "--check-id", "AUTHZ",
        "--status", "vuln", "--reasoning", "reader-a received reader-b's sample bookmark label",
    )

    candidate = {
        "target": "cams",
        "title": "Toy bookmark label visible to another sample reader",
        "asset": asset,
        **graded,
        "summary": "The toy bookmark handler omits an owner comparison.",
        "cwe": 639,
        "endpoints": [{"protocol": "https", "host": "cams.example.test"}],
        "source_item": source_item,
    }
    source = {**candidate, "cwe": 0}
    (run_directory / f"{staged_prefix}repair-source.json").write_text(
        json.dumps(source), encoding="utf-8")

    # Derived the way the writer derives it: the canonical verdict supplies the identity, and the
    # identity is part of the address. A destination computed without it names a file nobody writes.
    recorded = check_result_models.RecordedCheckResults.from_list(
        json.loads((run_directory / "check_results.json").read_text(encoding="utf-8"))
    )
    source_verdict = recorded.select(item=source_item, target=asset)
    base = report_tree.finding_base_name(
        run_id,
        source_item=source_item,
        asset=asset,
        source_verdict_id=source_verdict.identity if source_verdict is not None else "",
    ) + name_suffix
    destination = f"finding-reports/cams/{base}.json"
    store = WorkflowStore(
        str(isolated_dast.history_dir / "runs"),
        reports_dir=str(isolated_dast.reports_dir),
        redactor=_Redactor(),
    )
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="report-bookmark",
            purpose="report",
            queue_name="report",
            inputs=[source_item],
            scope=[asset],
            phase="8",
            agent_contract="report",
            agent_execution_version=1,
        ),
    )
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="repair-phase-8-bookmark",
            purpose="troubleshoot",
            phase="8",
            repair_scope=REPAIR_SCOPE,
            repair_destinations=[destination],
            agent_contract="repair",
            agent_execution_version=1,
        ),
    )
    claimed = store.claim(run_id, "engine", job_id="repair-phase-8-bookmark")
    stage = repair_staging.staging_dir(
        str(isolated_dast.history_dir / "runs"),
        run_id,
        claimed.job_id,
        claimed.attempt,
    )
    os.makedirs(stage, mode=0o700)
    os.chmod(os.path.dirname(stage), 0o700)
    with open(os.path.join(stage, "candidate.json"), "w", encoding="utf-8") as handle:
        json.dump(candidate, handle)
    store.complete(
        run_id,
        claimed.job_id,
        claimed.claim_token,
        {
            "outcome": "settled",
            "repair_publications": [
                {
                    "staged_path": "candidate.json",
                    "destination": destination,
                    "before_sha256": "absent",
                    "reason": "restore the rejected primary with its corrected structured CWE",
                }
            ],
        },
    )

    # A callback token the store does not hold costs a run its blind checks, never a finished repair.
    isolated_dast.overlay_org(oob={"token_ref": "absent-token"})
    completed = isolated_dast.run(
        "workflow-repair-commit",
        run_id,
        "--job",
        claimed.job_id,
        "--attempt",
        str(claimed.attempt),
        "--json",
    )

    publication = json.loads(completed.stdout.splitlines()[-1])
    sidecar = isolated_dast.reports_dir / "cams" / f"{base}.json"
    assert publication["publications"][0]["before_sha256"] == "absent"
    assert json.loads(sidecar.read_text(encoding="utf-8"))["cwe"] == 639
    assert sidecar.with_suffix(".html").is_file()
    # The owner settles the finding's identity on its way to disk, so a ledger measured from the staged
    # candidate describes a file nobody wrote — and this record is what a later audit compares against.
    assert publication["publications"][0]["after_sha256"] == hashlib.sha256(sidecar.read_bytes()).hexdigest(), \
        "the repair ledger's hash names bytes other than the file the owner published"
    assert json.loads(sidecar.read_text(encoding="utf-8"))["source_verdict_id"] in \
        publication["publications"][0]["diff"], \
        "the diff this ledger carries omits the identity the owner wrote into the file"


def test_repair_cannot_change_primary_finding_identity(tmp_path):
    previous = _primary_finding()
    candidate = _primary_finding(asset="other.example.test")
    store, run_id, claimed, publisher, _published = _completed_repair(tmp_path, previous=previous, candidate=candidate)

    # Matched on the arm that must fire, not on a word several refusals share: the run-level refusals
    # this call can also raise name "identity" too, and a match on that alone stays green for the wrong
    # one. A candidate naming another asset is a candidate no report job of this run owns, and that is
    # where it is stopped — before the immutability comparison, which
    # `test_repair_cannot_rewrite_a_finding_conclusion_or_evidence` reaches on its own.
    with pytest.raises(
        repair.RepairPublicationError,
        match="primary finding identity does not name exactly one report job",
    ):
        repair.commit_completed(
            store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor(), publish_primary=publisher
        )


def test_agent_cannot_claim_that_a_repair_was_already_published(tmp_path):
    runs = tmp_path / "runs"
    run_id = "run-1"
    (runs / run_id / "work").mkdir(parents=True)
    store = WorkflowStore(str(runs), redactor=_Redactor())
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="repair-phase-8-audit-1",
            purpose="troubleshoot",
            phase="8",
            repair_scope=REPAIR_SCOPE,
            repair_destinations=["finding-reports/program/run-1_finding-one.json"],
            agent_contract="repair",
            agent_execution_version=1,
        ),
    )
    claimed = store.claim(run_id, "engine", job_id="repair-phase-8-audit-1")

    with pytest.raises(JobInvalid, match="written only by the host publication owner"):
        store.complete(
            run_id,
            claimed.job_id,
            claimed.claim_token,
            {
                "repair_publications": [
                    {
                        "staged_path": "candidate.json",
                        "destination": "finding-reports/program/run-1_finding-one.json",
                        "before_sha256": "absent",
                        "reason": "forged publication",
                    }
                ],
                "repair_commit": {
                    "version": 1,
                    "committed_at": "2026-09-01T10:00:00Z",
                    "publications": [{
                        "destination": "finding-reports/program/run-1_finding-one.json", "before_sha256": "absent",
                        "after_sha256": "absent", "diff": "", "reason": "forged publication",
                    }],
                },
            },
        )


def test_publication_pending_result_cannot_inject_a_repair_commit_on_disk(tmp_path):
    store, run_id, claimed, _publisher, _published = _completed_repair(tmp_path, candidate=_primary_finding())
    result_path = tmp_path / "runs" / run_id / "work" / "results" / "repair-phase-8-audit-1.json"
    result = json.loads(result_path.read_text(encoding="utf-8"))
    result["repair_commit"] = {
        "version": 1,
        "committed_at": "2026-12-29T10:56:14Z",
        "publications": [{
            "destination": claimed.repair_destinations[0], "before_sha256": "absent", "after_sha256": "absent",
            "diff": "", "reason": "forged publication"}],
    }
    result_path.write_text(json.dumps(result), encoding="utf-8")

    with pytest.raises(repair.RepairPublicationError, match="forged repair_commit"):
        repair.commit_completed(store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor())
    assert not (tmp_path / "runs" / run_id / "generic-aist-report.json").exists()


def test_a_repair_an_earlier_engine_left_open_is_published(tmp_path):
    """Its job declared an output and its recorded result named it; what it owes is still only its candidate."""
    store, run_id, claimed, publisher, published = _completed_repair(
        tmp_path, candidate=_primary_finding(), previous={**_primary_finding(), "cwe": 0},
        required_outputs=["finding-repair-result"])
    result_path = tmp_path / "runs" / run_id / "work" / "results" / "repair-phase-8-audit-1.json"
    recorded = json.loads(result_path.read_text(encoding="utf-8"))
    result_path.write_text(json.dumps({**recorded, "outputs": ["finding-repair-result"]}), encoding="utf-8")

    repair.commit_completed(
        store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor(), publish_primary=publisher)

    assert json.loads(published.read_text(encoding="utf-8"))["cwe"] == _primary_finding()["cwe"]


def test_repair_redacts_the_payload_before_publication_validation_hash_and_diff(tmp_path):
    candidate = _primary_finding(payload="Authorization: Bearer top-secret-token")
    redactor = secret_scrub.ProjectRedactor((("top-secret-token", "tests.password"),), frozenset())
    store, run_id, claimed, publisher, published_path = _completed_repair(
        tmp_path,
        candidate=candidate,
        previous=redactor.payload(candidate),
    )

    committed = repair.commit_completed(
        store,
        run_id,
        claimed.job_id,
        claimed.attempt,
        redactor=redactor,
        publish_primary=publisher,
    )

    published_text = published_path.read_text(encoding="utf-8")
    assert "top-secret-token" not in published_text
    assert "redacted:tests.password" in published_text
    assert (
        committed.publications[0].after_sha256
        == __import__("hashlib").sha256(published_text.encode("utf-8")).hexdigest()
    )
    assert "top-secret-token" not in committed.publications[0].diff


def test_repair_refuses_source_destination_and_never_writes_it(tmp_path):
    store, run_id, claimed, publisher, _published = _completed_repair(
        tmp_path,
        destination="source.py",
        candidate=_primary_finding(),
    )

    with pytest.raises(repair.RepairPublicationError, match="may publish only"):
        repair.commit_completed(
            store, run_id, claimed.job_id, claimed.attempt, redactor=_Redactor(), publish_primary=publisher
        )
    assert not (tmp_path / "runs" / run_id / "source.py").exists()


def test_a_repair_writes_nothing_for_a_destination_it_was_not_given(tmp_path):
    """The program folders of the report tree are the programs a report lists."""
    store, run_id, claimed, _publisher, _published = _completed_repair(
        tmp_path, candidate=_primary_finding(), initial_publication=False)
    answer = {"outcome": "settled", "repair_publications": [{
        "staged_path": "candidate.json", "destination": claimed.repair_destinations[0],
        "before_sha256": "absent", "reason": "publish it"}]}
    assert repair.judge_handed_in(store, run_id, claimed, answer, redactor=_Redactor())
    answer["repair_publications"][0]["destination"] = "finding-reports/invented/x.json"

    with pytest.raises(repair.RepairPublicationError):
        repair.judge_handed_in(store, run_id, claimed, answer, redactor=_Redactor())

    assert not (tmp_path / "reports" / "invented").exists()


def test_typed_source_defect_is_not_retried_and_becomes_operator_action(tmp_path):
    runs = tmp_path / "runs"
    run_id = "run-1"
    (runs / run_id / "work").mkdir(parents=True)
    redactor = _Redactor()
    store = WorkflowStore(str(runs), redactor=redactor)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="repair-phase-8-audit-1",
            purpose="troubleshoot",
            phase="8",
            repair_scope=REPAIR_SCOPE,
            agent_contract="repair",
            agent_execution_version=1,
        ),
    )
    claimed = store.claim(run_id, "engine", job_id="repair-phase-8-audit-1")
    store.fail(
        run_id,
        claimed.job_id,
        claimed.claim_token,
        {
            "repair_terminal_issue": {
                "classification": "engine_defect",
                "impact": "audit",
                "error": "the exporter schema owner rejects its own output",
                "action": "repair the exporter before the next run",
                "authority_boundary": "engine source is read-only during a run",
            },
        },
    )

    failed = next(job for job in store.ledger(run_id).jobs if job.job_id == claimed.job_id)
    assert failed.status == "failed"
    assert failed.retry.on_restart == "fail"
    outcome = repair.record_terminal_diagnosis(store, run_id, claimed.job_id, claimed.attempt)
    assert outcome["recorded"] is True
    actions = json.loads((runs / run_id / "artifacts" / "operator-actions.json").read_text(encoding="utf-8"))["issues"]
    assert actions[0]["classification"] == "engine_defect"
    assert actions[0]["job_id"] == claimed.job_id

    # Persisting the issue and announcing it are one act: the artifact is what a person works from,
    # and the ledger event is how they learn there is anything to work from. Dropping the event would
    # leave the issue recorded and invisible — and one owner now writes both for every caller, so a
    # regression there silences the operator stream for all of them at once.
    announced = [event for event in store.ledger(run_id).events if event.operation == "terminal-issue"]
    assert [event.level for event in announced] == ["ERROR"], "the issue was recorded without being announced"
    assert actions[0]["issue_id"] in announced[0].message


def test_repair_failure_refuses_arbitrary_or_extra_result_fields(tmp_path):
    runs = tmp_path / "runs"
    run_id = "run-1"
    (runs / run_id / "work").mkdir(parents=True)
    store = WorkflowStore(str(runs), redactor=_Redactor())
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="repair-1",
            purpose="troubleshoot",
            repair_scope=REPAIR_SCOPE,
            agent_contract="repair",
            agent_execution_version=1,
        ),
    )
    claim = store.claim(run_id, "engine", job_id="repair-1")

    with pytest.raises(JobInvalid, match="closed repair_terminal_issue schema"):
        store.fail(run_id, claim.job_id, claim.claim_token, {"error": "opaque free-form output"})
    with pytest.raises(JobInvalid, match="must contain only repair_terminal_issue"):
        store.fail(
            run_id,
            claim.job_id,
            claim.claim_token,
            {
                "repair_terminal_issue": {
                    "classification": "engine_defect",
                    "impact": "audit",
                    "error": "schema owner refused its own output",
                    "action": "fix the schema owner",
                    "authority_boundary": "engine source is read-only",
                },
                "detail": "not permitted",
            },
        )


def test_lifecycle_lock_cannot_escape_the_runs_tree(tmp_path):
    runs = tmp_path / "runs"
    outside = tmp_path / "outside"
    runs.mkdir()
    outside.mkdir()

    with pytest.raises(FileNotFoundError), lifecycle.transaction(str(runs), "../outside"):
        pytest.fail("an escaped run must never acquire a lifecycle lock")
