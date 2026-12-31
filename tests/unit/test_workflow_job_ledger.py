"""The job ledger: atomic claims, open investigative content, durable operator signals."""

import json
import multiprocessing
import pathlib
import threading

import pytest
from dastlib import host_run_spool as spool, run_folder
from dastlib.domain.workflow_models import (
    JOB_STATUSES,
    WORKFLOW_OPERATIONS,
    ExecutionFailure,
    FailureCause,
    RetryBound,
    RetryPolicy,
    ValidationRequirement,
    WorkflowJob as _WorkflowJob,
)
from dastlib.findings import check_publication
from dastlib.gateway import stream_log as stream_log_mod
from dastlib.observability import metrics as metrics_mod
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow.queue_updates import QueueDelta
from dastlib.workflow.store import JobConflict, JobInvalid, WorkflowRunNotFound, WorkflowStore

from tests.conftest import workflow_store as _store, write_check_plan


def WorkflowJob(**fields):
    """Typed test factory: production deliberately has no contract inference."""
    if fields.get("executor", "agent") == "agent":
        contract = fields.get("agent_contract")
        if not contract:
            if fields.get("repair_scope"):
                contract = "repair"
            elif fields.get("queue_name") in {"verify", "prodval", "report"}:
                contract = fields["queue_name"]
            else:
                contract = {
                    "check": "check",
                    "validate": "verify",
                    "report": "report",
                    "discover": "discovery",
                }.get(fields.get("purpose"), "research")
            fields["agent_contract"] = contract
        fields.setdefault("agent_execution_version", 1)
    return _WorkflowJob(**fields)


class _Logger:
    def __init__(self, records=None, fields=None):
        self.records = records if records is not None else []
        self.fields = fields or {}

    def bind(self, **fields):
        return _Logger(self.records, self.fields | fields)

    def info(self, event, **fields):
        self.records.append({"level": "info", "event": event, **self.fields, **fields})

    def error(self, event, **fields):
        self.records.append({"level": "error", "event": event, **self.fields, **fields})


def _runs(tmp_path, run_id="run-step-2", *, host="api.example.test", env_rules="controlled-write"):
    """A run as `snapshot` leaves it: the resolved target is what states the tier a job carries and the
    surface an agent-added job may scope, so a fixture without one is a run nothing can be added to."""
    runs_dir = tmp_path / "runs"
    (runs_dir / run_id / "snapshot").mkdir(parents=True)
    (runs_dir / run_id / "snapshot" / "resolved-target.json").write_text(
        json.dumps({"target_name": "t", "target_host": host, "env_rules": env_rules}), encoding="utf-8"
    )
    (runs_dir / run_id / "snapshot" / "target-spec.armed.json").write_text(
        json.dumps({
            "name": "t",
            "assets": [{"id": "api"}],
            "environments": {
                "prod": {"rules": "controlled-write", "addresses": {"api": "https://prod.example.test"}},
            },
        }),
        encoding="utf-8",
    )
    return runs_dir, run_id


def _claim_in_process(runs_dir, run_id, ready, start, answers):
    store = _store(runs_dir)
    ready.put(True)
    start.wait()
    try:
        job = store.claim(run_id, f"worker-{multiprocessing.current_process().pid}", job_id="race")
        answers.put(job.claim_token if job else None)
    except JobConflict:
        answers.put(None)


@pytest.mark.parametrize(
    ("job", "message"),
    [
        (_WorkflowJob(job_id="missing-contract", phase="6"), "explicit agent_contract"),
        (
            _WorkflowJob(job_id="wrong-version", phase="6", agent_contract="check"),
            "execution version 1",
        ),
        (
            _WorkflowJob(
                job_id="mechanical-contract", phase="6", executor="engine",
                agent_contract="check", agent_execution_version=1,
            ),
            "mechanical work leaves",
        ),
        (
            _WorkflowJob(
                job_id="unconfined-repair", phase="6", agent_contract="repair",
                agent_execution_version=1,
            ),
            "confined derived-artifacts scope",
        ),
    ],
)
def test_job_creation_requires_the_explicit_execution_contract(job, message, tmp_path):
    runs_dir, run_id = _runs(tmp_path)

    with pytest.raises(JobInvalid, match=message):
        _store(runs_dir).add_job(run_id, job)


def test_an_open_pre_cutover_agent_job_is_refused_at_claim_without_adaptation(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    ledger_path = pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), run_id))
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.write_text(json.dumps({
        "version": 1,
        "revision": 0,
        "run_id": run_id,
        "jobs": [{
            "job_id": "old-open-job",
            "executor": "agent",
            "purpose": "check",
            "phase": "6",
            "status": "pending",
            "agent_contract": "",
            "agent_execution_version": 0,
        }],
        "events": [],
    }), encoding="utf-8")

    with pytest.raises(JobInvalid, match="execution_contract_mismatch"):
        _store(runs_dir).claim(run_id, "runner", job_id="old-open-job")

    old = _store(runs_dir).ledger(run_id).jobs[0]
    assert old.status == "pending" and old.attempt == 0


def test_two_processes_cannot_claim_the_same_job(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _store(runs_dir).add_job(
        run_id, WorkflowJob(job_id="race", objective="Investigate the observed authorization lead")
    )
    context = multiprocessing.get_context("fork")
    ready, start, answers = context.Queue(), context.Event(), context.Queue()
    processes = [
        context.Process(
            target=_claim_in_process,
            args=(str(runs_dir), run_id, ready, start, answers),
        )
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    assert ready.get(timeout=5) and ready.get(timeout=5)
    start.set()
    claims = [answers.get(timeout=5), answers.get(timeout=5)]
    for process in processes:
        process.join(timeout=5)
        assert process.exitcode == 0

    assert sum(bool(token) for token in claims) == 1
    assert _store(runs_dir).ledger(run_id).jobs[0].attempt == 1


def test_capacity_and_concurrency_key_are_checked_in_the_claim_transaction(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    for job_id in ("one", "two"):
        store.add_job(run_id, WorkflowJob(
            job_id=job_id, phase="6", concurrency_key="asset:a", objective=job_id,
        ))
    barrier = threading.Barrier(3)
    claimed = []

    def attempt():
        barrier.wait()
        row = store.claim_eligible(
            run_id,
            "engine",
            candidate_job_ids=("one", "two"),
            capacity=2,
        )
        claimed.append(row.job_id if row else None)

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for thread in threads:
        thread.start()
    barrier.wait()
    for thread in threads:
        thread.join()

    assert sorted(value for value in claimed if value) == ["one"]
    assert [job.status for job in store.ledger(run_id).jobs].count("running") == 1


def test_compare_and_set_rejects_a_stale_revision(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    revision = store.ledger(run_id).revision
    store.add_job(run_id, WorkflowJob(job_id="first", objective="First lead"), expected_revision=revision)

    with pytest.raises(JobConflict, match="expected 0"):
        store.add_job(
            run_id,
            WorkflowJob(job_id="second", objective="Independent lead"),
            expected_revision=revision,
        )


def test_restart_applies_each_running_jobs_policy_and_keeps_attempt_history(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    pathlib.Path(run_folder.integration_context_file(str(runs_dir), run_id)).write_text(
        json.dumps({"execution_policy": {"session_capacity": 3}}), encoding="utf-8",
    )
    store = _store(runs_dir, now=lambda: "2026-08-20T10:00:00Z")
    for job_id, policy in (("again", "requeue"), ("owned", "keep-running"), ("terminal", "fail")):
        store.add_job(
            run_id,
            WorkflowJob(
                job_id=job_id,
                objective=f"Recover {job_id}",
                executor="engine",
                purpose="mechanical",
                retry=RetryPolicy(on_restart=policy),
            ),
        )
        store.claim(run_id, "worker-before-crash", job_id=job_id)

    recovered = store.recover(run_id, interrupted_before="2026-08-20T10:01:00Z")
    statuses = {job.job_id: job.status for job in store.ledger(run_id).jobs}

    assert {job.job_id for job in recovered} == {"again", "terminal"}
    terminal = next(job for job in recovered if job.job_id == "terminal")
    assert terminal.restart_blocked is True
    assert statuses == {"again": "pending", "owned": "running", "terminal": "failed"}
    assert store.claim(run_id, "worker-after-crash", job_id="again").attempt == 2


def test_five_free_form_validation_factors_use_one_generic_completion_path(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    requirements = [
        ValidationRequirement(id=f"factor-{index}", objective=f"Caller condition {index}") for index in range(5)
    ]
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="verify-five",
            purpose="validate",
            objective="Independently validate the finding",
            validation_requirements=requirements,
        ),
    )
    claim = store.claim(run_id, "verifier", job_id="verify-five")

    with pytest.raises(JobInvalid, match="factor-4"):
        store.complete(
            run_id,
            claim.job_id,
            claim.claim_token,
            {"validation_requirements": [{"id": f"factor-{index}", "outcome": "met"} for index in range(4)]},
        )
    rejected = store.ledger(run_id).events[-1]
    assert rejected.level == "ERROR"
    assert rejected.operation == "rejected"
    assert "factor-4" in rejected.message
    assert "next action:" in rejected.message

    result = {
        "outcome": "completed",
        "validation_requirements": [
            {"id": f"factor-{index}", "outcome": "met", "detail": f"evidence-{index}"} for index in range(5)
        ],
    }
    completed = store.complete(run_id, claim.job_id, claim.claim_token, result)

    assert completed.status == "completed"
    assert [row.outcome for row in completed.validation_requirements] == ["met"] * 5
    assert json.loads((runs_dir / run_id / completed.result_ref).read_text()) == result


def test_complete_refuses_a_claim_whose_declared_output_did_not_land(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="discovery", required_outputs=["artifacts/discovery.json"]))
    claim = store.claim(run_id, "agent", job_id="discovery")

    with pytest.raises(JobInvalid, match="artifacts/discovery.json"):
        store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"})

    assert store.ledger(run_id).jobs[0].status == "running"
    artifact = runs_dir / run_id / "artifacts" / "discovery.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("{}", encoding="utf-8")
    completed = store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"})
    assert completed.status == "completed"


def test_cleanup_output_must_belong_to_the_run_and_name_each_resource_once(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="close", required_outputs=["artifacts/cleanup.json"]))
    claim = store.claim(run_id, "agent", job_id="close")
    artifact = runs_dir / run_id / "artifacts" / "cleanup.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text(
        json.dumps(
            {
                "version": 1,
                "run_id": "another-run",
                "job_id": "close",
                "attempt": 1,
                "resources": [],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(JobInvalid, match="artifacts/cleanup.json"):
        store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"})

    artifact.write_text(
        json.dumps(
            {
                "version": 1,
                "run_id": run_id,
                "job_id": "close",
                "attempt": 1,
                "resources": [],
            }
        ),
        encoding="utf-8",
    )
    assert store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"}).status == "completed"


def test_a_failed_attempt_tells_a_person_the_reason_its_settling_site_gave(tmp_path):
    """A failed close, a refused packet and a lost session state their reason in `detail`; read from other
    keys only, the transition a person sees says nothing about why the job failed."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="close", objective="Close the run"))
    claim = store.claim(run_id, "agent", job_id="close")

    store.fail(run_id, "close", claim.claim_token, {"outcome": "failed", "detail": "the delete call returned 500"})

    failed = [event for event in store.ledger(run_id).events if event.operation == "failed"]
    assert failed and "the delete call returned 500" in failed[-1].message


def test_a_closer_whose_skill_growth_cannot_be_validated_does_not_complete(tmp_path):
    """The checks are grown from these lessons, so a lesson the validator refuses must stop the closer here, where
    it can still be answered."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="close", required_outputs=["artifacts/skill-growth.json"]))
    claim = store.claim(run_id, "agent", job_id="close")
    growth = pathlib.Path(run_folder.artifact_file(str(runs_dir), run_id, "skill-growth.json"))
    growth.parent.mkdir(parents=True, exist_ok=True)
    confirmed = {"target": "qa.example.test", "item": "reflected input", "status": "vuln", "check_id": "XSS-1"}
    pathlib.Path(run_folder.check_results_file(str(runs_dir), run_id)).write_text(json.dumps([confirmed]), "utf-8")

    growth.write_text(json.dumps({"version": 2, "run_id": run_id, "lessons": [
        {"skill": "../outside", "check_ids": ["XSS-1"], "lesson": "learned"},
    ]}), encoding="utf-8")
    with pytest.raises(JobInvalid, match="artifacts/skill-growth.json"):
        store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"})

    growth.write_text(json.dumps({"version": 2, "run_id": run_id, "lessons": []}), encoding="utf-8")
    assert store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"}).status == "completed"


def test_full_environment_job_requires_owned_resource_cleanup_identity(tmp_path):
    runs_dir, run_id = _runs(tmp_path, env_rules="full")
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="phase-3-environment-preparation",
            env_rules="full",
            required_outputs=["artifacts/runbook.json"],
        ),
    )
    claim = store.claim(run_id, "agent", job_id="phase-3-environment-preparation")
    artifact = runs_dir / run_id / "artifacts" / "runbook.json"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("{}", encoding="utf-8")

    with pytest.raises(JobInvalid, match="artifacts/runbook.json"):
        store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"})

    cleanup_path = tmp_path / "dast" / "targets" / "qa-target" / "cleanup.md"
    cleanup_path.parent.mkdir(parents=True)
    cleanup_path.write_text("# Reviewed cleanup\n", encoding="utf-8")
    artifact.write_text(
        json.dumps(
            {
                "resources": [
                    {
                        "resource": "tester",
                        "status": "ready",
                        "resource_id": "account-42",
                        "kind": "account",
                        "created_this_run": True,
                        "ownership_marker": run_id,
                        "cleanup_runbook": "dast/targets/qa-target/cleanup.md",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    valid = artifact.read_text(encoding="utf-8")
    for missing in ("resource_id", "ownership_marker", "cleanup_runbook"):
        incomplete = json.loads(valid)
        del incomplete["resources"][0][missing]
        artifact.write_text(json.dumps(incomplete), encoding="utf-8")
        with pytest.raises(JobInvalid, match="artifacts/runbook.json"):
            store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"})
    artifact.write_text(valid, encoding="utf-8")
    assert store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"}).status == "completed"


def test_complete_requires_a_verdict_for_every_row_in_a_grouped_work_unit(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    plan_dir = runs_dir / run_id / "plan"
    plan_dir.mkdir()
    write_check_plan(plan_dir.parent, [
        {"id": "NET-a-one", "target": "a.example", "origin": "scenario"},
        {"id": "NET-a-two", "target": "a.example", "origin": "scenario"},
    ])
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="asset-a",
            purpose="check",
            origin="scenario",
            inputs=["NET-a-one", "NET-a-two"],
            scope=["a.example"],
            required_outputs=["verdicts:inputs"],
        ),
    )
    claim = store.claim(run_id, "agent", job_id="asset-a")
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps([{
            "check_id": "NET-a-one", "item": "First network behaviour", "target": "a.example",
            "status": "safe",
        }]),
        encoding="utf-8",
    )

    with pytest.raises(JobInvalid, match="verdicts:inputs"):
        store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"})

    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                {
                    "check_id": "NET-a-one", "item": "First network behaviour", "target": "a.example",
                    "status": "safe",
                },
                {
                    "check_id": "NET-a-two", "item": "Second network behaviour", "target": "a.example",
                    "status": "inconclusive",
                },
            ]
        ),
        encoding="utf-8",
    )
    assert store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"}).status == "completed"


def test_prodval_minting_refuses_an_unreadable_armed_spec_instead_of_stamping_no_asset(tmp_path):
    """Minting stamps the production asset into durable job state, so it must not guess one.

    A spec nobody can read states nothing about production standing. Read tolerantly, it answers `""`
    and the job is minted as though the target declared no production tier — work no agent can settle,
    carrying a claim about the target that came from a failure to read the run.

    The spec here is valid JSON that is not an object, which is the half of "unreadable" a torn write
    does not produce: the refusal has to name that too, and from the same reader.
    """
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    item = "AUTHZ bypass on /admin"
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps([{"target": "https://qa.example.test", "item": item, "check_id": "AUTHZ", "status": "vuln"}]),
        encoding="utf-8",
    )
    (runs_dir / run_id / "snapshot" / "target-spec.armed.json").write_text("[]", encoding="utf-8")

    with pytest.raises(JobInvalid, match="target-spec.armed.json"):
        store.update_queues(run_id, {"prodval": QueueDelta.requested(add=[item])}, target="https://qa.example.test")

    assert not [job for job in store.ledger(run_id).jobs if job.queue_name == "prodval"], \
        "a prodval job was minted from a production standing the run could not read"


@pytest.mark.parametrize("queue_name", ("verify", "prodval", "report"))
def test_queue_jobs_close_only_after_their_owned_durable_result_exists(tmp_path, queue_name):
    runs_dir, run_id = _runs(tmp_path)
    reports_dir = tmp_path / "reports"
    store = _store(runs_dir, reports_dir=str(reports_dir))
    item = "AUTHZ bypass on /admin"
    source_asset = "https://qa.example.test"
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                {"target": source_asset, "item": item, "check_id": "AUTHZ", "status": "vuln"},
            ]
        ),
        encoding="utf-8",
    )
    store.update_queues(
        run_id,
        {
            "verify": QueueDelta.requested(add=[item]),
            "prodval": QueueDelta.requested(add=[item]),
            "report": QueueDelta.requested(add=[item]),
        },
        target=source_asset,
    )

    jobs = {
        job.queue_name: store.claim(run_id, f"{job.queue_name}-worker", job_id=job.job_id)
        for job in store.ledger(run_id).jobs
        if job.queue_name == queue_name
    }
    for job in jobs.values():
        with pytest.raises(JobInvalid, match=job.required_outputs[0]):
            store.complete(
                run_id,
                job.job_id,
                job.claim_token,
                {"outputs": ["verify-result", "prodval-result", "report-result"]},
            )

    verify_dir = runs_dir / run_id / "artifacts" / "verify"
    verify_dir.mkdir(parents=True)
    (verify_dir / "AUTHZ.json").write_text(
        json.dumps(
            {
                "source_verdict_id": next(iter(jobs.values())).source_verdict_id,
                "item": item,
                "verdict": "CONFIRMED",
                "decisive_evidence": "HTTP 200",
            }
        ),
        encoding="utf-8",
    )
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                    {"target": source_asset, "item": item, "check_id": "AUTHZ", "status": "vuln"},
                {
                    "target": "https://qa.example.test",
                    "item": item,
                    "check_id": "PRODVAL-AUTHZ",
                    "status": "safe",
                },
            ]
        ),
        encoding="utf-8",
    )
    sidecar_dir = reports_dir / "target"
    sidecar_dir.mkdir(parents=True)
    (sidecar_dir / f"{run_id}_authz.json").write_text(
        json.dumps(
            {
                    "title": "Authorization bypass",
                    "source_item": item,
                    "asset": source_asset,
                "severity": {"label": "High"},
            }
        ),
        encoding="utf-8",
    )

    if "prodval" in jobs:
        with pytest.raises(JobInvalid, match="prod-validation:inputs"):
            store.complete(run_id, jobs["prodval"].job_id, jobs["prodval"].claim_token, {"outcome": "settled"})

    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                    {"target": source_asset, "item": item, "check_id": "AUTHZ", "status": "vuln"},
                {
                    "target": "https://prod.example.test",
                    "item": item,
                    "check_id": "PRODVAL-AUTHZ",
                    "status": "safe",
                },
            ]
        ),
        encoding="utf-8",
    )

    for job in jobs.values():
        assert store.complete(run_id, job.job_id, job.claim_token, {"outcome": "settled"}).status == "completed"


def test_a_queue_update_dedups_and_lets_a_removal_beat_an_add_in_the_same_call(tmp_path):
    """`state-set` takes both lists in one call; the rule the engine applies is that the removal wins."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)

    store.update_queues(run_id, {"verify": QueueDelta.requested(add=["keep", "keep", "drop"], remove=["drop"])})

    assert [(job.queue_item, job.status) for job in store.ledger(run_id).jobs] == [("keep", "pending")]


def test_an_item_whose_job_failed_once_keeps_that_job_when_it_is_queued_again(tmp_path):
    """A second job beside one the run still retries works the same item twice, each with its own retries."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.update_queues(run_id, {"verify": QueueDelta.requested(add=["candidate"])})
    claimed = store.claim(run_id, "runner")
    store.fail(run_id, claimed.job_id, claimed.claim_token, {"detail": "the session was cut off"},
               cause=FailureCause(execution=ExecutionFailure()))

    store.update_queues(run_id, {"verify": QueueDelta.requested(add=["candidate"])})

    assert [(job.job_id, job.status) for job in store.ledger(run_id).jobs] == [(claimed.job_id, "failed")]


def test_queue_items_preserve_the_exact_verdict_item(tmp_path):
    """Derived queues address verdicts by exact item, so normalization must not silently redirect work."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.update_queues(run_id, {"report": QueueDelta.requested(add=[" finding-a ", "finding-a"])})

    store.update_queues(run_id, {"report": QueueDelta.requested(remove=["finding-a"])})

    assert [(job.queue_item, job.status) for job in store.ledger(run_id).jobs] == [
        (" finding-a ", "pending"),
        ("finding-a", "cancelled"),
    ]
    assert store.required_jobs_open(run_id) == 1


def test_an_explicitly_removed_item_cannot_be_regenerated_as_new_work(tmp_path):
    """A tombstone preserves the operator's cancellation when a source repeats the same obligation."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.update_queues(run_id, {"verify": QueueDelta.requested(add=["candidate"])})
    store.update_queues(run_id, {"verify": QueueDelta.requested(remove=["candidate"])})

    store.update_queues(run_id, {"verify": QueueDelta.requested(add=["candidate"])})

    jobs = store.ledger(run_id).jobs
    assert [job.status for job in jobs] == ["cancelled"]
    assert len({job.job_id for job in jobs}) == 1
    assert {job.queue_item for job in jobs} == {"candidate"}
    assert store.required_jobs_open(run_id) == 0
    assert not jobs[0].result_ref


def test_a_job_naming_a_phase_the_run_never_enters_is_refused(tmp_path):
    """`phase` is what the operator log line and every phase-scoped completion count read, so a value
    outside the run's own phase vocabulary would name a stage nothing matches."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)

    with pytest.raises(JobInvalid, match="phase"):
        store.add_job(run_id, WorkflowJob(job_id="off-plan", phase="12", objective="work"))

    assert store.ledger(run_id).jobs == []


def test_a_settled_queue_job_stays_a_row_and_stops_counting_as_outstanding(tmp_path):
    """Removal retains a cancelled row without inventing a completed result."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.update_queues(run_id, {"report": QueueDelta.requested(add=["finding-a", "finding-b"])})

    store.update_queues(run_id, {"report": QueueDelta.requested(remove=["finding-a"])})

    assert store.required_jobs_open(run_id) == 1
    assert sorted((job.queue_item, job.status) for job in store.ledger(run_id).jobs) == [
        ("finding-a", "cancelled"),
        ("finding-b", "pending"),
    ]


def test_work_refused_on_every_attempt_stops_being_handed_out_and_reaches_a_person(tmp_path):
    """An unbounded retry turns one unacceptable result into unbounded spend — each attempt is a
    whole agent session. At the cap the job carries the terminal policy the dispatcher already reads,
    and the operator action carries every distinct refusal so a person can see repeating it was futile.
    """
    from dastlib.run import operator_actions as operator_actions_mod

    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="lead", objective="Chase the authorization lead"))
    for detail in ("cannot return new_jobs", "path must not start with '/'", "cannot return new_jobs"):
        claimed = store.claim(run_id, "worker", job_id="lead")
        store.fail(run_id, "lead", claimed.claim_token, {"detail": detail},
                   cause=FailureCause(futile=True))
        if store.ledger(run_id).jobs[0].futile_attempts < 3:
            store.requeue(run_id, "lead")

    settled = store.abandon_exhausted_retry(run_id, "lead")

    assert (settled.status, settled.retry.on_restart) == ("failed", "fail")
    assert settled.futile_attempts == 3
    assert [row.detail for row in store.refusals(run_id, "lead")] == [
        "cannot return new_jobs", "path must not start with '/'",
    ]
    recorded = operator_actions_mod.records(str(runs_dir), run_id)
    assert len(recorded) == 1
    assert "cannot return new_jobs; path must not start with '/'" in recorded[0]["error"]


def test_only_a_refused_result_spends_the_retry_bound(tmp_path):
    """An interruption, a lost result channel and a session that never started may all succeed next
    time; a complete answer the applicator rejects will be rejected again. Counting claims instead of
    refusals drops required work after three restarts and tells a person repetition was futile when it
    was never tried — and it also lets `recover()`, which never touches `attempt`, walk past the bound.
    """
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="lead", objective="Chase the authorization lead"))
    for _ in range(4):
        claimed = store.claim(run_id, "worker", job_id="lead")
        store.fail(run_id, "lead", claimed.claim_token,
                   {"detail": "one-shot result channel was lost"})
        store.requeue(run_id, "lead")

    job = store.ledger(run_id).jobs[0]

    assert job.attempt == 4, "the claim history still records every hand-out"
    assert job.futile_attempts == 0, "a transient failure spent the bound meant for futile attempts"
    assert store.refusals(run_id, "lead") == (), "a lost channel was handed back as a defect to repair"


def test_a_job_handed_out_again_for_a_stale_answer_keeps_its_retry_budget(tmp_path):
    """Reopening is the store's own operation for an answer that went stale, and it hands the job out
    again. A bound over handouts would let a stage or a review side that answered every time be cut off
    by its first failure, as if each answer had been a failed attempt."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="coverage", objective="Record coverage"))
    answered = RetryPolicy().max_attempts + 2
    for _ in range(answered):
        claim = store.claim(run_id, "engine", job_id="coverage")
        store.complete(run_id, "coverage", claim.claim_token, {"outcome": "settled"})
        store.reopen(run_id, "coverage")
    claim = store.claim(run_id, "engine", job_id="coverage")

    store.fail(run_id, "coverage", claim.claim_token, {"detail": "the artifact was briefly unreadable"})

    job = store.ledger(run_id).jobs[0]
    assert job.attempt == answered + 1, "every handout is still recorded"
    assert (job.failed_attempts, job.exhausted_bound) == (1, None)
    assert job.retry.on_restart == "requeue", "one failure after answered handouts ended the job"


@pytest.mark.parametrize("required", [True, False], ids=["required", "not required"])
@pytest.mark.parametrize("given_back", ["found stale", "handed back by its holder"])
def test_a_job_whose_handouts_keep_ending_without_a_result_stops_at_its_bound(tmp_path, given_back, required):
    """A session that dies, or a claim its holder gives back, is a handout that ended without a result.
    Returned to pending at the bound, the job would be handed out for ever. The transition that reaches
    the bound settles it and tells a person, whether or not the run depends on the job: the dispatcher
    retries only required work, so a person told by its retry policy alone never hears of the rest."""
    from dastlib.run import operator_actions as operator_actions_mod

    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="check", objective="Check the upload handler", required=required))
    bound = RetryPolicy().max_attempts
    for _ in range(bound):
        claim = store.claim(run_id, "engine", job_id="check")
        if given_back == "found stale":
            store.recover(run_id, interrupted_before=store.now(), job_id="check")
        else:
            store.requeue(run_id, "check", claim_token=claim.claim_token)

    job = store.ledger(run_id).jobs[0]
    assert (job.failed_attempts, job.status, job.retry.on_restart) == (bound, "failed", "fail")
    assert job.exhausted_bound == RetryBound.FAILURES
    assert job.handed_out_again is False
    with pytest.raises(JobConflict, match="not pending"):
        store.claim(run_id, "engine", job_id="check")
    told = operator_actions_mod.records(str(runs_dir), run_id)
    assert [(row["job_id"], row["error"]) for row in told] == [("check", "no attempt produced a result")]


def test_a_job_at_its_cap_is_settled_even_when_the_issue_cannot_be_published(tmp_path, monkeypatch):
    """Stopping the spend is the load-bearing half and must not depend on the reporting half.

    The operator-actions file is a separate write that can fail on its own — a full or unwritable runs
    tree. Raising then would abort the dispatch after the job was already made terminal, so the run would
    stop for a reporting fault. The transition's own operator line still says why the job stopped.
    """
    from dastlib.run import operator_actions as operator_actions_mod

    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(
        job_id="lead", objective="Chase the authorization lead", retry=RetryPolicy(max_futile_attempts=1),
    ))
    claimed = store.claim(run_id, "worker", job_id="lead")
    monkeypatch.setattr(
        operator_actions_mod, "record",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("runs tree is read-only")))

    settled = store.fail(run_id, "lead", claimed.claim_token, {"detail": "refused"}, cause=FailureCause(futile=True))

    assert (settled.status, settled.retry.on_restart) == ("failed", "fail")
    failure = [event for event in store.ledger(run_id).events if event.operation == "failed"][-1]
    assert "1 attempt(s) failed the same way" in failure.message


@pytest.mark.parametrize(
    "unreadable_row",
    ['{"attempt": 1, "detail": "cannot ret', '{"attempt": 1}'],
    ids=["torn row", "row that states no refusal"],
)
def test_a_job_settled_at_its_bound_tells_a_person_even_when_its_refusal_log_cannot_be_read(tmp_path, unreadable_row):
    """The refusal log is the detail of the operator action, not its condition. A log the reader cannot
    read whole — a line torn by a crash mid-append, a row that is no refusal — answers one typed error, so
    the settle records the action without the detail and says the log is unreadable. Read as "no
    refusals" it would hide that the attempts were ever refused; raised past the settle it would leave the
    job terminal with nobody told."""
    from dastlib import run_folder as run_folder_mod
    from dastlib.run import operator_actions as operator_actions_mod
    from dastlib.workflow import job_refusals as job_refusals_mod

    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(
        job_id="lead", objective="Chase the authorization lead", retry=RetryPolicy(max_futile_attempts=1),
    ))
    log = pathlib.Path(run_folder_mod.workflow_refusals_file(str(runs_dir), run_id, "lead"))
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text(unreadable_row + "\n", encoding="utf-8")
    claimed = store.claim(run_id, "worker", job_id="lead")

    settled = store.fail(run_id, "lead", claimed.claim_token, {"detail": "refused"}, cause=FailureCause(futile=True))

    assert (settled.status, settled.retry.on_restart) == ("failed", "fail")
    with pytest.raises(job_refusals_mod.RefusalLogUnreadable):
        store.refusals(run_id, "lead")
    told = operator_actions_mod.records(str(runs_dir), run_id)
    assert [row["job_id"] for row in told] == ["lead"]
    assert told[0]["error"].startswith("refused; the job's refusal log is unreadable")


def test_a_handout_that_stops_to_ask_a_gate_spends_no_attempt(tmp_path):
    """A stage that stops for a gate answer has not failed: a run whose gates are answered one at a time
    must not reach its retry bound by asking, nor wait out a backoff once the answer is in."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(
        job_id="stage", objective="Validate production", retry=RetryPolicy(max_attempts=1),
    ))
    claim = store.claim(run_id, "engine", job_id="stage")

    asked = store.fail(run_id, "stage", claim.claim_token, {"outcome": "waiting-gate"},
                       cause=FailureCause(awaits_answer=True))

    assert (asked.failed_attempts, asked.not_before, asked.exhausted_bound) == (0, "", None)
    assert asked.retry.on_restart == "requeue", "asking a gate spent the stage's whole bound"


def test_a_retained_lead_naming_work_the_ledger_already_holds_resolves_into_it_without_a_second_row(tmp_path):
    """Admission answers with the job the ledger already holds when a lead names identical work. Admitting
    a retained lead must then resolve it into that job: a second row under the same id is work the
    dispatcher hands out twice and an id lookup that answers with either."""
    from dastlib.domain.workflow_models import RejectedProposal

    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    held = store.add_job(run_id, WorkflowJob(job_id="lead", objective="Chase the authorization lead"))
    with store._ledger_lock(run_id):
        ledger = store._load_ledger(run_id)
        ledger.rejected_proposals.append(RejectedProposal(proposal=held, reason="retained before the plan existed"))
        store._write_ledger(run_id, ledger)

    store.readmit_retained_proposals(run_id)
    admitted = store.admit_waiting_questions(run_id)

    ledger = store.ledger(run_id)
    assert admitted == ("lead",)
    assert [row.job_id for row in ledger.jobs] == ["lead"], "the lead was added beside the job it names"
    assert ledger.rejected_proposals[0].admitted_job_id == "lead"


def test_requeue_returns_failed_work_and_a_holder_s_own_claim_but_not_another_s(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="lead", objective="Chase the authorization lead"))
    claimed = store.claim(run_id, "worker-a", job_id="lead")
    store.fail(run_id, "lead", claimed.claim_token, {"error": "the dependency was down"})

    assert store.requeue(run_id, "lead").status == "pending"

    held = store.claim(run_id, "worker-b", job_id="lead")
    with pytest.raises(JobConflict):
        store.requeue(run_id, "lead", claim_token="not-the-token")
    assert store.requeue(run_id, "lead", claim_token=held.claim_token).status == "pending"
    # The attempt history survives both trips, so a retry loop is visible rather than reset.
    assert store.ledger(run_id).jobs[0].attempt == 2


def test_only_the_holder_of_a_claim_can_settle_it(tmp_path):
    """The claim token is the ledger's authority boundary: without this, any worker settles any job."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="held", objective="Probe the upload endpoint"))
    store.claim(run_id, "worker-a", job_id="held")

    for token in ("", "another-worker-s-token"):
        with pytest.raises(JobConflict):
            store.complete(run_id, "held", token, {"outcome": "completed"})
        with pytest.raises(JobConflict):
            store.fail(run_id, "held", token, {"error": "no"})

    assert store.ledger(run_id).jobs[0].status == "running"


def test_adding_the_same_job_twice_is_idempotent_and_a_reused_id_for_other_work_is_refused(tmp_path):
    """A retrying agent depends on the first, and a colliding one on the second."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    job = WorkflowJob(job_id="lead-1", objective="Chase the authorization lead")

    first, again = store.add_job(run_id, job), store.add_job(run_id, job)

    assert (first.job_id, again.job_id) == ("lead-1", "lead-1")
    assert len(store.ledger(run_id).jobs) == 1
    with pytest.raises(JobConflict, match="different work"):
        store.add_job(run_id, WorkflowJob(job_id="lead-1", objective="Something else entirely"))


def test_a_job_that_would_break_lifecycle_identity_is_refused(tmp_path):
    """Each identity guard refuses the job without leaving a partial ledger row."""
    invalid = (
        (WorkflowJob(job_id="../../escape", objective="o"), "path-safe"),
        (WorkflowJob(job_id="ok", objective="o", status="running"), "unclaimed and pending"),
        # The accepted values as well as the field: the tuple is derived from `RestartPolicy`, and
        # deriving it from the members rather than their text puts `<RestartPolicy.REQUEUE: 'requeue'>`
        # in front of an operator.
        (
            WorkflowJob(job_id="ok", objective="o", retry=RetryPolicy(on_restart="never")),
            r"on_restart must be one of \('requeue', 'keep-running', 'fail'\)",
        ),
        (WorkflowJob(job_id="ok", objective="o", parent_job_id="ok"), "its own parent"),
        (WorkflowJob(job_id="ok", objective="o", parent_job_id="absent"), "does not exist"),
        (
            WorkflowJob(
                job_id="ok",
                objective="o",
                validation_requirements=[ValidationRequirement(id="")],
            ),
            "path-safe id",
        ),
        (
            WorkflowJob(
                job_id="ok",
                objective="o",
                validation_requirements=[ValidationRequirement(id="same"), ValidationRequirement(id="same")],
            ),
            "unique",
        ),
    )
    for index, (job, expected) in enumerate(invalid):
        runs_dir, run_id = _runs(tmp_path / str(index))
        store = _store(runs_dir)
        with pytest.raises(JobInvalid, match=expected):
            store.add_job(run_id, job)
        assert store.ledger(run_id).jobs == []


def test_an_event_level_outside_the_published_vocabulary_is_refused(tmp_path):
    """The level is what the operator stream and the gateway renderer bucket an event by, and the
    renderer publishes anything it does not recognise as the mildest one. So a level the store let
    through would reach an operator as INFO — an ERROR nobody is shown as an error. The guard is what
    stops that, and it refuses rather than rewriting, so the caller learns its vocabulary is wrong.

    Acceptance is asserted beside it, because the membership test is derived from the enum rather
    than spelled out: a derivation that stopped matching would refuse every valid level just as
    silently, and nothing else in the suite would say so.
    """
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)

    with pytest.raises(ValueError, match="workflow event level 'LOUD' is not INFO, WARN, ERROR"):
        store.record_event(run_id, "stage-started", "a level nothing publishes", level="LOUD")

    store.record_event(run_id, "stage-started", "a level stated in lower case", level="warn")

    assert [(event.level, event.message) for event in store.ledger(run_id).events] == [
        ("WARN", "a level stated in lower case")
    ], "the refused event was stored, or the accepted one was not normalised"


def test_a_run_id_that_leaves_the_runs_directory_is_not_a_run(tmp_path):
    runs_dir, _ = _runs(tmp_path)
    (tmp_path / "outside").mkdir()
    for run_id in ("../outside", ".", "", "absent"):
        with pytest.raises(WorkflowRunNotFound):
            _store(runs_dir).ledger(run_id)


def test_an_objective_too_long_for_a_log_line_is_cut_rather_than_carried_whole(tmp_path):
    """The bound is the only thing keeping an agent-authored objective out of the integrator's log page."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)

    store.add_job(run_id, WorkflowJob(job_id="wordy", objective="lead " * 200))

    message = store.ledger(run_id).events[0].message
    assert "…" in message and len(message) <= 900


def test_state_set_queue_update_is_one_atomic_ledger_transaction(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.update_queues(
        run_id,
        {
            "verify": QueueDelta.requested(add=["candidate-a"]),
            "report": QueueDelta.requested(add=["candidate-b"]),
        },
    )
    report_job = next(job for job in store.ledger(run_id).jobs if job.queue_name == "report")
    store.claim(run_id, "report-writer", job_id=report_job.job_id)

    with pytest.raises(JobConflict, match="holder of its claim"):
        store.update_queues(
            run_id,
            {
                "verify": QueueDelta.requested(remove=["candidate-a"]),
                "report": QueueDelta.requested(remove=["candidate-b"]),
            },
        )

    states = {job.queue_name: job.status for job in store.ledger(run_id).jobs}
    assert states == {"verify": "pending", "report": "running"}
    assert not (runs_dir / run_id / "work" / "results").exists()


def test_same_exact_item_on_two_assets_keeps_two_item_owned_queue_jobs(tmp_path):
    """Target resolves a real ambiguity without replacing the finding item in either work order."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)

    for target in ("api.example.test", "admin.example.test"):
        store.update_queues(
            run_id,
            {"verify": QueueDelta.requested(add=["Forged role header reaches an admin action"])},
            target=target,
        )

    jobs = [job for job in store.ledger(run_id).jobs if job.queue_name == "verify"]
    assert len(jobs) == 2
    assert {tuple(job.scope) for job in jobs} == {
        ("api.example.test",),
        ("admin.example.test",),
    }
    assert all(job.queue_item == "Forged role header reaches an admin action" for job in jobs)
    assert all(job.inputs == ["Forged role header reaches an admin action"] for job in jobs)


def test_a_ruling_on_another_verdict_of_the_same_item_does_not_close_the_job(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    item = "Forged role header reaches an admin action"
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps([
            {"target": "api.example.test", "item": item, "check_id": "AUTH-A", "status": "vuln"},
            {"target": "admin.example.test", "item": item, "check_id": "AUTH-B", "status": "vuln"},
        ]),
        encoding="utf-8",
    )
    store.update_queues(run_id, {"verify": QueueDelta.requested(add=[item])}, target="api.example.test")
    job = next(job for job in store.ledger(run_id).jobs if job.queue_name == "verify")
    claim = store.claim(run_id, "verifier", job_id=job.job_id)
    verify_dir = runs_dir / run_id / "artifacts" / "verify"
    verify_dir.mkdir(parents=True)
    artifact = verify_dir / f"{job.job_id}.json"
    other = next(row.identity for row in check_publication.recorded_results(str(runs_dir), run_id).rows
                 if row.target == "admin.example.test")
    artifact.write_text(
        json.dumps({"source_verdict_id": other, "item": item, "verdict": "CONFIRMED"}), encoding="utf-8")

    with pytest.raises(JobInvalid, match="verification:inputs"):
        store.complete(run_id, job.job_id, claim.claim_token, {"outcome": "settled"})

    artifact.write_text(
        json.dumps({"source_verdict_id": job.source_verdict_id, "item": item, "verdict": "CONFIRMED"}),
        encoding="utf-8",
    )
    assert store.complete(run_id, job.job_id, claim.claim_token, {"outcome": "settled"}).status == "completed"


def test_report_job_is_satisfied_only_by_its_items_report_on_its_asset(tmp_path):
    """A sibling asset's report must not complete this item-owned report job."""
    runs_dir, run_id = _runs(tmp_path)
    reports_dir = tmp_path / "reports"
    program_dir = reports_dir / "program"
    program_dir.mkdir(parents=True)
    store = _store(runs_dir, reports_dir=str(reports_dir))
    item = "Forged role header reaches an admin action"
    store.update_queues(run_id, {"report": QueueDelta.requested(add=[item])}, target="api.example.test")
    job = next(job for job in store.ledger(run_id).jobs if job.queue_name == "report")
    claim = store.claim(run_id, "report-writer", job_id=job.job_id)

    sibling = {
        "target": "program",
        "title": item,
        "asset": "admin.example.test",
        "severity": {"label": "High", "score": "8.0"},
        "source_item": item,
    }
    (program_dir / f"{run_id}_sibling.json").write_text(json.dumps(sibling), encoding="utf-8")
    with pytest.raises(JobInvalid, match="findings:inputs"):
        store.complete(run_id, job.job_id, claim.claim_token, {"outcome": "settled"})

    own = {**sibling, "asset": "api.example.test"}
    (program_dir / f"{run_id}_own.json").write_text(json.dumps(own), encoding="utf-8")
    assert store.complete(run_id, job.job_id, claim.claim_token, {"outcome": "settled"}).status == "completed"


def test_an_integrator_report_job_owes_only_the_curated_finding(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    (runs_dir / run_id / "integration-context.json").write_text(
        '{"contract_version": "2.0"}', encoding="utf-8")
    reports_dir = tmp_path / "reports"
    program_dir = reports_dir / "program"
    program_dir.mkdir(parents=True)
    store = _store(runs_dir, reports_dir=str(reports_dir))
    item = "Anonymous caller reaches the maintenance API"
    store.update_queues(run_id, {"report": QueueDelta.requested(add=[item])}, target="api.example.test")
    job = next(job for job in store.ledger(run_id).jobs if job.queue_name == "report")
    assert job.required_outputs == ["findings:inputs"]
    claim = store.claim(run_id, "report-writer", job_id=job.job_id)
    (program_dir / f"{run_id}_own.json").write_text(json.dumps({
        "target": "program",
        "title": item,
        "asset": "api.example.test",
        "severity": {"label": "High", "score": "8.0"},
        "source_item": item,
    }), encoding="utf-8")

    assert store.complete(
        run_id, job.job_id, claim.claim_token, {"outcome": "settled"}).status == "completed"


def test_report_job_outputs_do_not_depend_on_whether_an_integrator_is_waiting(tmp_path):
    """Every report job owes only its primary curated finding; Phase 8 owns integration publication."""
    runs_dir, run_id = _runs(tmp_path)
    reports_dir = tmp_path / "reports"
    program_dir = reports_dir / "program"
    program_dir.mkdir(parents=True)
    store = _store(runs_dir, reports_dir=str(reports_dir))
    item = "Anonymous caller reaches the maintenance API"
    store.update_queues(run_id, {"report": QueueDelta.requested(add=[item])}, target="api.example.test")
    job = next(job for job in store.ledger(run_id).jobs if job.queue_name == "report")
    assert job.required_outputs == ["findings:inputs"]
    claim = store.claim(run_id, "report-writer", job_id=job.job_id)
    (program_dir / f"{run_id}_own.json").write_text(json.dumps({
        "target": "program",
        "title": item,
        "asset": "api.example.test",
        "severity": {"label": "High", "score": "8.0"},
        "source_item": item,
    }), encoding="utf-8")

    assert store.complete(
        run_id, job.job_id, claim.claim_token, {"outcome": "settled"}).status == "completed"


def test_agent_check_registration_owns_its_id_and_rejects_derived_names(tmp_path):
    """A new investigative check becomes registered work before its mandatory check_id can be recorded."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    skill = pathlib.Path(store.project_root) / ".claude/commands/checks/trusted-headers.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\narguments: []\n---\nInvestigate trusted headers.\n", encoding="utf-8")
    declaration = {
        "purpose": "check",
        "phase": "6",
        "objective": "Check whether a forged role header reaches an admin action",
        "skill": "trusted-headers",
        "inputs": ["Forged role header reaches an admin action"],
        "scope": ["api.example.test"],
    }

    first_id = store.agent_job_id({**declaration, "job_id": "caller-choice", "origin": "floor"})
    second_id = store.agent_job_id({**declaration, "job_id": "another-choice", "origin": "agent"})
    assert first_id == second_id
    assert first_id.startswith("agent-")

    registered = store.add_job(run_id, WorkflowJob(job_id=first_id, origin="agent", **declaration))
    assert registered.required_outputs == ["verdicts:inputs"]

    for reserved in ("PRODVAL-agent-lead", "FIX-COMMIT-agent-lead"):
        with pytest.raises(JobInvalid, match="engine-reserved"):
            store.add_job(
                run_id,
                WorkflowJob(job_id=reserved, origin="agent", **declaration),
            )


def test_durable_operator_log_is_complete_without_a_duplicate_process_log(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    logger = _Logger()
    store = _store(runs_dir, logger=logger)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="validate-auth-bypass",
            phase="7",
            purpose="validate",
            objective="Independently confirm authorization bypass on partner API",
            scope=["api.example.test /partners/*"],
            required_outputs=["verdict", "evidence"],
            validation_requirements=[
                ValidationRequirement(id=f"condition-{index}", objective=f"Condition {index}") for index in range(5)
            ],
            origin="agent",
        ),
    )
    store.claim(run_id, "validator", job_id="validate-auth-bypass")

    assert logger.records == [], "successful operator transitions belong only to the durable AIST journal"

    counter = stream_log_mod.StreamCounters()
    first = stream_log_mod.workflow_lines(str(runs_dir), run_id, counter)
    assert len(first) == 2
    assert "scope: api.example.test /partners/*" in first[-1]
    assert "expected: verdict, evidence" in first[-1]
    assert "validation factors: 5" in first[-1]
    assert stream_log_mod.workflow_lines(str(runs_dir), run_id, counter) == ()


def test_failed_job_is_a_durable_error_event_with_retry_context(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="dependency-check",
            phase="3",
            purpose="troubleshoot",
            objective="Restore the scanner dependency required by the runbook",
            retry=RetryPolicy(on_restart="requeue"),
        ),
    )
    claim = store.claim(run_id, "runner", job_id="dependency-check")
    store.fail(run_id, claim.job_id, claim.claim_token, {"error": "scanner unavailable"})

    event = store.ledger(run_id).events[-1]
    assert event.level == "ERROR"
    assert event.operation == "failed"
    assert "Restore the scanner dependency" in event.message
    assert "scanner unavailable" in event.message
    assert "retry policy: requeue" in event.message
    assert "next action:" in event.message
    published = stream_log_mod.workflow_lines(str(runs_dir), run_id, stream_log_mod.StreamCounters())
    assert published[-1].startswith("[ERROR]")


def test_completed_work_publishes_its_duration_in_the_durable_aist_event(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="timed", phase="6", objective="Timed research"))
    claim = store.claim(run_id, "runner", job_id="timed")
    # Make the boundary deterministic without coupling the test to how many timestamps add/claim writes.
    with store._ledger_lock(run_id):
        ledger = store._load_ledger(run_id)
        next(row for row in ledger.jobs if row.job_id == "timed").claimed_at = "2026-08-20T10:00:00Z"
        store._write_ledger(run_id, ledger)
    store.now = lambda: "2026-08-20T10:00:01.250000Z"

    store.complete(run_id, "timed", claim.claim_token, {"outcome": "settled"})

    event = store.ledger(run_id).events[-1]
    assert event.duration_ms == 1250
    assert "duration: 1.250s" in event.message
    published = stream_log_mod.workflow_lines(str(runs_dir), run_id, stream_log_mod.StreamCounters())
    assert "duration: 1.250s" in published[-1]


def test_a_mechanical_stage_event_reaches_aist_and_prometheus(tmp_path):
    """Mechanical work is observable through the durable event path, never by somebody reading stdout."""
    runs_dir, run_id = _runs(tmp_path, "a" * 32)
    store = _store(runs_dir, now=lambda: "2026-08-20T10:15:00Z")
    spool.write_launch_request(str(runs_dir), run_id, target="perimeter", created_at="2026-08-20T10:00:00Z")

    store.record_event(run_id, "stage-started", "Phase 0 · external exposure measurement started", phase="0")

    assert stream_log_mod.workflow_lines(str(runs_dir), run_id, stream_log_mod.StreamCounters()) == (
        "[INFO] Phase 0 · external exposure measurement started",
    )
    collector = metrics_mod.RunTreeCollector(
        str(runs_dir),
        phases=("0",),
        check_statuses=(),
        steps=(),
        job_statuses=JOB_STATUSES,
        workflow_operations=WORKFLOW_OPERATIONS,
    )
    transitions = {
        dict(labels)["operation"]: value
        for labels, value in _metric_samples(collector, "dast_workflow_transitions").items()
    }
    assert transitions["stage-started"] == 1.0


def test_every_operation_the_engine_records_gets_a_metrics_series(tmp_path):
    """`WORKFLOW_OPERATIONS` is not a list of names: the collector emits one `dast_workflow_transitions`
    series per member and nothing at all for an operation outside it, so an operation the engine
    records and the enum omits is a row an operator's dashboard cannot see.

    Driven for every member rather than for a representative one, because the failure this guards is
    a member going missing — and a single-key assertion is green for every member but its own. That
    is how `cancelled` and `delayed` went unbucketed while two collector tests passed.
    """
    runs_dir, run_id = _runs(tmp_path, "b" * 32)
    store = _store(runs_dir, now=lambda: "2026-08-20T10:15:00Z")
    spool.write_launch_request(str(runs_dir), run_id, target="perimeter", created_at="2026-08-20T10:00:00Z")
    for operation in WORKFLOW_OPERATIONS:
        store.record_event(run_id, operation, f"recorded under {operation}", phase="0")

    collector = metrics_mod.RunTreeCollector(
        str(runs_dir),
        phases=("0",),
        check_statuses=(),
        steps=(),
        job_statuses=JOB_STATUSES,
        workflow_operations=WORKFLOW_OPERATIONS,
    )
    transitions = {
        dict(labels)["operation"]: value
        for labels, value in _metric_samples(collector, "dast_workflow_transitions").items()
    }

    assert set(transitions) == set(WORKFLOW_OPERATIONS), "an operation the engine records has no series"
    assert {operation: transitions[operation] for operation in ("cancelled", "delayed")} == {
        "cancelled": 1.0,
        "delayed": 1.0,
    }, "the operator tombstones store_control records are the ones a dashboard most needs"


def test_a_ledger_that_cannot_be_read_is_published_rather_than_passed_over(tmp_path):
    """This mirror is where an operator watches a run's work, so silence there reads as "no transitions".
    A run whose ledger is torn has to say so, while a run that has queued nothing stays quiet."""
    runs_dir, run_id = _runs(tmp_path)
    counter = stream_log_mod.StreamCounters()

    assert stream_log_mod.workflow_lines(str(runs_dir), run_id, counter) == ()

    ledger_path = pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), run_id))
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.write_text('{"jobs": [', encoding="utf-8")

    published = stream_log_mod.workflow_lines(str(runs_dir), run_id, counter)

    assert len(published) == 1
    assert published[0].startswith("[WARN]")
    # Once per change to the file, not once per tick of the reader loop.
    assert stream_log_mod.workflow_lines(str(runs_dir), run_id, counter) == ()


def _metric_samples(collector, name):
    for metric in collector.collect():
        if metric.name == name:
            return {tuple(sorted(sample.labels.items())): sample.value for sample in metric.samples}
    raise AssertionError(f"{name} was not collected")


def test_prometheus_reports_workflow_failures_and_progress_without_unbounded_labels(tmp_path):
    run_id = "a" * 32
    runs_dir, _ = _runs(tmp_path, run_id)
    store = _store(runs_dir, now=lambda: "2026-08-20T10:15:00Z")
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="secretly-unique-job-id",
            phase="7",
            purpose="validate",
            objective="An arbitrary and unique operator objective must not become a metric label",
        ),
    )
    claim = store.claim(run_id, "validator", job_id="secretly-unique-job-id")
    store.fail(run_id, claim.job_id, claim.claim_token, {"error": "validation dependency failed"})
    spool.write_launch_request(str(runs_dir), run_id, target="perimeter", created_at="2026-08-20T10:00:00Z")
    collector = metrics_mod.RunTreeCollector(
        str(runs_dir),
        phases=("7",),
        check_statuses=(),
        steps=(),
        job_statuses=JOB_STATUSES,
        workflow_operations=WORKFLOW_OPERATIONS,
    )

    jobs = {dict(labels)["status"]: value for labels, value in _metric_samples(collector, "dast_workflow_jobs").items()}
    transitions = {
        dict(labels)["operation"]: value
        for labels, value in _metric_samples(collector, "dast_workflow_transitions").items()
    }
    all_labels = [
        dict(labels)
        for name in ("dast_workflow_jobs", "dast_workflow_transitions")
        for labels in _metric_samples(collector, name)
    ]

    assert jobs == {
        "pending": 0.0,
        "running": 0.0,
        "publication_pending": 0.0,
        "waiting": 0.0,
        "cancelled": 0.0,
        "delayed": 0.0,
        "completed": 0.0,
        "failed": 1.0,
    }
    assert transitions["failed"] == 1.0
    assert list(_metric_samples(collector, "dast_workflow_last_transition_timestamp_seconds").values())[0] > 0
    assert all(set(labels) <= {"service", "environment", "status", "operation"} for labels in all_labels)
    # This run advanced its jobs and never wrote `run-state.json`, so a staleness rule that watched only
    # the state would report a working run as stalled.
    assert list(_metric_samples(collector, "dast_run_last_progress_timestamp_seconds").values())[0] > 0


def test_a_job_result_is_redacted_where_it_is_written(tmp_path):
    """A result is authored by whoever settles the job — a verifier quoting a live response — and both the
    stored file and the operator sentence lifted from it leave this box: the file with the run tree in the
    durable push, the sentence into the integrator's log page. A later scrub cannot repair either."""
    runs_dir, run_id = _runs(tmp_path)
    account_password = "qa-account-Passw0rd!"
    bearer = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1g"
    store = WorkflowStore(
        str(runs_dir),
        redactor=ProjectRedactor(((account_password, "accounts.qa.password"),), ()),
    )
    store.add_job(run_id, WorkflowJob(job_id="verify-lead", purpose="validate", objective="Validate"))
    claim = store.claim(run_id, "verifier", job_id="verify-lead")

    store.fail(
        run_id,
        "verify-lead",
        claim.claim_token,
        {
            "error": f"login as qa-admin with {account_password} returned 200",
            "detail": f"authorization: Bearer {bearer}",
        },
    )

    settled = next(job for job in store.ledger(run_id).jobs if job.job_id == "verify-lead")
    stored = json.loads((runs_dir / run_id / settled.error_ref).read_text())
    published = store.ledger(run_id).events[-1].message
    # The exact value from the credentials store is removed and its path named; a token recognised by
    # shape is truncated. Both rules apply to the whole payload, not to a named field list.
    assert account_password not in stored["error"]
    assert "«redacted:accounts.qa.password»" in stored["error"]
    assert bearer not in stored["detail"]
    assert "token-truncated" in stored["detail"]
    # And the sentence the integrator's log page shows carries neither.
    assert account_password not in published
    assert "qa-admin" in published


def test_a_job_keeps_the_address_it_was_minted_under_when_a_credential_occurs_inside_it(tmp_path):
    """Minting is idempotent on `job_id`, and it reads the declared ids back out of this file. A value from
    the credentials store that is also a substring of an id — a session cookie's name, a product word —
    would otherwise rename the row on the way to disk: the dispatcher then finds no job for the plan row,
    mints another on every pass, and the row stays pending while the duplicates accumulate. The job's
    authored prose is redacted in the same write."""
    runs_dir, run_id = _runs(tmp_path)
    store = WorkflowStore(
        str(runs_dir), redactor=ProjectRedactor((("session", "operator@prod.secret"),), ()))
    declared = WorkflowJob(
        job_id="row-floor-ATHN-session",
        purpose="check",
        objective="Execute plan row ATHN-session using the session cookie",
        inputs=["ATHN-session"],
        plan_rows=["ATHN-session"],
        plan_section="floor",
    )

    store.add_job(run_id, declared)
    store.add_job(run_id, declared)

    stored = json.loads((runs_dir / run_id / "work" / "jobs.json").read_text())
    assert [row["job_id"] for row in stored["jobs"]] == ["row-floor-ATHN-session"]
    assert stored["jobs"][0]["plan_rows"] == ["ATHN-session"]
    assert stored["jobs"][0]["inputs"] == ["ATHN-session"]
    assert "«redacted:operator@prod.secret»" in stored["jobs"][0]["objective"]


def test_one_ledger_write_reads_the_credential_sources_once_however_many_jobs_it_holds(tmp_path):
    """Every other writer waits for this one, so its cost must not grow with the ledger."""
    runs_dir, run_id = _runs(tmp_path)
    reads = []
    store = WorkflowStore(
        str(runs_dir), redactor=ProjectRedactor((), (), additional_loader=lambda: reads.append(1) or ()))
    cost = []
    for index in range(3):
        reads.clear()
        store.add_job(run_id, WorkflowJob(job_id=f"row-floor-ATHN-{index}", objective="Work"))
        cost.append(len(reads))

    assert cost[0] == cost[-1]


def test_a_write_that_cannot_keep_a_job_addressable_refuses_instead(tmp_path, monkeypatch):
    """The post-condition of the write, and the reason the declaration above is load-bearing rather than
    decorative: whatever renames a job — a redaction rule, a serializer — the file is not written, because
    a row nothing can look up reads as work that was never declared."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    monkeypatch.setattr(
        type(store.ledger(run_id)),
        "redacted_dump",
        lambda self, redact, **options: {
            **self.model_dump(**options),
            "jobs": [{**row, "job_id": "renamed"} for row in self.model_dump(**options)["jobs"]],
        },
    )

    with pytest.raises(JobInvalid, match="changed the address"):
        store.add_job(run_id, WorkflowJob(job_id="row-floor-ATHN", objective="Work"))


def test_a_stage_failed_by_a_stale_claim_names_its_cause_and_how_to_release_it(tmp_path):
    """A stage whose restart policy is `fail` leaves no result of its own when it is killed mid-flight:
    nothing raised, the claim was simply found stale. Recorded as a bare failure it is undiagnosable from
    the run folder — an empty `error_ref`, no result file where every other wave left one, and a
    dispatcher that then blocks, which reads as a slow stage rather than as a run nothing will move."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(
        job_id="phase-6-wave-36-barrier", executor="engine", purpose="mechanical",
        objective="Validate and durably sync Phase 6 wave 36", origin="engine", phase="6",
        retry=RetryPolicy(on_restart="fail"),
    ))
    store.claim(run_id, "engine", job_id="phase-6-wave-36-barrier")

    store.recover(run_id, interrupted_before=store.now())

    blocked = next(job for job in store.ledger(run_id).jobs if job.job_id == "phase-6-wave-36-barrier")
    assert blocked.status == "failed" and blocked.restart_blocked
    recorded = json.loads((runs_dir / run_id / blocked.error_ref).read_text())
    assert "stale" in recorded["error"]
    assert recorded["recovery"] == (
        f"dast workflow-retry-stage {run_id} --stage phase-6-wave-36-barrier "
        "--acknowledge-possible-prior-effect"
    )
    completion = store.status(run_id).completion
    assert completion.required_jobs_blocked == 1
    # The status line carries the command whole, flag included: a hint naming `workflow-retry-stage`
    # without `--acknowledge-possible-prior-effect` is refused by the CLI, which is the wasted first
    # invocation this run's defect report asked to remove.
    assert any(recorded["recovery"] in reason for reason in completion.reasons), completion.reasons


def test_a_session_outlives_the_attempt_that_opened_it_until_a_continuation_of_it_fails(tmp_path):
    """A session is a unit of context, not of handout. Work handed back for the SAME question is answered
    by the session that already holds what it read, so the attempt that opened it keeps naming it —
    that name is what the launcher resumes and what the sweep stops, and a session no longer findable
    under its own name is a live agent the stop path cannot reach.

    A continuation that fails is the other case: the next handout opens a session, and so does recovered work,
    which left no account to continue from.
    """
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="skill-audit-1", purpose="validate", objective="Audit"))
    first = store.claim(run_id, "worker", job_id="skill-audit-1")

    assert first.session_attempt == 1, "the handout that finds no session is the one that opens it"

    store.complete(run_id, "skill-audit-1", first.claim_token, {"outcome": "settled"})
    store.reopen(run_id, "skill-audit-1")
    second = store.claim(run_id, "worker", job_id="skill-audit-1")

    assert (second.attempt, second.session_attempt) == (2, 1)

    store.complete(run_id, "skill-audit-1", second.claim_token, {"outcome": "settled"})
    store.reopen(run_id, "skill-audit-1")
    third = store.claim(run_id, "worker", job_id="skill-audit-1")

    # Still the session attempt 1 opened: a second reopen must not name a session that never existed.
    assert (third.attempt, third.session_attempt) == (3, 1)

    store.fail(run_id, "skill-audit-1", third.claim_token, {"error": "the session died"})
    store.requeue(run_id, "skill-audit-1")
    fourth = store.claim(run_id, "worker", job_id="skill-audit-1")

    assert (fourth.attempt, fourth.session_attempt) == (4, 4), "a failed continuation was continued again"

    store.recover(run_id, interrupted_before=store.now())
    fifth = store.claim(run_id, "worker", job_id="skill-audit-1")

    assert fifth.session_attempt == 5, "an interrupted attempt carried its lost session forward"


@pytest.mark.parametrize(
    ("futile", "sessions"),
    [(True, [1, 1, 3]), (False, [1, 1, 3, 3, 5, 5, 7, 7])],
)
def test_a_job_that_always_fails_continues_each_session_once_and_stops_at_its_bound(tmp_path, futile, sessions):
    """A continued session that fails again is not continued a second time, and the bound counts every handout."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="check-1", purpose="check", objective="Check", required=True))
    handed_out = []
    cause = FailureCause(futile=futile, execution=ExecutionFailure(started=True))
    while store.ledger(run_id).jobs[0].handed_out_again:
        if handed_out:
            store.requeue(run_id, "check-1")
        claimed = store.claim(run_id, "worker", job_id="check-1")
        handed_out.append(claimed.session_attempt)
        store.fail(run_id, "check-1", claimed.claim_token, {"detail": "the same defect"}, cause=cause)

    assert handed_out == sessions


def test_a_retry_opens_a_session_when_the_failed_handout_never_started_one(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="check-1", purpose="check", objective="Check", required=True))
    claimed = store.claim(run_id, "worker", job_id="check-1")
    store.fail(run_id, "check-1", claimed.claim_token, {"detail": "no launch"},
               cause=FailureCause(execution=ExecutionFailure(started=False)))
    store.requeue(run_id, "check-1")

    assert store.claim(run_id, "worker", job_id="check-1").session_attempt == 2


def test_a_claim_given_back_unused_opens_a_session_next_time(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="check-1", purpose="check", objective="Check", required=True))
    claimed = store.claim(run_id, "worker", job_id="check-1")
    store.requeue(run_id, "check-1", claim_token=claimed.claim_token)

    assert store.claim(run_id, "worker", job_id="check-1").session_attempt == 2


def test_work_returned_after_its_bound_gets_a_fresh_session(tmp_path):
    """One handout is left, so it is not spent on a session that may no longer exist."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="check-1", purpose="check", objective="Check", required=True,
                                      retry=RetryPolicy(max_futile_attempts=1)))
    claimed = store.claim(run_id, "worker", job_id="check-1")
    store.fail(run_id, "check-1", claimed.claim_token, {"detail": "refused"}, cause=FailureCause(futile=True))
    store.requeue(run_id, "check-1")

    assert store.claim(run_id, "worker", job_id="check-1").session_attempt == 2


def test_a_store_built_without_the_redactor_refuses_to_write_at_all(tmp_path):
    """The seam is not optional and not silent: a writer without it refuses rather than storing text
    nothing redacted, which is how a capture path comes to bypass it. Both files it writes are covered —
    the ledger carries the job's own authored text, the result file carries the settling agent's."""
    runs_dir, run_id = _runs(tmp_path)
    bare = WorkflowStore(str(runs_dir))

    with pytest.raises(JobInvalid, match="without the project redactor"):
        bare.add_job(run_id, WorkflowJob(job_id="unredacted", objective="Work"))

    store = _store(runs_dir)
    store.add_job(run_id, WorkflowJob(job_id="unredacted", objective="Work"))
    claim = store.claim(run_id, "worker", job_id="unredacted")

    with pytest.raises(JobInvalid, match="without the project redactor"):
        WorkflowStore(str(runs_dir)).complete(run_id, "unredacted", claim.claim_token, {"outcome": "settled"})


def test_recovery_narrowed_to_one_job_leaves_another_holder_s_claim_alone(tmp_path):
    """The dispatcher holds an agent job's claim across calls by design — that IS the handout. A
    whole-ledger sweep on the next call would requeue live work and invalidate the token its holder
    settles with, so the same row would go to a second agent."""
    runs_dir, run_id = _runs(tmp_path)
    pathlib.Path(run_folder.integration_context_file(str(runs_dir), run_id)).write_text(
        json.dumps({"execution_policy": {"session_capacity": 2}}), encoding="utf-8",
    )
    store = _store(runs_dir, now=lambda: "2026-08-20T10:00:00Z")
    # A mechanical stage and one agent session, which is all this case needs. What keeps investigating
    # sessions serial is the research reservation rather than the ceiling, and the agent row here is a
    # report — a contract the reservation exempts, so it runs beside whatever holds it.
    store.add_job(run_id, WorkflowJob(job_id="mine", objective="Work mine",
                                      executor="engine", purpose="mechanical"))
    store.add_job(run_id, WorkflowJob(job_id="in-flight", objective="Work in-flight", agent_contract="report"))
    store.claim(run_id, "engine", job_id="mine")
    handed_out = store.claim(run_id, "agent", job_id="in-flight")

    store.recover(run_id, interrupted_before="2026-08-20T10:01:00Z", job_id="mine")

    statuses = {job.job_id: job.status for job in store.ledger(run_id).jobs}
    assert statuses == {"mine": "pending", "in-flight": "running"}
    still_held = next(job for job in store.ledger(run_id).jobs if job.job_id == "in-flight")
    assert still_held.claim_token == handed_out.claim_token
    recovered = next(job for job in store.ledger(run_id).jobs if job.job_id == "mine")
    assert recovered.attempt_outcome(1) == "failed", "an interrupted handout returned nothing"


def test_a_child_job_takes_its_parent_s_phase(tmp_path):
    """A required child added during a phase must hold THAT phase open. Declared with no phase of its own,
    it would otherwise be a phase-less row the phase's completion count never sees."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(
        run_id, WorkflowJob(job_id="parent", purpose="check", objective="the row that found the lead", phase="6")
    )

    store.add_job(
        run_id, WorkflowJob(job_id="child", purpose="check", objective="the lead itself", parent_job_id="parent")
    )

    rows = {job.job_id: job.phase for job in store.ledger(run_id).jobs}
    assert rows["child"] == "6"


@pytest.mark.parametrize(("executor", "changes", "again"), [
    ("engine", {}, True), ("engine", {"restart_blocked": True}, False), ("engine", {"futile_attempts": 99}, False),
    ("agent", {}, False),
])
def test_a_failed_engine_stage_is_unfinished_until_a_person_has_to_release_it(executor, changes, again):
    """The dispatcher performs it again although its policy fails an attempt whose outcome is unknown."""
    job = WorkflowJob(
        job_id="stage", status="failed", executor=executor, retry=RetryPolicy(on_restart="fail"), **changes)

    assert job.handed_out_again is again
