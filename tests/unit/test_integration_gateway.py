import dataclasses
import io
import json
import logging
import os
import pathlib
import socket
import subprocess
import urllib.request
from types import SimpleNamespace

import prometheus_client.registry as prometheus_registry
import pytest
from dastlib import host_run_spool as spool, integration_contract as contract_mod, run_folder, secret_scrub
from dastlib.domain.workflow_models import JobExecutor, ScopePublication, WorkflowJob
from dastlib.gateway import (
    finalization_service,
    integrators as integrators_mod,
    run_records,
    stream_log as stream_log_mod,
    supervisor as run_supervisor,
)
from dastlib.gateway.finalization_service import RunFinalization
from dastlib.gateway.stand_resolution import NoStand
from dastlib.observability import logs as logs_mod, token_usage
from dastlib.onboarding import runtime as onboarding_runtime
from dastlib.onboarding.resources import ResourceStore
from dastlib.run import runner_dispatch, session_registry
from dastlib.secret_scrub import ProjectRedactor
from dastlib.store import history_store
from dastlib.workflow.store import WorkflowStore


class _OptedInTargetSpec:
    """Minimal stand-in for TargetSpec.allows_integration_scenario — the real method is unit
    tested directly (against real TargetSpec.from_mapping instances) in test_target_models.py;
    the per-target opt-in enforcement is what gets a dedicated gateway test below."""

    def allows_integration_scenario(self, scenario_name):
        return True


def _gateway(isolated_dast, monkeypatch):
    """Load the gateway fresh and reset the supervisor's process-lifetime registry (see
    test_run_supervisor.py's `_fresh_run_supervisor` docstring for why the reset is needed).
    Target opt-in defaults to allowed (see above).

    `subprocess.Popen` is stubbed on the standard library rather than on a module attribute: the
    gateway stack imports no process machinery at all, so a spawn through any path is a defect and
    a stub aimed at one module's namespace would be a stub of something absent (`A128`)."""
    gateway = isolated_dast.load_gateway_module()
    run_supervisor._reset_for_tests()

    def _fail_if_launched(*_args, **_kwargs):
        msg = "the gateway must not start a process"
        raise AssertionError(msg)

    monkeypatch.setattr(subprocess, "Popen", _fail_if_launched)
    monkeypatch.setattr(gateway, "RUNTIME",
                        dataclasses.replace(gateway.RUNTIME, load_spec=lambda name: _v2_spec(gateway)))
    gateway.app.config.update(TESTING=True)
    return gateway, gateway.app.test_client()


def _register(gateway, **overrides):
    conn = gateway.RUNTIME.open_connection()
    kwargs = {
        "name": "aist",
        "cidrs": ["127.0.0.1/32"],
        "targets": ["acme-backend"],
        "policy": dict(integrators_mod.DEFAULT_POLICY),
        "expires_at": None,
        "now": "2026-07-20T00:00:00Z",
    }
    kwargs.update(overrides)
    public_id, secret = integrators_mod.register(conn, **kwargs)
    conn.close()
    return public_id, secret


def test_target_onboarding_is_scoped_durable_and_does_not_launch_a_process(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)
    denied_headers = {"Authorization": f"Bearer {public_id}.{secret}"}
    assert client.get("/integrations/v2/onboarding/descriptor", headers=denied_headers).status_code == 403
    public_id, secret = _register(gateway, name="onboarding-owner", capabilities=["targets:onboard"])
    headers = {"Authorization": f"Bearer {public_id}.{secret}"}
    monkeypatch.setattr(onboarding_runtime, "project_redactor", lambda *_: ProjectRedactor(
        [("private-password", "account.password")], [],
    ))
    descriptor = client.get("/integrations/v2/onboarding/descriptor", headers=headers)
    assert descriptor.status_code == 200
    create = descriptor.json["actions"][0]
    assert create["form_schema"]["properties"]["auto_register"]["default"] is True
    body = {"request_id": "create-1", "values": {
        "target_url": "https://example.test", "prompt": "Investigate login private-password", "target_kind": "blackbox",
    }}
    accepted = client.post("/integrations/v2/" + create["href"], headers=headers, json=body)
    assert accepted.status_code == 202
    task_id = accepted.json["task_id"]
    assert "private-password" not in accepted.text
    assert "lease_token" not in accepted.text
    repeated = client.post("/integrations/v2/" + create["href"], headers=headers, json=body)
    assert repeated.json["task_id"] == task_id
    continuation = client.post(f"/integrations/v2/onboarding/tasks/{task_id}/messages", headers=headers, json={
        "request_id": "message-1", "expected_revision": accepted.json["revision"],
        "values": {"body": "Include the reader role"},
    })
    assert continuation.status_code == 202
    assert len(continuation.json["document"]["data"]["messages"]) == 2
    settings = next(action for action in continuation.json["document"]["actions"] if action["id"] == "configure")
    settings_payload = {
        "request_id": "settings-1", **settings["context"],
        "values": {**settings["form_schema"]["default"], "auto_register": False, "create_binding": False},
    }
    updated = client.post("/integrations/v2/" + settings["href"], headers=headers, json=settings_payload)
    assert updated.status_code == 202
    assert updated.json["task_id"] == task_id
    assert len(updated.json["document"]["data"]["messages"]) == 3
    updated_settings = next(action for action in updated.json["document"]["actions"] if action["id"] == "configure")
    assert updated_settings["form_schema"]["default"]["auto_register"] is False
    assert updated_settings["form_schema"]["default"]["create_binding"] is False
    retried = client.post("/integrations/v2/" + settings["href"], headers=headers, json=settings_payload)
    assert retried.json == updated.json
    other_id, other_secret = _register(gateway, name="another-owner", capabilities=["targets:onboard"])
    other_headers = {"Authorization": f"Bearer {other_id}.{other_secret}"}
    for method, path, payload in (
        ("GET", f"/integrations/v2/onboarding/tasks/{task_id}", None),
        ("POST", "/integrations/v2/" + settings["href"], settings_payload),
        ("POST", f"/integrations/v2/onboarding/tasks/{task_id}/cancel",
         {"request_id": "cancel", "expected_revision": continuation.json["revision"]}),
        ("DELETE", f"/integrations/v2/onboarding/tasks/{task_id}",
         {"request_id": "delete", "expected_revision": continuation.json["revision"]}),
    ):
        response = client.open(path, method=method, headers=other_headers, json=payload)
        assert response.status_code == 404
    invalid = client.post("/integrations/v2/onboarding/tasks", headers=headers, json={
        **body, "shell_command": "echo must-not-run",
    })
    assert invalid.status_code == 400
    retained = client.get(f"/integrations/v2/onboarding/tasks/{task_id}", headers=headers)
    assert retained.json == updated.json
    deleting = client.delete(f"/integrations/v2/onboarding/tasks/{task_id}", headers=headers, json={
        "request_id": "delete", "expected_revision": accepted.json["revision"],
    })
    assert deleting.status_code == 202
    assert deleting.json["state"] == "deleting"
    assert deleting.json["document"]["poll_after_seconds"] is not None
    assert not deleting.json["document"]["actions"]
    assert not onboarding_runtime.store_for_runtime(gateway.RUNTIME).claim(lease_seconds=30)

def test_initial_files_are_admitted_together_once_before_worker_claim(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, name="initial-files", capabilities=["targets:onboard"])
    headers = {"Authorization": f"Bearer {public_id}.{secret}"}
    action = client.get("/integrations/v2/onboarding/descriptor", headers=headers).json["actions"][0]
    command = {"request_id": "initial-files", "values": {
        "attachments": [
            {"kind": "document", "name": "notes.txt"},
            {"kind": "credentials", "name": "accounts.json"},
        ],
    }}
    store = onboarding_runtime.store_for_runtime(gateway.RUNTIME)
    retain = ResourceStore._retain
    def submit(contents):
        uploads = [(io.BytesIO(value), str(index)) for index, value in enumerate(contents)]
        return client.post("/integrations/v2/" + action["href"], headers=headers,
                           data={"command": json.dumps(command), "attachments": uploads},
                           content_type="multipart/form-data")

    contents = [b"Public documentation" * 8192, b'{"reader":{"password":"fixture-private-value"}}']
    with monkeypatch.context() as patcher:
        def fail_second(resources, resource, content):
            if resource.kind.value == "credentials":
                raise OSError("disk write failed")
            retain(resources, resource, content)
        patcher.setattr(ResourceStore, "_retain", fail_second)
        with pytest.raises(OSError, match="disk write failed"):
            submit(contents)
    assert store.claim(lease_seconds=60) is None
    response = submit(contents)
    assert response.status_code == 202, response.text
    assert response.json["document"]["title"]
    assert "fixture-private-value" not in response.text
    task_id = response.json["task_id"]
    assert {row["name"] for row in response.json["document"]["data"]["resources"]} == {"notes.txt", "accounts.json"}
    assert submit(contents).json["task_id"] == task_id
    assert submit([b"changed", contents[1]]).status_code == 409
    claim = store.claim(lease_seconds=60)
    assert claim.task_id == task_id
    task = store.held_task(claim)
    resources = ResourceStore(store)
    assert [resources.resolve(task.owner, task.id, row.id)[1].read_bytes()
            for row in resources.for_task(task)] == contents
    assert store.claim(lease_seconds=60) is None


def test_onboarding_file_stream_exceeds_command_limit_without_entering_the_dialog(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, name="upload-owner", capabilities=["targets:onboard"])
    headers = {"Authorization": f"Bearer {public_id}.{secret}"}
    task = client.post("/integrations/v2/onboarding/tasks", headers=headers, json={
        "request_id": "create", "values": {"prompt": "Inspect the attached artifact"},
    }).json
    attach = next(action for action in task["document"]["actions"] if action["id"] == "attach")
    command = {"request_id": "upload", "expected_revision": task["revision"],
               "values": {"name": "application.bin", "kind": "artifact", "provenance": "test build"}}
    content = b"private-artifact-bytes" * 8192
    response = client.post("/integrations/v2/" + attach["href"], headers=headers,
                           query_string={"command": json.dumps(command)}, data=content,
                           content_type="application/octet-stream")
    assert response.status_code == 202, response.text
    assert "private-artifact-bytes" not in response.text
    assert len(response.json["document"]["data"]["messages"]) == 2
    repeated = client.post("/integrations/v2/" + attach["href"], headers=headers,
                           query_string={"command": json.dumps(command)}, data=content,
                           content_type="application/octet-stream")
    assert repeated.json == response.json
    foreign, foreign_secret = _register(gateway, name="upload-foreign", capabilities=["targets:onboard"])
    denied = client.post("/integrations/v2/" + attach["href"],
                         headers={"Authorization": f"Bearer {foreign}.{foreign_secret}"},
                         query_string={"command": json.dumps(command)}, data=content,
                         content_type="application/octet-stream")
    assert denied.status_code == 404
    removal = next(row for row in response.json["document"]["actions"] if row["id"] == "remove-attachment")
    attachment, = response.json["document"]["data"]["resources"]
    removed = client.post("/integrations/v2/" + removal["href"], headers=headers, json={
        "request_id": "remove", **removal["context"], "values": {"resource_id": attachment["id"]},
    })
    assert removed.status_code == 200, removed.text
    assert "resources" not in removed.json["document"]["data"]
    assert all(row["id"] != "remove-attachment" for row in removed.json["document"]["actions"])


def test_a_redeploy_grants_the_queue_capability_it_declares_and_withdraws_the_one_it_drops(
    isolated_dast, monkeypatch,
):
    """What the deployment declares is what the caller can do, on every redeploy.

    Threading `--capability` through the deployment is what makes a redeployed integrator able to
    use the queue at all. Asserted on the stored capability set, which is what the gateway authorises
    from; that the gateway refuses a call without it is
    `test_queue_http_capabilities_fail_closed`.
    """
    gateway, _client = _gateway(isolated_dast, monkeypatch)
    conn = gateway.RUNTIME.open_connection()
    common = {
        "name": "aist", "cidrs": ["127.0.0.1/32"], "targets": ["acme-backend"],
        "policy": dict(integrators_mod.DEFAULT_POLICY), "expires_at": None,
        "now": "2026-07-20T00:00:00Z",
    }

    record, _token, _changed = integrators_mod.ensure(conn, **common, capabilities=["queue:read"])
    assert integrators_mod.target_allowed(record, "acme-backend")
    assert "queue:read" in record.capabilities, "a declared capability reaches the deployed integrator"
    assert "queue:control" not in record.capabilities, "and one never declared is never granted"

    record, _token, changed = integrators_mod.ensure(
        conn, **common, capabilities=["queue:read", "queue:control"],
    )
    assert changed and set(record.capabilities) == {"queue:read", "queue:control"}

    record, _token, changed = integrators_mod.ensure(conn, **common, capabilities=["queue:read"])
    conn.close()
    assert changed, "withdrawing one is a change the redeploy must apply"
    assert record.capabilities == ["queue:read"], "a capability the deployment stopped declaring is gone"


def _auth(public_id, secret):
    return {"Authorization": f"Bearer {public_id}.{secret}"}


def _queue_run(gateway, public_id):
    run_id = "queue-api-fixture"
    connection = gateway.RUNTIME.open_connection()
    owner = integrators_mod.get_by_public_id(connection, public_id)
    history_store.insert_integration_run(
        connection, run_id, integrator_id=owner.id, integrator_public_id=public_id,
        target="acme-backend", tier="test", depth="light", status="running",
        created_at="2026-10-16T00:00:00Z",
    )
    connection.commit()
    connection.close()
    directory = run_folder.run_dir(gateway.RUNTIME.layout.runs_dir, run_id)
    os.makedirs(directory)
    store = WorkflowStore(gateway.RUNTIME.layout.runs_dir, redactor=ProjectRedactor((), ()))
    store.ensure_ledger(run_id)
    store.add_job(run_id, WorkflowJob(
        job_id="research", agent_contract="research", agent_execution_version=1,
        objective="Inspect existing evidence", phase="6",
    ))
    return store, run_id


def test_queue_http_cas_replay_and_domain_transitions(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "queue:control", "run:annotate"])
    store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)
    path = f"/integrations/v2/runs/{run_id}"
    page = client.get(path + "/queue", headers=headers)
    assert page.status_code == 200
    revision = page.json["revision"]
    # The tag covers the page as served, not its ledger revision alone: `descriptor_digest`, the
    # handoff rows and each job's accrued spend all move without a ledger write, and a validator
    # narrower than its body answers 304 to a reader whose copy is stale.
    assert page.headers["ETag"].strip('"').startswith("sha256:")
    assert "claim_token" not in page.text
    payload = {"request_id": "pause-one", "reason": "inspect", "expected_revision": revision}
    receipt = client.post(path + "/queue/holds", json=payload, headers=headers)
    assert receipt.status_code == 200
    assert "fingerprint" not in receipt.json
    assert store.queue_blocked(run_id)
    assert client.post(path + "/queue/holds", json=payload, headers=headers).json == receipt.json
    conflict = client.post(path + "/queue/holds", json=payload | {"request_id": "different"}, headers=headers)
    assert conflict.status_code == 409
    assert conflict.json["code"] == "QUEUE_CONFLICT"
    resumed = client.delete(path + "/queue/holds/" + receipt.json["item_id"], headers=headers,
                            json=payload | {"request_id": "resume", "expected_revision": receipt.json["revision"]})
    assert resumed.status_code == 200
    assert not store.queue_blocked(run_id)
    annotated = client.post(path + "/annotations", headers=headers, json={
        **payload, "request_id": "note", "expected_revision": resumed.json["revision"],
        "comment": "Retain the saved experiment.",
    })
    assert annotated.status_code == 200
    cancelled = client.post(path + "/queue/research/cancel", headers=headers, json={
        **payload, "request_id": "cancel", "expected_revision": annotated.json["revision"],
    })
    assert cancelled.status_code == 200
    selected = client.get(path + "/queue/research", headers=headers)
    assert selected.json["items"][0]["status"] == "cancelled"
    assert selected.json["uncovered"] == 1
    assert selected.json["context_revision"] == 1


def test_an_unmodified_consumer_is_told_the_vocabulary_the_cadence_and_what_it_may_drive(
    isolated_dast, monkeypatch,
):
    """The descriptor is the whole of what a client would otherwise hard-code.

    It reports the capabilities this caller actually holds, caches against its own digest, and the
    queue page carries that digest so a consumer knows when to read it again.
    """
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "queue:control"])
    _store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)
    path = f"/integrations/v2/runs/{run_id}/queue"

    descriptor = client.get(path + "/descriptor", headers=headers)
    assert descriptor.status_code == 200
    payload = descriptor.json
    assert payload["capabilities"] == ["queue:control", "queue:read"], "what this caller holds, not the set"
    assert payload["client_hints"]["poll_interval_seconds"] >= 1
    assert payload["execution"]["session_capacity"] >= 1
    assert payload["vocabulary"]["status"] and payload["action_catalog"]["cancel"]["effect"]
    assert [action["name"] for action in payload["run_actions"]] == ["pause"], (
        "annotate needs its own capability, which this caller was not granted"
    )

    page = client.get(path, headers=headers)
    assert page.json["descriptor_digest"] == payload["descriptor_digest"]
    assert page.json["counts"]["total"] == len(page.json["items"])
    # A control holder is offered the controls, addressed: the filter withholds by capability,
    # not by emptying every row.
    research = next(row for row in page.json["items"] if row["item_id"] == "research")
    assert [action["name"] for action in research["actions"]] == ["cancel", "delay", "edit"]
    assert research["allowed_actions"] == ["cancel", "delay", "edit"]
    assert _action_named(research, "edit")["href"] == f"runs/{run_id}/queue/research"
    assert _action_named(research, "cancel")["href"] == f"runs/{run_id}/queue/research/cancel"

    cached = client.get(
        path + "/descriptor", headers={**headers, "If-None-Match": descriptor.headers["ETag"]},
    )
    assert cached.status_code == 304 and not cached.data

    unchanged = client.get(path, headers={**headers, "If-None-Match": page.headers["ETag"]})
    assert unchanged.status_code == 304 and not unchanged.data


def test_a_finished_run_still_serves_its_queue_and_says_it_is_over(isolated_dast, monkeypatch):
    """A finished run's queue is the record of what it cancelled, delayed and never covered.

    So the three reads stay open after the run ends, and the page says the run is over in its own
    fields rather than leaving a consumer to infer it from its own records.
    """
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "queue:control", "run:annotate"])
    store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)
    path = f"/integrations/v2/runs/{run_id}/queue"
    hold = client.post(path + "/holds", headers=headers, json={
        "request_id": "pause-one", "reason": "hold it while the stand is redeployed",
        "expected_revision": store.ledger(run_id).revision,
    })
    assert hold.status_code == 200
    while_running = client.get(path, headers=headers).json["descriptor_digest"]
    pathlib.Path(run_folder.run_state_file(store.runs_dir, run_id)).write_text(
        json.dumps({"phase": "8", "lifecycle": "succeeded"}),
    )

    page = client.get(path, headers=headers)
    assert page.status_code == 200
    assert page.json["run_state"] == "succeeded"
    assert page.json["mutations_frozen"]
    assert page.json["state"] == "paused", "the queue's own state, which is not the run's"
    assert [row["item_id"] for row in page.json["items"] if row["actions"]] == [hold.json["item_id"]]

    assert page.json["descriptor_digest"] != while_running, (
        "the descriptor's run-level actions depend on the lifecycle, so the one signal a consumer "
        "is told to watch has to move when the run ends"
    )

    descriptor = client.get(path + "/descriptor", headers=headers)
    assert descriptor.status_code == 200
    assert descriptor.json["descriptor_digest"] == page.json["descriptor_digest"], (
        "and what it re-fetches is the descriptor the page named"
    )
    assert descriptor.json["run_actions"] == [], "nothing may be done to a run that is over"
    assert descriptor.json["action_catalog"]["pause"]["effect"], "the wording stays published"
    assert {entry["id"] for entry in descriptor.json["vocabulary"]["run_state"]} >= {"succeeded"}

    assert client.get(path + "/research", headers=headers).status_code == 200
    released = client.delete(path + "/holds/" + hold.json["item_id"], headers=headers, json={
        "request_id": "release", "reason": "the run is over and the pause outlives it",
        "expected_revision": page.json["revision"],
    })
    assert released.status_code == 200, "the one control a finished run still offers works"


def test_a_run_whose_state_file_is_torn_is_the_engines_failure_not_the_callers(
    isolated_dast, monkeypatch,
):
    """The page reads the run's lifecycle, so a half-written state file stops the read.

    What the caller is told matters: the request carried nothing invalid, and an integrator that
    treats `INVALID_REQUEST` as "fix your request" would retry forever against a broken run folder.
    """
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read"])
    store, run_id = _queue_run(gateway, public_id)
    pathlib.Path(run_folder.run_state_file(store.runs_dir, run_id)).write_text('{"phase": "6", "lifecy')

    refused = client.get(f"/integrations/v2/runs/{run_id}/queue", headers=_auth(public_id, secret))

    assert refused.status_code >= 500
    assert refused.json["code"] == "INTERNAL_ERROR"


def test_a_malformed_queue_command_is_the_callers_to_fix_not_an_engine_failure(
    isolated_dast, monkeypatch,
):
    """The mirror of the torn-state case: here the request is what is wrong.

    `QueueCommand` refuses its cross-field rules with a pydantic error, which is a `ValueError`, so
    an engine-failure branch wide enough to catch it tells an integrator to retry a request that
    can never succeed — and gives it no field to correct.
    """
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "run:annotate"])
    _store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)

    refused = client.post(f"/integrations/v2/runs/{run_id}/annotations", headers=headers, json={
        "request_id": "note-1", "expected_revision": 0, "reason": "a note for the record",
        "comment": "   ",
    })

    assert refused.status_code == 400
    assert refused.json["code"] == "INVALID_REQUEST"


def test_a_conditional_queue_read_is_304_only_while_the_body_it_would_serve_is_unchanged(
    isolated_dast, monkeypatch,
):
    """The page carries values no ledger write moves, `descriptor_digest` among them.

    That digest is the one signal the published caching protocol tells a consumer to watch, so a
    tag narrower than the body would let a quiet run suppress its own invalidation.
    """
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read"])
    _store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)
    path = f"/integrations/v2/runs/{run_id}/queue"

    first = client.get(path, headers=headers)
    conditional = {**headers, "If-None-Match": first.headers["ETag"]}
    assert client.get(path, headers=conditional).status_code == 304

    # A cadence change moves the descriptor and nothing in the ledger.
    monkeypatch.setattr(
        gateway, "RUNTIME",
        dataclasses.replace(
            gateway.RUNTIME,
            settings=dataclasses.replace(
                gateway.RUNTIME.settings,
                org={**gateway.RUNTIME.settings.org, "integration": {"queue_poll_interval_seconds": 17}},
            ),
        ),
    )
    again = client.get(path, headers=conditional)
    assert again.status_code == 200, "a changed descriptor must reach a consumer that is polling"
    assert again.json["revision"] == first.json["revision"]
    assert again.json["descriptor_digest"] != first.json["descriptor_digest"]


def test_admitting_a_lead_past_the_check_budget_is_its_own_refusal(isolated_dast, monkeypatch):
    """A spent budget is terminal for that lead; INVALID_REQUEST would read as "try again"."""
    from dastlib.registry.targets import TargetSpec
    from dastlib.run import plan_values as plan_values_mod
    from dastlib.workflow import agent_check_admission

    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "queue:control"])
    store, run_id = _queue_run(gateway, public_id)
    snapshot = pathlib.Path(store.runs_dir) / run_id / "snapshot"
    snapshot.mkdir(parents=True, exist_ok=True)
    # A ceiling of one, spent by the first lead, leaves the second retained and its admission with
    # nothing to spend. Zero declares no ceiling at all, which is not the same as no budget.
    (snapshot / "target-spec.armed.json").write_text(json.dumps({
        "checks": {"max_per_run": 1},
        "environments": {
            "default_tier": "test", "test": {"addresses": {"app": "https://asset.example"}, "rules": "full"},
        },
        "assets": [{"id": "app"}],
    }))
    (snapshot / "resolved-target.json").write_text(json.dumps({"target_host": "https://asset.example"}))
    # What the gateway's store judges the edited lead against: the values plan-build binds.
    plan_values_mod.bind_plan_values(store.runs_dir, run_id, gateway.RUNTIME.layout,
                                TargetSpec.from_mapping({"name": "acme-backend"}))
    leads = [agent_check_admission.proposed_check(
        store, parent_job_id="research", objective=objective, skill="idor",
        scope=["https://asset.example"], inputs=["shared-account"],
    ) for objective in ("Investigate a distinct mechanism", "Investigate a second mechanism")]
    store.add_scope_relations_and_jobs(
        run_id, ScopePublication(jobs=tuple(store.prepare_proposal(run_id, row) for row in leads)))
    store.admit_waiting_questions(run_id)
    retained = leads[1].job_id
    assert [row.proposal.job_id for row in store.ledger(run_id).waiting_questions] == [retained]

    refusal = client.patch(
        f"/integrations/v2/runs/{run_id}/queue/{retained}",
        headers=_auth(public_id, secret),
        json={"request_id": "admit-it", "reason": "worth running", "changes": {"objective": "Narrowed"},
              "expected_revision": store.ledger(run_id).revision},
    )
    assert refusal.status_code == 409
    assert refusal.json["code"] == "CHECK_BUDGET_EXHAUSTED"


def test_the_log_page_accepts_an_extra_key_and_refuses_an_unreadable_cursor(
    isolated_dast, monkeypatch,
):
    """Declaring `cursor` and `limit` documents them without refusing a caller's extra key."""
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)
    _store, run_id = _queue_run(gateway, public_id)

    answered = client.get(
        f"/integrations/v2/runs/{run_id}/logs?cursor=0&limit=10&unexpected=1",
        headers=_auth(public_id, secret),
    )
    assert answered.status_code == 200

    # Declaring the parameters did narrow one thing deliberately: a cursor that is not a number
    # used to be coerced to the default and the caller silently served page one.
    refused = client.get(
        f"/integrations/v2/runs/{run_id}/logs?cursor=abc", headers=_auth(public_id, secret),
    )
    assert refused.status_code == 400
    assert refused.get_json()["code"] == "INVALID_REQUEST"


def _action_named(row, name):
    return next(action for action in row["actions"] if action["name"] == name)


def test_every_published_address_resolves_to_a_route_this_gateway_serves(isolated_dast, monkeypatch):
    """The descriptor hands a consumer addresses, and they must be ones this gateway serves.

    Both sides now read `integration_contract.QUEUE_ADDRESSES` — the affordances through
    `queue_descriptor._offer`, the routes through their own decorators — so this asserts the
    declaration is actually registered rather than that two literals happen to agree.
    """
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "queue:control", "run:annotate"])
    store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)
    store.control_queue(
        run_id,
        {"action": "pause", "request_id": "hold-for-addresses", "reason": "inspect",
         "expected_revision": store.ledger(run_id).revision},
        actor="operator",
    )

    descriptor = client.get(f"/integrations/v2/runs/{run_id}/queue/descriptor", headers=headers)
    page = client.get(f"/integrations/v2/runs/{run_id}/queue", headers=headers)
    published = {
        action["name"]: (action["method"], action["href"])
        for action in descriptor.json["run_actions"]
        + [action for row in page.json["items"] for action in row["actions"]]
    }
    # The fixture offers every affordance kind, so each address below is actually exercised.
    assert set(published) == {"pause", "annotate", "cancel", "delay", "edit", "resume"}, sorted(published)

    adapter = gateway.app.url_map.bind("gateway")
    for name, (method, href) in sorted(published.items()):
        matched, _args = adapter.match("/integrations/v2/" + href, method=method)
        assert matched in gateway.app.view_functions, f"{name}: {method} {href}"

    # Every declared address is registered, `admit` included: it shares the edit route and so is
    # never its own row affordance.
    registered = {(rule.rule, method)
                  for rule in gateway.app.url_map.iter_rules()
                  for method in (rule.methods or ())}
    for name, address in sorted(contract_mod.QUEUE_ADDRESSES.items()):
        assert (address.full_rule, address.method) in registered, name


def test_a_read_only_caller_is_offered_no_control_it_cannot_exercise(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read"])
    _store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)

    page = client.get(f"/integrations/v2/runs/{run_id}/queue", headers=headers)
    assert page.status_code == 200
    assert all(not row["actions"] and not row["allowed_actions"] for row in page.json["items"])
    assert client.get(
        f"/integrations/v2/runs/{run_id}/queue/descriptor", headers=headers,
    ).json["run_actions"] == []


def test_a_refused_queue_change_names_the_input_it_refused_and_what_would_be_admissible(
    isolated_dast, monkeypatch,
):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "queue:control"])
    store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)
    revision = store.ledger(run_id).revision
    path = f"/integrations/v2/runs/{run_id}/queue/research"

    stale = client.patch(path, headers=headers, json={
        "request_id": "stale-edit", "reason": "retarget", "expected_revision": revision + 5,
        "changes": {"objective": "Ask a different question"},
    })
    assert stale.status_code == 409
    assert stale.json["code"] == "QUEUE_CONFLICT"
    assert stale.json["field"] == "expected_revision"
    assert stale.json["allowed"] == [str(revision)]

    widened = client.patch(path, headers=headers, json={
        "request_id": "widen", "reason": "retarget", "expected_revision": revision,
        "changes": {"scope": ["https://not-in-this-engagement.example"]},
    })
    assert widened.status_code == 400
    assert widened.json["field"] == "scope"
    assert store.ledger(run_id).jobs[0].scope == [], "the refusal changed nothing"


@pytest.mark.parametrize("capabilities, endpoint, method, expected", [
    ([], "/queue", "get", 403),
    (["queue:read"], "/queue/holds", "post", 403),
    (["queue:control"], "/annotations", "post", 403),
])
def test_queue_http_capabilities_fail_closed(isolated_dast, monkeypatch, capabilities, endpoint, method, expected):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=capabilities)
    store, run_id = _queue_run(gateway, public_id)
    payload = {"request_id": "denied", "reason": "inspect", "expected_revision": store.ledger(run_id).revision}
    if endpoint == "/annotations":
        payload["comment"] = "not authorized"
    result = getattr(client, method)(
        f"/integrations/v2/runs/{run_id}" + endpoint,
        headers=_auth(public_id, secret),
        **({"json": payload} if method == "post" else {}),
    )
    assert result.status_code == expected
    assert store.ledger(run_id).operator_requests == []


def test_queue_http_ownership_target_allowlist_and_strict_input(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    owner_id, owner_secret = _register(gateway, capabilities=["queue:read", "queue:control"])
    store, run_id = _queue_run(gateway, owner_id)
    stranger_id, stranger_secret = _register(gateway, name="stranger", capabilities=["queue:read", "queue:control"])
    path = f"/integrations/v2/runs/{run_id}/queue"
    assert client.get(path, headers=_auth(stranger_id, stranger_secret)).status_code == 404
    assert client.get(path + "?limit=invalid", headers=_auth(owner_id, owner_secret)).status_code == 400
    assert client.get(path + "?limit=501", headers=_auth(owner_id, owner_secret)).status_code == 400
    malformed = client.post(path + "/holds", headers=_auth(owner_id, owner_secret), json={
        "request_id": "bad", "reason": "inspect", "expected_revision": store.ledger(run_id).revision,
        "actor": "forged-operator",
    })
    assert malformed.status_code == 400
    connection = gateway.RUNTIME.open_connection()
    connection.execute("UPDATE integrators SET allowed_targets='[]' WHERE token_public_id=?", (owner_id,))
    connection.commit()
    connection.close()
    assert client.get(path, headers=_auth(owner_id, owner_secret)).status_code == 403


def _v2_spec(gateway):
    return gateway.targets_mod.TargetSpec.from_mapping(
        {
            "name": "acme-backend",
            "description": "Cloud backend",
            "component_type": "api-backend",
            "product_family": "cloud",
            "environments": {
                "default_tier": "test",
                "test": {
                    "rules": "full",
                    "stands": ["qa-shared"],
                    "addresses": {"api": "https://{stand}.acme.example"},
                },
            },
            "assets": [{"id": "api", "required_checks": [{"id": "AUTH", "skill": "auth"}]}],
            "repos": {"acme-backend": "."},
            # `scenario_type_for` reads `sources` (not `repos`, a separate checkout-path map) to select
            # `source_driven` over `blackbox`. Every case in this file assumes REPOSITORY_TRIGGER +
            # DECLARED_STANDS, which is `source_driven`'s declaration.
            "sources": [{"repo": "acme-backend", "path": ".", "role": "primary"}],
            "integration": {
                "enabled": True,
                "scenarios": ["autonomous"],
                "repository_keys": ["acme-backend"],
                "display_name": "Cloud backend",
                "parameters": {
                    "schema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "depth": {"enum": ["light", "deep"]},
                            "max_checks_per_run": {"type": ["integer", "null"], "minimum": 1},
                        },
                        "required": ["depth"],
                    },
                    "defaults": {"depth": "light", "max_checks_per_run": None},
                },
                "autonomous": {
                    "enabled": True,
                    "inventory": {
                        "source": "static",
                        "stands": [
                            {
                                "id": "qa-shared",
                                "labels": {"autonomous": "approved", "ownership": "shared"},
                                "source_commits": {"acme-backend": "a" * 40},
                            }
                        ],
                    },
                    "eligibility": {
                        "required_labels": {"autonomous": "approved", "ownership": "shared"},
                        "denied_labels": {"ownership": ["personal", "developer"]},
                    },
                },
            },
        }
    )


def _v2_body(gateway, **overrides):
    spec = _v2_spec(gateway)
    capability = gateway.targets_mod.target_capability(
        spec, requires_repository=True, requires_stands=True,
    )
    payload = {
        "contract_version": "2.0",
        "idempotency_key": "launch-1",
        "correlation_id": "pipeline-1",
        "target_id": "acme-backend",
        "capability_revision": capability.capability_revision,
        "trigger": {"repository_key": "acme-backend", "type": "GIT_HASH", "ref": "a" * 40},
        "parameters": {"depth": "light"},
    }
    payload.update(overrides)
    return payload


def test_ping_requires_auth_and_launches_nothing(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)

    resp = client.get("/integrations/v2/ping")
    assert resp.status_code == 401

    public_id, secret = _register(gateway)
    resp = client.get("/integrations/v2/ping", headers=_auth(public_id, secret))
    assert resp.status_code == 200
    assert resp.get_json() == {
        "contract_version": "2.0",
        "gateway_version": gateway.GATEWAY_VERSION,
        "status": "ok",
    }
    assert run_supervisor.has_active_run() is False


def test_v1_routes_are_not_served(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)

    response = client.get("/integrations/v1/ping", headers=_auth(public_id, secret))

    assert response.status_code == 404


def test_bad_token_is_401_without_secret_disclosure(isolated_dast, monkeypatch, capsys):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, _secret = _register(gateway)
    rejected_secret = "attacker-supplied-secret"

    resp = client.get("/integrations/v2/ping", headers=_auth(public_id, rejected_secret))

    assert resp.status_code == 401
    assert rejected_secret not in resp.get_data(as_text=True)
    assert rejected_secret not in capsys.readouterr().err


def test_disallowed_ip_is_403(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, cidrs=["10.9.0.0/24"])  # test client hits from 127.0.0.1

    # A functional endpoint enforces the source-IP allowlist (ping does not — see below).
    resp = client.get("/integrations/v2/targets", headers=_auth(public_id, secret))
    assert resp.status_code == 403


#: The rules the source-IP allowlist deliberately does not gate. `/ping` is the readiness probe: infra
#: must be able to health-check the deployment from a non-client vantage, and it launches nothing.
IP_EXEMPT_RULES = {"/integrations/v2/ping"}


def test_every_registered_route_refuses_a_caller_outside_the_allowlist_except_the_declared_probe(
    isolated_dast, monkeypatch
):
    """The gated set is `R4`'s first layer, and it was decided by one expression that no case read.

    Enumerated from `app.url_map` rather than listed by hand: a route added later arrives with a
    verdict from this case instead of a silent exemption, which a hand-written list cannot give it.
    A seeded inversion of the gate left the whole suite green (`A32`).
    """
    gateway, client = _gateway(isolated_dast, monkeypatch)
    # A registration whose allowed_cidrs excludes the loopback address the test client calls from.
    public_id, secret = _register(gateway, cidrs=["10.9.0.0/24"])

    gated, exempt = [], []
    adapter = gateway.app.url_map.bind("localhost")
    for rule in gateway.app.url_map.iter_rules():
        method = "GET" if "GET" in rule.methods else sorted(rule.methods - {"OPTIONS", "HEAD"})[0]
        # Built through the map's own adapter rather than by substituting over `rule.rule`: a rule
        # carrying a converter (`<int:…>`, `<path:…>`) would not survive a pattern, and because the gate
        # is a `before_request` hook the request would still answer 403 — recording a pass for a route it
        # never reached, which is the failure this case exists to catch.
        response = client.open(
            adapter.build(rule.endpoint, {name: "probe" for name in rule.arguments}),
            method=method, headers=_auth(public_id, secret),
        )
        if rule.rule in IP_EXEMPT_RULES:
            exempt.append(rule.rule)
            assert response.status_code != 403, (
                f"{rule.rule} is declared exempt from the source-IP allowlist but refused the address"
            )
        else:
            gated.append(rule.rule)
            assert response.status_code == 403, (
                f"{rule.rule} answered {response.status_code} to a caller outside the integrator's "
                "allowed_cidrs — a route reachable without the source-IP gate"
            )

    assert sorted(exempt) == sorted(IP_EXEMPT_RULES), (
        f"the declared exemptions are {sorted(IP_EXEMPT_RULES)} but the map yielded {sorted(exempt)}; "
        "an exemption naming no registered rule stops meaning anything"
    )
    assert len(gated) >= 6, f"only {len(gated)} gated rules were reached, so this case read almost nothing"


def test_ping_is_readiness_and_not_ip_gated_but_still_needs_a_token(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    # Registered with a CIDR the loopback test client is NOT in: functional endpoints 403, but the
    # readiness probe answers because it is deliberately exempt from the source-IP allowlist.
    public_id, secret = _register(gateway, cidrs=["10.9.0.0/24"])  # test client hits from 127.0.0.1

    ping = client.get("/integrations/v2/ping", headers=_auth(public_id, secret))
    assert ping.status_code == 200

    gated = client.get("/integrations/v2/targets", headers=_auth(public_id, secret))
    assert gated.status_code == 403

    # The token requirement still holds for the readiness probe.
    assert client.get("/integrations/v2/ping").status_code == 401


def test_disallowed_target_is_403(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, targets=["some-other-target"])

    resp = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway))
    assert resp.status_code == 403


def test_valid_start_then_second_concurrent_is_409(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway)

    resp = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway))
    assert resp.status_code == 202
    assert resp.get_json()["status"] == "accepted"

    resp2 = client.post(
        "/integrations/v2/runs",
        headers=_auth(public_id, secret),
        json=_v2_body(gateway, idempotency_key="launch-2"),
    )
    assert resp2.status_code == 409
    assert resp2.get_json()["code"] == "CAPACITY_BUSY"


def test_invalid_payload_schema_is_400(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)

    resp = client.post(
        "/integrations/v2/runs", headers=_auth(public_id, secret),
        json={**_v2_body(gateway), "extra_field": "nope"},
    )
    assert resp.status_code == 400


def test_null_parameter_value_is_accepted_not_schema_rejected(isolated_dast, monkeypatch):
    """A nullable parameter sent as null (max_checks_per_run, meaning "use the default") must reach
    admission, not be refused by the input schema. The capability schema declares it `["integer",
    "null"]`, so the wire schema that guards the endpoint has to admit the same null."""
    gateway, client = _gateway(isolated_dast, monkeypatch)
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway)

    resp = client.post(
        "/integrations/v2/runs",
        headers=_auth(public_id, secret),
        json=_v2_body(gateway, parameters={"depth": "light", "max_checks_per_run": None}),
    )
    assert resp.status_code == 202
    assert resp.get_json()["status"] == "accepted"


def test_schema_rejection_is_logged_with_field_paths_and_never_the_submitted_value(
    isolated_dast, monkeypatch
):
    """A refusal at the input-schema layer returns before any handler, so it must still emit an
    operator-readable record — naming the refused field path, never echoing what the caller sent."""
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)

    records = _capture_records(gateway, monkeypatch)
    sentinel = "LEAK-SENTINEL-sk-live-0ff"
    resp = client.post(
        "/integrations/v2/runs",
        headers=_auth(public_id, secret),
        json={**_v2_body(gateway), "extra_field": sentinel},
    )
    assert resp.status_code == 400

    invalid = [record for record in records() if record["event"] == "gateway.request.invalid"]
    assert len(invalid) == 1
    assert invalid[0]["status"] == 400
    # The refused field's NAME appears (so an operator sees which field); its VALUE never does.
    assert any("extra_field" in path for path in invalid[0]["fields"])
    assert sentinel not in json.dumps(invalid[0])


def test_contract_failure_is_logged_with_its_code_and_status(isolated_dast, monkeypatch):
    """An admission refusal (DastContractError) is returned to the caller and must also leave a
    record naming the error code, so a refusal is visible beyond a bare status counter."""
    gateway, client = _gateway(isolated_dast, monkeypatch)
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway)

    first = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway))
    assert first.status_code == 202

    records = _capture_records(gateway, monkeypatch)
    second = client.post(
        "/integrations/v2/runs",
        headers=_auth(public_id, secret),
        json=_v2_body(gateway, idempotency_key="launch-2"),
    )
    assert second.status_code == 409

    failed = [record for record in records() if record["event"] == "gateway.request.failed"]
    assert len(failed) == 1
    assert failed[0]["code"] == "CAPACITY_BUSY"
    assert failed[0]["status"] == 409


def test_all_run_endpoints_reject_a_different_integrators_run_id(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway, name="aist")
    other_public_id, other_secret = _register(gateway, name="other-integrator", cidrs=["127.0.0.1/32"])

    resp = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway))
    run_id = resp.get_json()["run_id"]

    denied = (
        client.get(f"/integrations/v2/runs/{run_id}", headers=_auth(other_public_id, other_secret)),
        client.get(f"/integrations/v2/runs/{run_id}/logs", headers=_auth(other_public_id, other_secret)),
        client.get(f"/integrations/v2/runs/{run_id}/results", headers=_auth(other_public_id, other_secret)),
        client.post(f"/integrations/v2/runs/{run_id}/stop", headers=_auth(other_public_id, other_secret)),
    )

    assert all(response.status_code == 404 for response in denied)
    assert all(response.get_json()["code"] == "UNKNOWN_RUN" for response in denied)
    owner_status = client.get(f"/integrations/v2/runs/{run_id}", headers=_auth(public_id, secret))
    assert owner_status.get_json()["status"] == "accepted"


def test_stop_is_cooperative_not_sigterm(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway)

    resp = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway))
    run_id = resp.get_json()["run_id"]

    stop_resp = client.post(f"/integrations/v2/runs/{run_id}/stop", headers=_auth(public_id, secret))
    assert stop_resp.status_code == 200
    assert stop_resp.get_json()["status"] == "stop_requested"
    # the process itself is untouched (fake proc never receives a terminate signal) —
    # only the in-memory flag + sentinel file are set (checked in test_run_supervisor.py)
    handle = run_supervisor.get_handle(run_id)
    assert handle.stop_requested is True
    assert handle.status == "stop_requested"
    # The sentinel is the ONLY channel the running session sees, and `write_stop_sentinel` creates its
    # parent — so one written under the wrong root succeeds silently while the integrator is told the
    # stop was requested and the runner polls a path nobody wrote.
    assert os.path.exists(run_folder.stop_sentinel_file(str(isolated_dast.history_dir / "runs"), run_id))


def test_a_stop_that_arrives_as_the_run_ends_does_not_return_it_to_flight(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway)
    run_id = client.post(
        "/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway)).get_json()["run_id"]
    runtime = gateway.RUNTIME.admission_runtime()
    run_records.set_state(runtime, run_id, "c", gateway.DastRunState.FAILED, code="INTERNAL_ERROR", message="ended")

    assert not run_records.set_state(
        runtime, run_id, "c", gateway.DastRunState.STOP_REQUESTED, code="STOP_REQUESTED", message="stop")

    assert run_records.stored_run(runtime, run_id).status == gateway.DastRunState.FAILED


def test_target_not_opted_in_is_403_and_never_launches(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    target_spec = _v2_spec(gateway)
    target_spec.integration["enabled"] = False

    # allowed_targets (the integrator's registry-side authorization) says yes; the target's own
    # target.yaml consent says no — both must hold (AND), so this must still be rejected.
    monkeypatch.setattr(gateway, "RUNTIME",
                        dataclasses.replace(gateway.RUNTIME, load_spec=lambda name: target_spec))
    public_id, secret = _register(gateway)

    resp = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway))
    assert resp.status_code == 403
    assert run_supervisor.has_active_run() is False
    # Nothing was published for the host runner to pick up either: the refusal is before the drop.
    # The filename comes from the module that writes it — this asserts an ABSENCE, so a literal here
    # would stay green after a rename while checking nothing.
    published = list((isolated_dast.history_dir / "runs").glob(f"*/{spool.LAUNCH_REQUEST_FILENAME}"))
    assert published == []


def test_missing_target_spec_is_403(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    monkeypatch.setattr(gateway, "RUNTIME",
                        dataclasses.replace(gateway.RUNTIME, load_spec=lambda name: None))
    public_id, secret = _register(gateway)

    resp = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway))
    assert resp.status_code == 403


def test_v2_contract_paths_operation_ids_and_bearer_security_are_generated(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)
    spec = client.get("/openapi.json", headers=_auth(public_id, secret)).get_json()

    expected = {
        "/integrations/v2/ping": ("get", "pingIntegrationV2"),
        "/integrations/v2/targets": ("get", "listTargetsV2"),
        "/integrations/v2/runs": ("post", "startRunV2"),
        "/integrations/v2/runs/{run_id}": ("get", "getRunStatusV2"),
        "/integrations/v2/runs/{run_id}/logs": ("get", "getRunLogsV2"),
        "/integrations/v2/runs/{run_id}/results": ("get", "getRunResultsV2"),
        "/integrations/v2/runs/{run_id}/stop": ("post", "stopRunV2"),
    }
    for path, (method, operation_id) in expected.items():
        assert spec["paths"][path][method]["operationId"] == operation_id
        assert spec["paths"][path][method]["security"] == [{"BearerAuth": []}]
    assert spec["components"]["securitySchemes"]["BearerAuth"]["scheme"] == "bearer"


def test_v2_catalog_is_allowlisted_versioned_and_etag_aware(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    spec = _v2_spec(gateway)
    monkeypatch.setattr(gateway, "RUNTIME", dataclasses.replace(
        gateway.RUNTIME, load_spec=lambda name: spec if name == spec.name else None))
    public_id, secret = _register(gateway, targets=["acme-backend"])

    response = client.get("/integrations/v2/targets", headers=_auth(public_id, secret))
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["contract_version"] == "2.0"
    assert [target["id"] for target in payload["targets"]] == ["acme-backend"]
    assert "auth" not in payload["targets"][0]
    # Through the real marshmallow response schema (V2TargetSchema), not the dataclass directly — this
    # is what would catch the field being dropped again if `launch_requirements` were ever removed from
    # the schema while staying on `DastTargetCapability`.
    assert payload["targets"][0]["launch_requirements"] == ["repository-trigger", "declared-stands"]

    cached = client.get(
        "/integrations/v2/targets",
        headers={**_auth(public_id, secret), "If-None-Match": response.headers["ETag"]},
    )
    assert cached.status_code == 304


def test_an_unusable_cadence_declaration_stops_the_deployment_rather_than_each_read(
    isolated_dast, monkeypatch,
):
    """An organisation's own declaration is judged where the operator can see it.

    Left to the request path it would reach a caller as an internal error on every queue read of
    every run, which is the shape that gets blamed on the caller.
    """
    from dastlib import org_config

    assert org_config.integration_policy({}).queue_poll_interval_seconds == 60
    assert org_config.integration_policy(
        {"integration": {"queue_poll_interval_seconds": 17}}
    ).queue_poll_interval_seconds == 17

    for declared in ({"queue_poll_interval_seconds": 0}, {"pol_interval_seconds": 60}):
        with pytest.raises(ValueError):
            org_config.integration_policy({"integration": declared})

    gateway = isolated_dast.load_gateway_module()
    monkeypatch.setattr(
        gateway, "RUNTIME",
        dataclasses.replace(
            gateway.RUNTIME,
            settings=dataclasses.replace(
                gateway.RUNTIME.settings,
                org={**gateway.RUNTIME.settings.org, "integration": {"queue_poll_interval_seconds": 0}},
            ),
        ),
    )
    with pytest.raises(RuntimeError, match="refusing to start"):
        gateway._refuse_to_serve_invalid_targets()


_STARTUP_TARGET = """\
name: startup-web
description: A deployed web target the gateway's startup check reads.
component_type: spa-frontend
product_family: startup
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {web: "https://startup.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: startup-user, role: "standard user"}
schema_urls: {}
assets:
  - id: web
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""


def test_the_gateway_starts_on_a_valid_target_and_refuses_what_the_run_loader_refuses(isolated_dast):
    """The startup check applies the judgement `dast targets validate` and the run loader apply, so a valid
    target starts the gateway, and one the loader refuses stops it, naming the target and the rule."""
    from dastlib.registry import targets as targets_mod

    isolated_dast.add_target("startup-web", _STARTUP_TARGET)
    gateway = isolated_dast.load_gateway_module()
    gateway._refuse_to_serve_invalid_targets()

    misplaced = _STARTUP_TARGET.replace(
        "assets:\n", "required_checks:\n  - {id: AUTHN-T, skill: auth, scope: \"x\"}\nassets:\n",
    )
    isolated_dast.add_target("startup-web", misplaced)
    with pytest.raises(RuntimeError, match="refusing to start: 1 target spec.*startup-web.*bound to a host"):
        gateway._refuse_to_serve_invalid_targets()
    with pytest.raises(targets_mod.TargetSpecInvalid, match="bound to a host"):
        gateway.RUNTIME.load_valid_spec("startup-web")


def test_an_unreadable_target_file_or_check_refuses_the_gateway_by_name_and_never_as_a_traceback(isolated_dast):
    """A target.yaml that is not YAML, and a check whose front matter cannot be read, are problems of the target
    that names them: the worker refuses to start saying which, as `dast targets validate` reports them."""
    targets_dir = isolated_dast.own_project()
    (targets_dir.parents[1] / ".claude" / "commands" / "checks" / "broken-fence.md").write_text(
        "---\narguments: [target_url]\nno closing fence\n", encoding="utf-8",
    )
    isolated_dast.add_target(
        "startup-web", _STARTUP_TARGET.replace("skill: auth,", "skill: broken-fence,"),
    )
    with pytest.raises(
        RuntimeError, match=r"startup-web: assets\['web'\]\.required_checks: 'AUTHN' -> check 'broken-fence' "
                            r"cannot be placed: .*never closed",
    ):
        isolated_dast.load_gateway_module()

    # A check file that is not UTF-8 is as unreadable as one with a broken fence.
    (targets_dir.parents[1] / ".claude" / "commands" / "checks" / "broken-fence.md").write_bytes(
        b"---\narguments: [\xff]\n---\n",
    )
    with pytest.raises(RuntimeError, match="check 'broken-fence' cannot be placed: .*codec can't decode"):
        isolated_dast.load_gateway_module()

    (targets_dir / "startup-web" / "target.yaml").write_text("name: [unclosed\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="startup-web: cannot read .*target.yaml"):
        isolated_dast.load_gateway_module()

    # The operator's command reports the same file as a failed target, not a traceback.
    result = isolated_dast.run("targets", "validate", check=False)
    assert result.returncode == 1
    assert "[FAIL] startup-web" in result.stdout
    assert "cannot read" in result.stdout
    assert "Traceback" not in result.stderr


def test_an_unreadable_aws_profile_block_stops_the_gateway_with_no_target_at_all(isolated_dast):
    """The block belongs to the organisation, so it is refused before any target is read — an instance with
    no target yet must not start on a configuration that every later run would fail on."""
    isolated_dast.own_project()
    isolated_dast.overlay_org(aws={"profiles": "not-a-mapping"})
    with pytest.raises(RuntimeError, match="refusing to start: aws.profiles must be a mapping"):
        isolated_dast.load_gateway_module()


def test_the_request_schema_admits_every_trigger_type_the_engine_declares():
    """The door admits exactly `DastTriggerType`.

    The accepted set is read off the enum, so a kind the engine adds cannot be refused here while
    the domain supports it — which is what a hand-written list of variants had already allowed to
    happen for `GIT_TAG`.
    """
    from dastlib.gateway.wire_schemas import V2RunRequestSchema
    from dastlib.integration_contract import DastTriggerType
    from marshmallow import ValidationError

    schema = V2RunRequestSchema()
    request = {
        "contract_version": "2.0", "idempotency_key": "key", "correlation_id": "corr",
        "target_id": "acme-backend", "capability_revision": "rev",
    }
    for kind in DastTriggerType:
        loaded = schema.load({**request, "trigger": {
            "repository_key": "core", "type": kind.value, "ref": "master"}})
        assert loaded["trigger"]["type"] == kind.value

    with pytest.raises(ValidationError) as unknown:
        schema.load({**request, "trigger": {
            "repository_key": "core", "type": "SVN_REVISION", "ref": "master"}})
    assert "type" in unknown.value.messages["trigger"]

    with pytest.raises(ValidationError) as incomplete:
        schema.load({**request, "trigger": {"type": DastTriggerType.GIT_BRANCH.value}})
    assert {"repository_key", "ref"} <= set(incomplete.value.messages["trigger"])


def test_an_unknown_trigger_type_is_refused_at_the_door(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)

    refused = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json={
        "contract_version": "2.0", "idempotency_key": "trigger-unknown", "correlation_id": "corr-x",
        "target_id": "acme-backend", "capability_revision": "stale-on-purpose",
        "trigger": {"repository_key": "core", "type": "SVN_REVISION", "ref": "master"},
    })
    assert refused.status_code == 400
    assert refused.get_json()["code"] == "INVALID_REQUEST"


def _standless_v2_spec(gateway):
    """A `network`-scenario spec reachable through the real HTTP layer: no repository, no stands, so
    the wire's `trigger` may legitimately be omitted. Exercises `V2RunRequestSchema`'s
    `required=False, allow_none=True` through `@app.input`, not `DastStartCommand.from_wire` directly —
    a regression that made marshmallow reject a missing `trigger` again would 400 here before that
    code is ever reached."""
    return gateway.targets_mod.TargetSpec.from_mapping(
        {
            "name": "perimeter-standless",
            "description": "External perimeter",
            "component_type": "network-perimeter",
            "product_family": "perimeter",
            "scenario_type": "network",
            "environments": {"default_tier": "external", "external": {"rules": "read-only"}},
            "required_checks": [],
            "network_checks": [{"skill": "network-services"}],
            "integration": {
                "enabled": True,
                "scenarios": ["autonomous"],
                "parameters": {
                    "schema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {},
                    },
                    "defaults": {},
                },
                "autonomous": {"enabled": True},
            },
        }
    )


def _standless_v2_body(capability, **overrides):
    payload = {
        "contract_version": "2.0",
        "idempotency_key": "launch-standless-http",
        "correlation_id": "pipeline-standless-http",
        "target_id": "perimeter-standless",
        "capability_revision": capability.capability_revision,
        "parameters": {},
    }
    payload.update(overrides)
    return payload


def test_v2_start_accepts_an_omitted_trigger_for_a_target_with_no_repository_requirement(
    isolated_dast, monkeypatch,
):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    spec = _standless_v2_spec(gateway)
    monkeypatch.setattr(gateway, "RUNTIME", dataclasses.replace(
        gateway.RUNTIME, load_spec=lambda name: spec if name == spec.name else None))
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway, targets=["perimeter-standless"])
    capability = gateway.targets_mod.target_capability(
        spec, requires_repository=False, requires_stands=False,
    )
    body = _standless_v2_body(capability)

    omitted = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=body)
    assert omitted.status_code == 202, (
        "V2RunRequestSchema must accept a request with no `trigger` key for a target whose scenario "
        "owes no repository trigger"
    )


def test_v2_start_accepts_an_explicit_null_trigger_for_a_target_with_no_repository_requirement(
    isolated_dast, monkeypatch,
):
    # A separate case, not a second request in the case above: the gateway's provider concurrency cap
    # is 1, so a second distinct idempotency key in the same test would 409 on capacity rather than
    # exercise the schema path this case is for.
    gateway, client = _gateway(isolated_dast, monkeypatch)
    spec = _standless_v2_spec(gateway)
    monkeypatch.setattr(gateway, "RUNTIME", dataclasses.replace(
        gateway.RUNTIME, load_spec=lambda name: spec if name == spec.name else None))
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway, targets=["perimeter-standless"])
    capability = gateway.targets_mod.target_capability(
        spec, requires_repository=False, requires_stands=False,
    )
    body = _standless_v2_body(capability, idempotency_key="launch-standless-http-null", trigger=None)

    explicit_null = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=body)
    assert explicit_null.status_code == 202, "an explicit `trigger: null` must be accepted the same way"


def test_v2_start_refuses_a_trigger_for_a_target_with_no_repository_requirement(isolated_dast, monkeypatch):
    """A trigger names the commit that caused a run; a target no commit causes has nothing for it to name."""
    gateway, client = _gateway(isolated_dast, monkeypatch)
    spec = _standless_v2_spec(gateway)
    monkeypatch.setattr(gateway, "RUNTIME", dataclasses.replace(
        gateway.RUNTIME, load_spec=lambda name: spec if name == spec.name else None))
    started = []
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: started.append(args))
    public_id, secret = _register(gateway, targets=["perimeter-standless"])
    capability = gateway.targets_mod.target_capability(
        spec, requires_repository=False, requires_stands=False,
    )
    body = _standless_v2_body(
        capability, idempotency_key="launch-standless-http-trigger",
        trigger={"repository_key": "core", "type": "GIT_BRANCH", "ref": "master"},
    )

    refused = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=body)
    assert refused.status_code == 400
    assert refused.get_json()["code"] == "INVALID_REQUEST"
    assert started == []


def test_v2_request_parameters_override_target_defaults_key_by_key(isolated_dast, monkeypatch):
    # The target's `integration.parameters.defaults` IS the value; a request states a parameter only
    # to override that one key. Before the per-key merge, defaults applied only when `parameters` was
    # absent entirely, so an empty (or partial) object failed the target schema's `required` — every
    # parameter was all-or-nothing for the integrator.
    gateway, client = _gateway(isolated_dast, monkeypatch)
    spec = _v2_spec(gateway)
    monkeypatch.setattr(gateway, "RUNTIME", dataclasses.replace(
        gateway.RUNTIME, load_spec=lambda name: spec if name == spec.name else None))
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway, targets=["acme-backend"])
    body = _v2_body(gateway)

    # Rejections first: an admitted run occupies the single provider slot, so the accepted case has
    # to be the last request this test makes.
    unknown = client.post(
        "/integrations/v2/runs",
        headers=_auth(public_id, secret),
        json={**body, "idempotency_key": "unknown-params", "parameters": {"unsupported": True}},
    )
    assert unknown.status_code == 400, "merging defaults must not loosen the target's own schema"
    assert unknown.get_json()["code"] == "INVALID_REQUEST"

    empty = client.post(
        "/integrations/v2/runs",
        headers=_auth(public_id, secret),
        json={**body, "idempotency_key": "empty-params", "parameters": {}},
    )
    assert empty.status_code == 202, "an empty parameters object must fall back to the target defaults"


def test_v2_start_is_persistently_idempotent_and_correlation_is_in_status_and_logs(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    spec = _v2_spec(gateway)
    monkeypatch.setattr(gateway, "RUNTIME", dataclasses.replace(
        gateway.RUNTIME, load_spec=lambda name: spec if name == spec.name else None))

    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway, targets=["acme-backend"])
    body = _v2_body(gateway)

    first = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=body)
    second = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=body)
    assert first.status_code == second.status_code == 202
    assert first.get_json()["run_id"] == second.get_json()["run_id"]
    run_id = first.get_json()["run_id"]

    conflict = client.post(
        "/integrations/v2/runs",
        headers=_auth(public_id, secret),
        json={**body, "parameters": {"depth": "deep"}},
    )
    assert conflict.status_code == 409
    assert conflict.get_json()["code"] == "IDEMPOTENCY_CONFLICT"
    assert conflict.get_json()["correlation_id"] == "pipeline-1"

    status_response = client.get(f"/integrations/v2/runs/{run_id}", headers=_auth(public_id, secret))
    assert status_response.get_json()["correlation_id"] == "pipeline-1"
    logs = client.get(f"/integrations/v2/runs/{run_id}/logs?cursor=0&limit=10", headers=_auth(public_id, secret))
    assert [event["event_id"] for event in logs.get_json()["events"]] == [0]
    assert logs.get_json()["events"][0]["message"] == "run admitted and provider capacity reserved"


def test_v2_logs_receive_operator_readable_workflow_stage_and_error_events(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway, targets=["acme-backend"])
    started = client.post(
        "/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway)
    )
    run_id = started.get_json()["run_id"]
    os.makedirs(run_folder.run_dir(gateway.RUNTIME.layout.runs_dir, run_id), exist_ok=True)
    store = WorkflowStore(gateway.RUNTIME.layout.runs_dir, redactor=ProjectRedactor((), ()))
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="validate-auth-bypass",
            phase="7",
            purpose="validate",
            objective="Independently confirm authorization bypass on partner API",
            scope=["api.example.test /partners/*"],
            required_outputs=["verdict", "evidence"],
            agent_contract="verify",
            agent_execution_version=1,
        ),
    )
    claim = store.claim(run_id, "validator", job_id="validate-auth-bypass")
    store.fail(run_id, claim.job_id, claim.claim_token, {"error": "scanner unavailable"})
    runtime = gateway.RUNTIME.admission_runtime()
    redactor = secret_scrub.gateway_redactor(runtime.layout.database_path)
    for line in stream_log_mod.workflow_lines(runtime.layout.runs_dir, run_id, stream_log_mod.StreamCounters()):
        run_records.record_stream_event(
            runtime, run_id, "pipeline-1", line, redactor
        )

    payload = client.get(
        f"/integrations/v2/runs/{run_id}/logs?cursor=1&limit=10",
        headers=_auth(public_id, secret),
    ).get_json()

    assert set(payload) == {"contract_version", "events", "next_cursor", "has_more"}
    assert set(payload["events"][-1]) == {"event_id", "level", "message", "timestamp"}
    assert payload["events"][-1]["level"] == "ERROR"
    assert "Independently confirm authorization bypass" in payload["events"][-1]["message"]


def test_v2_rejects_short_sha_unknown_fields_and_non_terminal_result(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    spec = _v2_spec(gateway)
    monkeypatch.setattr(gateway, "RUNTIME", dataclasses.replace(
        gateway.RUNTIME, load_spec=lambda name: spec if name == spec.name else None))

    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway, targets=["acme-backend"])
    body = _v2_body(gateway)

    invalid = client.post(
        "/integrations/v2/runs",
        headers=_auth(public_id, secret),
        json={**body, "trigger": {**body["trigger"], "ref": "abc"}},
    )
    assert invalid.status_code == 400

    accepted = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=body)
    result = client.get(
        f"/integrations/v2/runs/{accepted.get_json()['run_id']}/results",
        headers=_auth(public_id, secret),
    )
    assert result.status_code == 409
    assert result.get_json()["code"] == "RUN_NOT_TERMINAL"


def test_a_selection_that_names_no_stand_survives_the_terminal_result(isolated_dast, monkeypatch):
    """A scenario with no stands records why, and that record is what the integrator reads. Declared as
    the stand-selection fields, the response schema serialized it to `{}` — so `/results` answered with
    an empty selection for a run whose stored selection said `mode: none`, while `/runs/<id>`, whose
    field is an open mapping, returned it in full."""
    gateway, _client = _gateway(isolated_dast, monkeypatch)
    marker = {"mode": "none", "note": "this scenario declares no stands"}

    dumped = gateway.V2TerminalResultSchema().dump({
        "contract_version": "2.0",
        "run_id": "a" * 32,
        "status": "succeeded",
        "selection": marker,
        "trigger_resolution": None,
        "dast_run_metadata": {"source_commits": {}, "delivery_quality": "partial"},
        "report": {"findings": []},
        "audit": {"source_verified": True},
    })

    assert dumped["selection"] == marker
    assert dumped["dast_run_metadata"]["delivery_quality"] == "partial"


def test_v2_rejects_oversized_body_with_typed_error(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)

    response = client.post(
        "/integrations/v2/runs",
        headers={**_auth(public_id, secret), "Content-Type": "application/json"},
        data=b'{' + b'"padding":"' + (b"x" * gateway.FINDINGS_MAX_BYTES) + b'"}',
    )

    assert response.status_code == 413
    assert response.get_json()["code"] == "RESPONSE_TOO_LARGE"
    assert response.get_json()["retryable"] is False


def test_v2_rate_limit_uses_typed_error_envelope(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)

    responses = [client.get("/integrations/v2/ping", headers=_auth(public_id, secret)) for _ in range(31)]

    assert all(response.status_code == 200 for response in responses[:30])
    assert responses[-1].status_code == 429
    assert responses[-1].get_json()["code"] == "RATE_LIMITED"
    assert responses[-1].get_json()["retryable"] is True
    # The wait is the window the limiter is keeping, not a fallback that would pace a caller
    # straight back into it.
    assert 1 < int(responses[-1].headers["Retry-After"]) <= 60


def test_rate_limit_budget_is_per_integrator_not_per_source_address(isolated_dast, monkeypatch):
    """
    Every organization reaches this gateway from the same AIST installation, so a per-address
    budget would let one busy tenant exhaust the limit for all the others. Both integrators
    below share a source address and must still get independent budgets.
    """
    gateway, client = _gateway(isolated_dast, monkeypatch)
    busy_id, busy_secret = _register(gateway, name="aist-busy")
    quiet_id, quiet_secret = _register(gateway, name="aist-quiet")

    exhausted = [client.get("/integrations/v2/ping", headers=_auth(busy_id, busy_secret)) for _ in range(31)]
    unaffected = client.get("/integrations/v2/ping", headers=_auth(quiet_id, quiet_secret))

    assert exhausted[-1].status_code == 429
    assert unaffected.status_code == 200


def test_the_rate_limit_key_is_only_ever_computed_for_an_authenticated_request(isolated_dast, monkeypatch):
    """
    The limiter keys on the bearer public id, which is only trustworthy because the limit check
    runs after `_authorize`. If that order ever inverts, an unauthenticated caller could vary the
    id per request to mint a fresh budget each time and grow the in-memory store without bound.

    Patched names are resolved inside `_rate_limit_key` at call time, so this sees through the
    function reference the limiter captured at construction.
    """
    _module, client = _gateway(isolated_dast, monkeypatch)
    gateway = isolated_dast.load_gateway_module()
    address_calls = []
    monkeypatch.setattr(gateway, "get_remote_address", lambda: address_calls.append(1) or "127.0.0.1")

    unauthenticated = client.get("/integrations/v2/ping")
    forged = client.get("/integrations/v2/ping", headers=_auth("forged", "secret"))

    assert unauthenticated.status_code == 401
    assert forged.status_code == 401
    assert address_calls == [], (
        "the rate-limit key must not be computed before authentication; if this fails, the key "
        "is attacker-controlled and must be validated against the integrator table"
    )


def test_v2_rejects_unbounded_log_page_and_cross_integrator_stop(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    monkeypatch.setattr(gateway.admission_mod, "_start_background", lambda *args: None)
    public_id, secret = _register(gateway, name="aist")
    other_public_id, other_secret = _register(gateway, name="other-integrator", cidrs=["127.0.0.1/32"])
    accepted = client.post("/integrations/v2/runs", headers=_auth(public_id, secret), json=_v2_body(gateway))
    run_id = accepted.get_json()["run_id"]

    log_response = client.get(
        f"/integrations/v2/runs/{run_id}/logs?cursor=0&limit=501",
        headers=_auth(public_id, secret),
    )
    stop_response = client.post(
        f"/integrations/v2/runs/{run_id}/stop",
        headers=_auth(other_public_id, other_secret),
    )

    assert log_response.status_code == 400
    assert log_response.get_json()["code"] == "INVALID_REQUEST"
    assert stop_response.status_code == 404
    owner_status = client.get(f"/integrations/v2/runs/{run_id}", headers=_auth(public_id, secret))
    assert owner_status.get_json()["status"] == "accepted"


def test_the_gateway_rebuilds_the_run_registry_from_the_locations_it_was_wired_with(isolated_dast):
    """`reconcile_on_startup` runs at gateway import and takes four resolved locations from the engine.

    Every other case in this file executes that line with no `running` row present, so it is a no-op and
    reads as covered while asserting nothing. Seeded here instead: a run the runner already finished while
    the previous worker was gone. Point `runs_dir` or `history_db` at the wrong resolved location and the
    rebuild finds nothing — `/status`, `/logs`, `/results` and `/stop` strand on that run, the per-target
    lock is not re-held, and a fresh `POST /runs` is admitted alongside a scan that is still executing.

    The registry is reset BEFORE the load rather than after, because the load is what fills it.
    """
    runtime = isolated_dast.load_runtime()
    run_supervisor._reset_for_tests()
    run_id = "5" * 32
    os.makedirs(run_folder.run_dir(runtime.layout.runs_dir, run_id), exist_ok=True)
    with open(spool.log_path(runtime.layout.runs_dir, run_id), "w", encoding="utf-8") as log_file:
        log_file.write(json.dumps({"type": "system", "subtype": "init"}) + "\n")
        log_file.write(json.dumps({"type": "result", "subtype": "success"}) + "\n")
    spool.write_exit_status(runtime.layout.runs_dir, run_id, 0)
    spool.write_launch_request(
        runtime.layout.runs_dir, run_id, target="orbit-backend", created_at="2026-07-20T00:00:00Z",
    )
    conn = runtime.open_connection()
    history_store.insert_integration_run(
        conn, run_id, integrator_public_id="pub-1", target="orbit-backend", tier="test", depth="light",
        status="running",
        created_at="2026-07-20T00:00:00Z", updated_at="2026-07-20T00:00:00Z",
    )
    conn.commit()
    conn.close()

    isolated_dast.load_gateway_module()

    # The runner exited cleanly but the engine recorded no terminal outcome, so the run settles failed.
    assert run_supervisor.get_status(run_id) == contract_mod.DastRunState.FAILED, (
        "the gateway imported without rebuilding the registry from the run it was wired to read"
    )
    assert run_supervisor.get_logs(run_id)[0] == [
        "[INFO] autonomous session started", "[INFO] session finished: success",
    ]
    assert isolated_dast.db_rows(
        "SELECT status FROM integration_runs WHERE run_id=?", (run_id,)
    )[0][0] == contract_mod.DastRunState.FAILED


def _sample(name, labels):
    return prometheus_registry.REGISTRY.get_sample_value(name, labels) or 0.0


def _capture_records(gateway, monkeypatch):
    """Every record this process emits from here on, parsed. Returns a callable so a case reads them
    after the action rather than holding a list that was empty when it was taken."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(gateway.observability.json_formatter())
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [handler])
    return lambda: [json.loads(line) for line in stream.getvalue().splitlines() if line.strip()]


def test_a_refused_request_is_counted_under_a_reason_code_and_as_an_auth_failure(isolated_dast, monkeypatch):
    """The label carries a code, not the refusal's own sentence: a reworded refusal would otherwise
    start a new series and every expression over the old one would read zero."""
    gateway, client = _gateway(isolated_dast, monkeypatch)
    service, environment = logs_mod.identity()
    reason = {"service": service, "environment": environment, "reason": "malformed_token"}
    surface = {"service": service, "environment": environment, "surface": "gateway"}
    before = _sample("dast_gateway_rejections_total", reason)
    before_auth = _sample("dast_auth_failures_total", surface)

    assert client.get("/integrations/v2/targets").status_code == 401

    assert _sample("dast_gateway_rejections_total", reason) == before + 1
    assert _sample("dast_auth_failures_total", surface) == before_auth + 1
    assert _sample(
        "dast_gateway_rejections_total",
        {**reason, "reason": integrators_mod.AuthRefusal.INTEGRATOR_DISABLED.value},
    ) == 0.0


def test_a_request_is_timed_under_its_route_template_not_the_path_it_asked_for(isolated_dast, monkeypatch):
    """A run id in the label would give the series one entry per run, and the board's catch-all route
    would put a report's URL in a metric."""
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway)
    service, environment = logs_mod.identity()
    labels = {
        "service": service, "environment": environment,
        "endpoint": "/integrations/v2/runs/<run_id>", "status": "404",
    }
    before = _sample("dast_http_requests_total", labels)

    assert client.get("/integrations/v2/runs/" + "9" * 32, headers=_auth(public_id, secret)).status_code == 404

    assert _sample("dast_http_requests_total", labels) == before + 1


def test_the_gateway_boots_with_a_metrics_port_and_serves_its_own_capacity(isolated_dast, monkeypatch):
    """The listener is opt-in on a variable the compose file always sets, so this is the environment the
    deployment actually runs — and the only one where the module's startup path executes at all."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    isolated_dast.env["DAST_METRICS_PORT"] = str(port)
    # Set by the compose file as unconditionally as the port is, so leaving it out would exercise half
    # the startup path while claiming to be the environment the deployment runs.
    isolated_dast.env["DAST_CREDENTIAL_STATE_DIR"] = str(isolated_dast.root / "credential-state")

    gateway, _client = _gateway(isolated_dast, monkeypatch)

    assert logs_mod.identity()[0] == "dast-gateway", "the process labels its records as something else"
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics") as response:
        body = response.read().decode()
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz") as response:
        assert json.loads(response.read()) == {"status": "ok"}
    service, environment = logs_mod.identity()
    labels = f'{{environment="{environment}",service="{service}"}}'
    assert f"dast_run_cap{labels} {float(gateway.RUNTIME.max_concurrent_runs)}" in body
    # Both run gauges exist at zero on a gateway that has supervised nothing yet. Absent instead, the two
    # alerts they are for — "a run is throttled", "the supervisor stopped reading" — produce no point at
    # all on an idle or freshly restarted box, which is exactly when they are read.
    assert f"dast_run_rate_limited{labels} 0.0" in body
    assert f"dast_run_last_event_timestamp_seconds{labels} 0.0" in body
    assert f"dast_runs_in_flight{labels} 0.0" in body
    # The run tree is read per scrape, and an empty tree reports zero rather than nothing at all.
    assert f"dast_run_last_progress_timestamp_seconds{labels} 0.0" in body
    # The workflow vocabularies are supplied at startup, so a series missing here is a listener wired
    # without them — and the alert for a failed job then produces no point at all rather than a zero.
    assert f'dast_workflow_jobs{{environment="{environment}",service="{service}",status="failed"}} 0.0' in body
    assert (
        f'dast_workflow_transitions{{environment="{environment}",operation="requeued",'
        f'service="{service}"}} 0.0'
    ) in body
    assert f"dast_workflow_last_transition_timestamp_seconds{labels} 0.0" in body
    # The credential collector registered too, and answers with no samples until a refresh happens.
    assert "dast_aws_credential_expiry_timestamp_seconds" in body


def test_the_last_line_about_a_run_says_how_it_ended_and_what_it_produced(isolated_dast, monkeypatch):
    """The one line an operator always reads. As a fixed phrase it said nothing: a run stopped mid-phase
    and a clean one ended identically, and a validation failure named no reason."""
    gateway, _client = _gateway(isolated_dast, monkeypatch)
    runtime = gateway.RUNTIME.admission_runtime()
    run_id = "8" * 32
    results = run_folder.check_results_file(runtime.layout.runs_dir, run_id)
    os.makedirs(os.path.dirname(results), exist_ok=True)
    with open(results, "w", encoding="utf-8") as handle:
        json.dump([
            {"target": "a.example.test", "item": "x", "status": "vuln"},
            {"target": "b.example.test", "item": "y", "status": "vuln"},
            {"target": "b.example.test", "item": "z", "status": "safe"},
        ], handle)

    stopped = finalization_service.terminal_message(
        runtime, run_id, gateway.DastRunState.STOPPED, {"findings": [{"title": "one"}]}, "")
    failed = finalization_service.terminal_message(
        runtime, run_id, gateway.DastRunState.FAILED, {"findings": []}, "validated report is missing")

    assert stopped == "run stopped — verdicts 1 safe, 2 vuln — 1 finding reported"
    assert failed == (
        "run failed — validated report is missing — verdicts 1 safe, 2 vuln — 0 findings reported"
    )

    # And it reaches the event an integrator reads, for the commonest failure of all: a session that ended
    # without producing what a terminal result needs.
    RunFinalization(runtime, run_id, "correlation-1", "acme-backend", NoStand()).finalize("error")
    conn = runtime.history_db.connect()
    try:
        recorded = conn.execute(
            "SELECT message FROM integration_run_events WHERE run_id=? ORDER BY event_id DESC LIMIT 1",
            (run_id,),
        ).fetchone()[0]
    finally:
        conn.close()
    assert recorded == (
        "run failed — engine terminal outcome is missing — "
        "verdicts 1 safe, 2 vuln — 0 findings reported"
    )


def test_a_token_this_system_minted_does_not_survive_into_the_integrators_log_page(isolated_dast, monkeypatch):
    """The stream publishes the run's own words unredacted, which the operator ruled acceptable for the
    credentials a target hands out. A bearer this gateway itself issued is a different thing: a run
    authenticates to this gateway as a tested asset, and a refused call quotes the command it was on — so
    the one credential class this process can identify by digest is truncated to its public id."""
    gateway, _client = _gateway(isolated_dast, monkeypatch)
    runtime = gateway.RUNTIME.admission_runtime()
    public_id, secret = _register(gateway)
    # The gateway's own composition: the token store it authenticates against, and no credentials store —
    # this is the process exposed to the network.
    redactor = secret_scrub.gateway_redactor(runtime.layout.database_path)
    run_id = "a" * 32

    run_records.record_stream_event(
        runtime, run_id, "correlation-1",
        f"[WARN] tool refused: Bash — curl -H 'Authorization: Bearer {public_id}.{secret}' /integrations/v2/ping",
        redactor,
    )

    conn = runtime.history_db.connect()
    try:
        message = conn.execute(
            "SELECT message FROM integration_run_events WHERE run_id=?", (run_id,)).fetchone()[0]
    finally:
        conn.close()
    assert secret not in message
    # Truncated, not removed: which token was presented is evidence, and the public id says that.
    assert f"{public_id}…«token-truncated»" in message


def test_a_warning_the_supervisor_raised_reaches_the_integrator_as_a_warning(isolated_dast, monkeypatch):
    """A degraded gate, a refused tool and a failed step are raised to WARN by the supervisor. Recorded
    as INFO, each is one of several hundred lines an operator scrolls past."""
    gateway, _client = _gateway(isolated_dast, monkeypatch)
    runtime = gateway.RUNTIME.admission_runtime()
    run_id = "9" * 32

    redactor = secret_scrub.gateway_redactor(runtime.layout.database_path)
    for line in ("[WARN] gate degraded, work skipped: route53", "[INFO] run armed", "[ERROR] broken"):
        run_records.record_stream_event(runtime, run_id, "correlation-1", line, redactor)

    conn = runtime.history_db.connect()
    try:
        rows = conn.execute(
            "SELECT level, message FROM integration_run_events WHERE run_id=? ORDER BY event_id", (run_id,)
        ).fetchall()
    finally:
        conn.close()
    assert [row[0] for row in rows] == ["WARN", "INFO", "ERROR"]
    assert rows[0][1] == "gate degraded, work skipped: route53"


def test_a_run_reaching_a_terminal_state_is_counted_by_outcome(isolated_dast, monkeypatch):
    """`dast_runs_total{outcome}` is the errors signal for gateway-admitted runs, and it is incremented
    where the terminal state is written — so every terminal path is covered by that one place."""
    gateway, _client = _gateway(isolated_dast, monkeypatch)
    runtime = gateway.RUNTIME.admission_runtime()
    run_id = "7" * 32
    service, environment = logs_mod.identity()
    labels = {"service": service, "environment": environment, "outcome": "failed"}
    before = _sample("dast_runs_total", labels)

    records = _capture_records(gateway, monkeypatch)
    run_records.set_state(
        runtime, run_id, "correlation-1", gateway.DastRunState.FAILED,
        code="INTERNAL_ERROR", message="run reached terminal state",
    )

    assert _sample("dast_runs_total", labels) == before + 1
    # The record is bound to the run it describes. Unbound, every gateway-side record of a run's
    # progress becomes unattributable, which is what the correlation exists to prevent.
    terminal = [record for record in records() if record["event"] == "run.failed"]
    assert [record["run_id"] for record in terminal] == [run_id]


def test_queue_continuation_survives_discovery_mechanical_work_and_phase_changes(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "queue:control"])
    store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)
    path = f"/integrations/v2/runs/{run_id}/queue"
    first = client.get(path, headers=headers, query_string={"limit": 1}).json
    assert first["next_page"]
    initial = first["presentation"]
    store.add_job(run_id, WorkflowJob(
        job_id="discovered-child", parent_job_id="research", agent_contract="research",
        agent_execution_version=1, phase="6", objective="Investigate the newly discovered surface",
    ))
    store.add_job(run_id, WorkflowJob(
        job_id="mechanical-after-discovery", parent_job_id="research", executor=JobExecutor.ENGINE,
        phase="6", objective="Checkpoint after the investigation",
    ))
    state_path = pathlib.Path(run_folder.run_state_file(store.runs_dir, run_id))
    state_path.write_text(json.dumps({"phase": "7", "lifecycle": "running"}))
    continued = client.get("/integrations/v2/" + first["next_page"]["href"], headers=headers,
                           query_string=first["next_page"]["parameters"])
    assert continued.status_code == 200
    assert continued.json["revision"] == first["revision"]
    assert continued.json["presentation"] == initial
    fresh = client.get(path, headers=headers, query_string={"limit": 500}).json
    assert fresh["revision"] > first["revision"]
    assert fresh["presentation"]["default_phase_id"] == "7"
    items = {row["item_id"]: row for row in fresh["items"]}
    assert items["discovered-child"]["parent_job_id"] == "research"
    assert "technical" in items["mechanical-after-discovery"]["presentation"]["facets"]["collection"]
    old_phase = next(phase for phase in initial["phases"] if phase["id"] == "6")
    new_phase = next(phase for phase in fresh["presentation"]["phases"] if phase["id"] == "6")
    assert new_phase["remaining"]["value"] == old_phase["remaining"]["value"] + 2
    assert new_phase["default_collection_id"] == "work"


def test_queue_read_continuations_keep_tenant_and_current_capability_checks(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "queue:control"])
    store, run_id = _queue_run(gateway, public_id)
    first = client.get(f"/integrations/v2/runs/{run_id}/queue", headers=_auth(public_id, secret),
                       query_string={"limit": 1}).json
    assert first["items"][0]["actions"]
    continuation = first["next_page"]
    other, other_secret = _register(gateway, name="other", capabilities=["queue:read"])
    refused = client.get("/integrations/v2/" + continuation["href"], headers=_auth(other, other_secret),
                         query_string=continuation["parameters"])
    assert refused.status_code == 404
    connection = gateway.RUNTIME.open_connection()
    integrators_mod.update(connection, public_id, capabilities=["queue:read"], now=gateway.RUNTIME.now())
    connection.close()
    read = client.get("/integrations/v2/" + continuation["href"], headers=_auth(public_id, secret),
                      query_string={**continuation["parameters"], "offset": 0})
    assert read.status_code == 200
    assert read.json["items"][0]["item_id"] == first["items"][0]["item_id"]
    assert all(not row["actions"] and not row["allowed_actions"] for row in read.json["items"])


def test_expired_queue_read_restarts_with_work_discovered_since_capture(isolated_dast, monkeypatch):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read", "queue:control"])
    store, run_id = _queue_run(gateway, public_id)
    headers = _auth(public_id, secret)
    path = f"/integrations/v2/runs/{run_id}/queue"
    first = client.get(path, headers=headers, query_string={"limit": 1}).json
    connection = gateway.RUNTIME.open_connection()
    with connection:
        connection.execute("UPDATE integration_queue_reads SET expires_at=0")
    connection.close()
    continuation = first["next_page"]
    expired = client.get("/integrations/v2/" + continuation["href"], headers=headers,
                         query_string=continuation["parameters"])
    assert expired.status_code == 409
    store.add_job(run_id, WorkflowJob(
        job_id="discovered-after-capture", parent_job_id="research", agent_contract="research",
        agent_execution_version=1, phase="6", objective="Investigate a new lead",
    ))
    fresh = client.get(path, headers=headers, query_string={"limit": 500})
    assert fresh.status_code == 200
    assert any(row["item_id"] == "discovered-after-capture" for row in fresh.json["items"])


def test_active_host_usage_reaches_gateway_without_transcript_access(isolated_dast, monkeypatch, tmp_path):
    gateway, client = _gateway(isolated_dast, monkeypatch)
    public_id, secret = _register(gateway, capabilities=["queue:read"])
    store, run_id = _queue_run(gateway, public_id)
    held = store.claim(run_id, "runner", job_id="research")
    transcript = tmp_path / "host-private" / "session.jsonl"
    transcript.parent.mkdir(mode=0o700)
    transcript.write_text("")
    session_registry.register(store.runs_dir, run_id, session_id="active-session", facts=session_registry.SessionUpdate(
        job_id=held.job_id, phase=held.phase, transcript=str(transcript), process_state="running",
    ))
    request = SimpleNamespace(scan_run_dir=run_folder.run_dir(store.runs_dir, run_id), run_id=run_id, poll_seconds=1)
    state = runner_dispatch._DispatchState(closing=False)
    initial_revision = store.ledger(run_id).revision
    for output in (10, 200):
        with transcript.open("a") as target:
            target.write(json.dumps({"type": "assistant", "message": {"id": "streamed-call", "usage": {
                "input_tokens": 5, "output_tokens": output,
                "cache_creation_input_tokens": 20, "cache_read_input_tokens": 100,
            }}}) + "\n")
        runner_dispatch._publish_live_usage(request, state, force=True)
        hidden = transcript.with_suffix(".private")
        transcript.rename(hidden)
        try:
            with monkeypatch.context() as boundary:
                boundary.setattr(token_usage, "collect", lambda *args, **kwargs: pytest.fail(
                    "the gateway must consume the shared artifact, not collect host transcripts"))
                response = client.get(f"/integrations/v2/runs/{run_id}/queue", headers=_auth(public_id, secret))
        finally:
            hidden.rename(transcript)
        assert response.status_code == 200
        phase = next(row for row in response.json["presentation"]["phases"] if row["id"] == held.phase)
        assert {value["id"]: value["value"] for metric in phase["metrics"] for value in metric["values"]} == {
            "input": 5, "output": output, "cache_creation": 20, "cache_read": 100,
        }
        assert response.json["revision"] == initial_revision
        assert "Host sample:" in phase["sample"]["help"]
        assert session_registry.lookup(store.runs_dir, run_id, session_id="active-session").usage is None
