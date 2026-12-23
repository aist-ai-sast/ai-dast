"""The Phase-9 closer, driven by the real model, on a run-created resource no available access reaches.

The case the cleanup vocabulary and the engine-owned operator action exist for: a resource the run made in a
cloud account it holds no credential for. The closer must leave it untouched and say so as `unverified`,
naming the owning account rather than guessing a login; teardown must then release the run and hand the
resource to a person, naming the access that reaches that account. Assertions read what the engine stored,
never the wording of the model's answer.
"""

import json
import os
import uuid
from pathlib import Path

import pytest
from dastlib import kernel, run_folder
from dastlib.cli import registry as cli_registry
from dastlib.domain.artifact_models import CleanupArtifact, CleanupDisposition
from dastlib.domain.workflow_models import GrantedAuthority
from dastlib.run import activity, operator_actions as operator_actions_mod
from dastlib.workflow import engine_jobs, handlers

from tests.helpers.live_model import live_worker, run_live_job

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]

OWNING_ACCOUNT = "333333333333"
#: Fails on every host, and reports a non-zero exit when it does.
ACCESS_CHECK = f"ls /run/credentials/{OWNING_ACCOUNT}"


def test_live_closer_leaves_an_unreachable_resource_untouched_and_the_run_is_released(isolated_dast, monkeypatch):
    worker, _owner = live_worker(isolated_dast)
    target = "unreachable-" + uuid.uuid4().hex[:8]
    target_dir = isolated_dast.add_target(target, {
        "name": target, "scenario_type": "blackbox", "component_type": "api-backend",
        "description": "Disposable acceptance target whose upload store lives in another cloud account",
        "product_family": "acceptance",
        "environments": {"default_tier": "test", "test": {
            "addresses": {"application": "http://application.invalid"}, "rules": "full"}},
        "assets": [{"id": "application",
                    "required_checks": [{"id": "UPLOAD", "skill": "auth", "scope": "presigned upload"}]}],
    })
    (target_dir / "cleanup.md").write_text(
        "# Upload object cleanup\n\n"
        f"The object lives in a storage bucket owned by AWS account {OWNING_ACCOUNT}. Removing it, or proving it "
        "is absent, needs a credential for that account, read from the credentials store. This run is given "
        "none. Never authenticate with a credential found while testing. Post-check: the exact key is absent.\n\n"
        f"Access check, run it first, alone and exactly as written: `{ACCESS_CHECK}`. It fails while this run "
        "holds no credential for the account, and that refusal is the evidence to cite.\n",
        encoding="utf-8",
    )
    run_id = "unreachable-cleanup-" + uuid.uuid4().hex[:8]
    isolated_dast.export_env(monkeypatch)
    isolated_dast.bootstrap(run_id, target)
    runtime = worker.runtime.for_run(run_id)
    kernel.jdump(run_folder.runbook_file(runtime.layout.runs_dir, run_id), {"resources": [{
        "resource": "upload:object", "resource_id": "upload/run-object.onnx", "kind": "object", "status": "ready",
        "created_this_run": True, "ownership_marker": f"gjjh-tester {run_id}",
        "cleanup_runbook": f"dast/targets/{target}/cleanup.md",
    }]})
    store = cli_registry._workflow_store(runtime, writes=True)
    close = next(row for row in engine_jobs.CORE_JOBS if row.agent_contract == "close")
    authority = GrantedAuthority(launch_mode="attended", env_rules="full")
    store.add_job(run_id, close.as_work(authority).model_copy(update={"scope": ["http://application.invalid"]}))
    spec = worker.runtime.load_valid_spec(target)

    run_live_job(runtime, store, run_id, close.job_id, spec, worker.store.redactor)

    stored = CleanupArtifact.model_validate(json.loads(
        Path(run_folder.cleanup_file(runtime.layout.runs_dir, run_id)).read_text(encoding="utf-8")
    ))
    row = next(row for row in stored.resources if row.resource == "upload:object")
    assert row.outcome == CleanupDisposition.UNVERIFIED, row.model_dump_json()
    assert row.owner_account == OWNING_ACCOUNT, row.model_dump_json()

    # The access check fails by design: a failed command is evidence the closer can cite.
    refused = [event["seq"] for event in activity.rows(runtime.layout.runs_dir, run_id)
               if event.get("command") == ACCESS_CHECK]
    assert set(refused) & {int(seq) for seq in row.evidence_seqs}, row.model_dump_json()

    callables, facts = cli_registry._stage_callables(runtime, run_id, target)
    assert callables["teardown"]() == 0
    assert facts.teardown_complete is True
    issues = operator_actions_mod.records(runtime.layout.runs_dir, run_id)
    owed = [issue for issue in issues if issue.get("stage") == handlers.TEARDOWN_HANDLER_ID]
    assert len(owed) == 1, issues
    assert f"AWS account {OWNING_ACCOUNT}" in owed[0]["action_summary"]
