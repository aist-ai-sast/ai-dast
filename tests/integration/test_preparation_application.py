"""The existing preparation executor captures and reuses real application credentials."""

import json
import os
import shutil
from pathlib import Path

import pytest
import yaml
from dastlib import run_folder
from dastlib.credentials_store import load_credentials_store
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.preparation.container import ContainerExecutor
from dastlib.preparation.executor import PreparationExecutor, operation_directory
from dastlib.preparation.models import PreparationRequest, PreparationSettings
from dastlib.registry.target_bundles import TargetBundleStore
from dastlib.run import runner_operation
from dastlib.run.runner_preparation import RunPreparation
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import agent_result, operations
from dastlib.workflow.agent_result_models import HeldAgentDecision
from dastlib.workflow.store import JobInvalid, WorkflowStore

IMAGE = os.environ.get("DAST_PREPARATION_TEST_IMAGE", "")
APPLICATION = os.environ.get("DAST_APPLICATION_TEST_IMAGE", "")
pytestmark = pytest.mark.skipif(
    not IMAGE or not APPLICATION or not shutil.which("docker"), reason="requires the real application OCI lane",
)


def test_registered_account_is_reused_from_the_external_store_with_real_identity_and_fixture_access(
    tmp_path, juice_shop,
):
    transport = ContainerExecutor(PreparationSettings())
    identity = juice_shop
    operations = []
    try:
        credentials = tmp_path / "host-credentials.json"
        redactor = ProjectRedactor([], [], credential_path=str(credentials))
        settings = PreparationSettings.model_validate({"profiles": {"application": {
            "description": "An isolated acceptance application", "image": IMAGE, "network": identity,
        }}})
        root = tmp_path / "operations"
        recipe = (Path(__file__).parents[1] / "fixtures/preparation/juice_shop_account.py").read_text()
        references = ()
        observed = []
        for mode in ("register", "reuse"):
            # A fresh executor must use the external store; the previous container's private files are gone.
            executor = PreparationExecutor(root, settings, creds_path=credentials, redactor=redactor)
            request = PreparationRequest(
                key=mode, purpose="provision" if mode == "register" else "probe",
                description="Verify actual account and fixture access", profile="application",
                argv=("python3", "/recipe/account.py", mode, "http://application:3000", *references),
                files={"account.py": recipe}, credential_refs=references,
            )
            directory = operation_directory(root, identity, mode)
            operations.append(directory)
            records = load_credentials_store(credentials) or {}
            receipt = executor.execute(identity, request, inputs=[],
                                       credentials={ref: records[ref] for ref in references}, guard=lambda: None)
            assert receipt.state == "completed", (directory / "evidence.log").read_text()
            assert transport.inspect(receipt.container) is None
            assert not (directory / "secrets/credentials.json").exists()
            assert not (directory / "output/credentials.json").exists()
            assert "credentials.json" not in receipt.artifacts
            observed.append(json.loads((directory / "output/identity.json").read_text()))
            if mode == "register":
                references = receipt.credential_refs
                assert len(references) == 1
                repeated = executor.execute(identity, request, inputs=[], credentials={}, guard=lambda: None)
                assert repeated == receipt
            password = load_credentials_store(credentials)[references[0]]["password"]
            assert all(password not in path.read_text() for path in directory.rglob("*.json"))
        assert observed[0] == observed[1]
    finally:
        for directory in operations:
            receipt_path = directory / "receipt.json"
            if receipt_path.exists():
                receipt = json.loads(receipt_path.read_text())
                if transport.inspect(receipt["container"]) is not None:
                    transport.command("rm", "--force", receipt["container"])


def test_run_prepares_uses_and_cleans_its_fixture_and_recovers_without_repeating_a_write(
    isolated_dast, juice_shop, monkeypatch,
):
    isolated_dast.own_project()
    config = yaml.safe_load(Path(isolated_dast.env["DAST_ORG_CONFIG"]).read_text())
    config["creds_path"] = str(isolated_dast.root / "host-credentials.json")
    config["preparation"] = {"poll_seconds": 0.1, "profiles": {"application": {
        "description": "Isolated local application", "image": IMAGE, "network": juice_shop,
    }}}
    config_path = isolated_dast.root / "org.yaml"
    config_path.write_text(yaml.safe_dump(config))
    isolated_dast.env["DAST_ORG_CONFIG"] = str(config_path)
    for name, value in isolated_dast.env.items():
        if name.startswith("DAST_"):
            monkeypatch.setenv(name, value)
    runtime = isolated_dast.load_runtime()
    draft = isolated_dast.root / "target-draft"
    draft.mkdir()
    (draft / "target.yaml").write_text(yaml.safe_dump({
        "name": "shop", "scenario_type": "blackbox", "component_type": "api-backend",
        "description": "Disposable fixture acceptance application", "product_family": "acceptance",
        "environments": {"default_tier": "test", "test": {"host": "http://application:3000", "rules": "full"}},
        "auth": {"methods": [{"id": "form-login", "type": "form"}], "setup": "setup.md", "accounts": [{
            "ref": "member", "credential_ref": "acceptance.member", "tier": "test", "role": "customer",
            "provisioning": "self-service",
        }]},
        "schema_urls": {}, "required_checks": [{"id": "AUTH", "skill": "auth", "scope": "own basket"}],
        "build": {"setup": "setup.md"},
        "depends_on": [{"target": "fixture-service", "why": "Shared account and basket procedure",
                        "setup": "../fixture-service/setup.md"}],
    }))
    (draft / "setup.md").write_text(
        "Register an ordinary customer and verify login. During the run create one basket item, "
        "verify ownership, and clean up only that exact item."
    )
    bundles = TargetBundleStore(runtime.layout.target_bundles_dir, active=runtime.layout.target_specs_dir,
                               validate=runtime.validate_spec_payload)
    dependency = isolated_dast.root / "fixture-service"
    dependency.mkdir()
    (dependency / "target.yaml").write_text("name: fixture-service\n")
    (dependency / "setup.md").write_text("Use account.py to prepare and verify the connected application.")
    recipe = (Path(__file__).parents[1] / "fixtures/preparation/juice_shop_account.py").read_text()
    (dependency / "account.py").write_text(recipe)
    manifest = bundles.prepare(draft, dependencies={"fixture-service": dependency})
    published = bundles.activate(manifest, expected_revision=None)
    retained = Path(manifest.runbook_path(published, "../fixture-service/setup.md"))
    helper = "/target/" + retained.with_name("account.py").relative_to(published).as_posix()
    (dependency / "account.py").write_text("raise RuntimeError('changed dependency must not affect this target')\n")
    run_id = "isolated-fixture-workflow"
    isolated_dast.run("workflow-bootstrap", run_id, "--target", "shop", "--mode", "attended",
                      "--connection", "direct", "--stand", "test", "--tier", "test", "--type", "deep",
                      "--env-rules", "full")
    store = WorkflowStore(runtime.layout.runs_dir, layout=runtime.layout, load_spec=runtime.load_spec,
                          project_root=runtime.layout.project_root,
                          redactor=ProjectRedactor([], [], credential_path=config["creds_path"]))
    fixture_operation = None
    observations = []
    for mode, contract, phase, count in (
        ("register", "account-provision", "1", 0), ("prepare", "environment-preparation", "3", 1),
        ("reuse", "research", "6", 1), ("cleanup", "close", "9", 0),
    ):
        if mode == "cleanup":
            Path(run_folder.stop_sentinel_file(runtime.layout.runs_dir, run_id)).touch()
        store.add_job(run_id, WorkflowJob(job_id=mode, agent_contract=contract, phase=phase,
                                         objective="Exercise the isolated fixture lifecycle", agent_execution_version=1,
                                         launch_mode="attended", env_rules="full"))
        held = store.claim(run_id, "acceptance", job_id=mode)
        arguments = ("python3", helper, mode, "http://application:3000", "acceptance.member",
                     "--expected-products", str(count))
        resources = ["target"]
        if mode == "cleanup":
            resources.append(f"{fixture_operation.operation_id}:output/identity.json")
            arguments += ("--fixture", f"/resources/{fixture_operation.operation_id}/output/identity.json")
        request = PreparationRequest(
            key=mode, purpose="cleanup" if mode == "cleanup" else "probe" if mode == "reuse" else "provision",
            description="Exercise only the acceptance account's own basket", profile="application",
            argv=arguments, resource_refs=tuple(resources),
            credential_refs=() if mode == "register" else ("acceptance.member",),
        )
        if mode == "register":
            with pytest.raises(JobInvalid, match="outside"):
                store.wait_for_operation(run_id, mode, held.claim_token, attempt=held.attempt,
                    request=request.model_copy(update={"credential_refs": ("another-target.admin",)}))
        decision = HeldAgentDecision(run_id=run_id, job_id=mode, attempt=held.attempt,
            claim_token=held.claim_token, agent_contract=contract, agent_input="{}", work_order=held)
        assert agent_result.apply_agent_result(layout=runtime.layout, decision=decision, raw_result={
            "run_id": run_id, "job_id": mode, "attempt": held.attempt, "outcome": "waiting", "payload": {},
            "operation": request.model_dump(mode="json"),
        }) == "waiting"
        assert operations.next_action(store, run_id).job_id == mode
        if mode == "prepare":
            # Lose the driver after the external write and durable receipt, before workflow completion.
            issued = store.start_operation(run_id, mode, held.claim_token, attempt=held.attempt)
            observed = RunPreparation(store, run_id, mode, held.claim_token, attempt=held.attempt).execute(issued)
            assert observed.exit_code == 0, observed.detail
            store.recover_operations(run_id)
            assert operations.next_action(store, run_id).job_id == mode
        runner_operation.execute(store, run_id, mode, held.claim_token, attempt=held.attempt, layout=runtime.layout)
        job = next(row for row in store.ledger(run_id).jobs if row.job_id == mode)
        operation = job.operations[-1]
        assert job.status == "pending" and operation.state == "completed", operation.model_dump_json()
        assert operation.evidence_seq > 0
        if mode == "prepare":
            fixture_operation = operation
            assert operation.preparation == observed.preparation
        evidence = Path(run_folder.run_dir(runtime.layout.runs_dir, run_id)) / "artifacts/operations"
        observations.append(json.loads((evidence / operation.operation_id / "output/identity.json").read_text()))
        resumed = store.claim(run_id, "acceptance", job_id=mode)
        store.complete(run_id, mode, resumed.claim_token, {"outcome": "completed"})
    assert observations[0]["products"] == observations[3]["products"] == []
    assert observations[1]["items"] == observations[2]["items"]
    assert len(observations[1]["items"]) == 1
    assert all(row["identity"] == observations[0]["identity"] for row in observations)
