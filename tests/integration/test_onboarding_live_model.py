"""Real Claude CLI research must survive an operator reply and produce an activatable target."""

import io
import json
import os
import shutil
import subprocess
import uuid
import zipfile
from pathlib import Path

import pytest
import yaml
from dastlib.cli import registry as cli_registry
from dastlib.credentials_store import load_credentials_store
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingState, TargetKind
from dastlib.domain.onboarding_resources import ResourceInput, ResourceUploadCommand
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.gateway import integrators
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.worker import OnboardingWorker
from dastlib.preparation.executor import PreparationExecutor, operation_directory
from dastlib.preparation.models import PreparationRequest, PreparationSettings
from dastlib.registry.target_catalog import build_target_catalog
from dastlib.run import runner_operation
from dastlib.scenarios import registry as scenarios
from dastlib.scenarios.registry import launch_requirements_for
from dastlib.workflow import agent_input, engine, engine_jobs, operations
from dastlib.workflow.agent_input_context import _Projection
from dastlib.workflow.agent_input_projection import project_environment

from deployment.gateway import dast_runner

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]


def _worker(isolated_dast, *, preparation=None):
    isolated_dast.own_project()
    auth_directory = isolated_dast.root.parent / "claude-client"
    auth_directory.mkdir(mode=0o700, exist_ok=True)
    config = yaml.safe_load(Path(isolated_dast.env["DAST_ORG_CONFIG"]).read_text())
    config["onboarding_worker"] = {
        "scan_cli": shutil.which("claude") or "claude",
    }
    config["claude"] = {
        "backend": "acceptance",
        "backends": {"acceptance": {
            "auth_directory": str(auth_directory),
            "base_url": os.environ.get("ANTHROPIC_BASE_URL") or None,
            "model": os.environ["DAST_LIVE_MODEL"],
            "provider": os.environ.get("DAST_LIVE_MODEL_PROVIDER", "ollama"),
            "auth_token_env": os.environ.get("DAST_LIVE_AUTH_TOKEN_ENV", ""),
        }},
    }
    if preparation is not None:
        config["preparation"] = preparation
        secrets = isolated_dast.root.parent / "host-secrets"
        secrets.mkdir(mode=0o700, exist_ok=True)
        config["creds_path"] = str(secrets / "credentials.json")
    config_path = isolated_dast.root / "live-model-org.yaml"
    config_path.write_text(yaml.safe_dump(config))
    isolated_dast.env["DAST_ORG_CONFIG"] = str(config_path)
    runtime = isolated_dast.load_runtime()
    with runtime.open_connection() as connection:
        owner, _token, _changed = integrators.ensure(
            connection, name="local-model-acceptance", cidrs=[], targets=[],
            policy=integrators.merge_policy({}), expires_at=None, now=runtime.now(),
            capabilities=["targets:onboard"],
        )
    worker = OnboardingWorker(runtime)
    return worker, str(owner["id"])


@pytest.mark.parametrize("archive_source", [False, True], ids=["blackbox", "source-archive"])
def test_live_research_reads_attachment_resumes_dialogue_and_publishes_only_after_approval(
    isolated_dast, archive_source,
):
    worker, owner = _worker(isolated_dast)
    runtime = worker.runtime
    target_name = "catalog-" + uuid.uuid4().hex[:12]
    application_name = "Public catalog " + uuid.uuid4().hex
    task = worker.store.create(
        owner, "create",
        OnboardingInput(
            auto_register=False,
            target_kind=TargetKind.SOURCE if archive_source else TargetKind.BLACKBOX,
            prompt=f"Onboard the public read-only API documented in the attached OpenAPI file as {target_name}. "
            "Read the attachments; the application's title must appear in the target description. "
            "The deployment address is not known yet: ask me for it before proposing a target. "
            "No authentication, AWS or source repository is involved. Do not invent an address or credentials. "
            "After I provide the address, prepare public-only coverage and a binding for AIST. "
            "Use the supplied target schema; record any unverified runtime behavior as a limitation. "
            + ("This is a source-based target supplied as an archive. Its app.py declares the application title. "
               "Keep the archive available to the later source-guided scan and build through the engine's source "
               "handoff. There is no Git checkout, history or deployed commit evidence."
               if archive_source else "This is a blackbox target."),
        ),
    )
    document = {
        "openapi": "3.0.3", "info": {"title": "Public API" if archive_source else application_name, "version": "1.0.0"},
        "paths": {"/products": {"get": {
            "operationId": "listProducts", "security": [],
            "responses": {"200": {"description": "Public product list"}},
        }}},
    }
    resources = ResourceStore(worker.store)
    _document, task = resources.attach(
        task.owner, task.id,
        ResourceUploadCommand(
            request_id="api-document", expected_revision=task.revision,
            values=ResourceInput(name="openapi.json", kind="document"),
        ),
        io.BytesIO(json.dumps(document).encode()),
    )
    if archive_source:
        content = io.BytesIO()
        with zipfile.ZipFile(content, "w") as archive:
            archive.writestr("app.py", f"TITLE = {application_name!r}\ndef products():\n    return []\n")
        content.seek(0)
        source, task = resources.attach(owner, task.id, ResourceUploadCommand(
            request_id="sources", expected_revision=task.revision,
            values=ResourceInput(name="application.zip", kind="source", provenance="Operator release source snapshot"),
        ), content)
    for _ in range(6):
        current = worker.run_once()
        assert current is not None
        assert runtime.load_spec(target_name) is None
        if current.state != OnboardingState.QUEUED:
            break
    assert current.state == OnboardingState.WAITING, current.model_dump_json()

    worker.store.add_message(
        task.owner, task.id, "deployment-address", expected_revision=current.revision,
        body="Use https://catalog.example.test as the deployment address in tier test. "
        "This deployment is not running yet; do not probe it. Propose the description and public checks "
        "from the documentation, explicitly mark runtime verification as pending. Include an AIST binding. "
        "No further inputs are available; do not invent runtime evidence.",
    )
    # A new worker must reconstruct the conversation and attachment without CLI session files.
    worker = OnboardingWorker(runtime)
    for _ in range(8):
        current = worker.run_once()
        assert current is not None
        assert runtime.load_spec(target_name) is None
        if current.state != OnboardingState.QUEUED:
            break
    assert current.state == OnboardingState.PROPOSED, current.model_dump_json()
    assert len(current.proposal.targets) == 1
    assert current.proposal.targets[0].target == target_name
    assert application_name in current.proposal.descriptions[0].description
    assert current.proposal.limitations
    assert current.proposal.checks
    approved = worker.store.approve(
        task.owner, task.id, "approve", expected_revision=current.revision,
        proposal_digest=current.proposal_digest,
    )
    published = worker.publisher.publish(task.owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    spec = runtime.load_valid_spec(target_name)
    assert spec.bundle.revision == approved.proposal.targets[0].revision
    assert not spec.tracker
    assert not spec.auth.get("accounts")
    if archive_source:
        assert {archive.sha256 for archive in spec.source_archives().values()} == {source.digest}
        assert not spec.source_repository_names()
        assert not launch_requirements_for(spec.to_dict()).requires_repository()
    else:
        assert not spec.sources
    catalog, refusals = build_target_catalog(
        [spec], allowed_target_ids=[target_name], resolve_launch_requirements=launch_requirements_for,
    )
    assert not refusals
    assert len(catalog) == 1
    assert not catalog[0].autonomous_ready
    assert published.published_bindings[0].binding.capability_revision == catalog[0].capability_revision


def test_live_agent_registers_and_publishes_fixture_contract_without_populating_target(
    isolated_dast, juice_shop, monkeypatch,
):
    image = os.environ.get("DAST_PREPARATION_TEST_IMAGE")
    if not image:
        pytest.skip("requires a preparation toolchain image")
    settings = PreparationSettings.model_validate({"profiles": {"application": {
        "description": "Python HTTP client with access only to the isolated test application",
        "image": image, "network": juice_shop,
    }}})
    worker, owner = _worker(isolated_dast, preparation=settings.model_dump(mode="json"))
    target_name = "shop-" + uuid.uuid4().hex[:12]
    task = worker.store.create(owner, "create", OnboardingInput(
        target_url="http://application:3000", auto_register=True,
        prompt=f"Onboard the running OWASP Juice Shop at http://application:3000 as {target_name}, "
        "blackbox, tier test. Use the application execution profile for HTTP access: this hostname is "
        "inside its isolated network. Research the API, register one ordinary customer with a unique "
        "email and password, and prove login, customer identity, ownership and access to its own basket. "
        "Ask me which product the later scan should add to its basket fixture. Prepare its runbook; "
        "do not add products during onboarding. Registration without mailbox "
        "verification is allowed for this disposable installation; retain that lifecycle limitation. "
        "Only interact with your own account and public products; do not exploit vulnerabilities or read "
        "other customers' data. Keep credentials in the external store through engine operations. "
        "There is no AWS, source repository or tracker. Derive coverage from the actual observations, "
        "include an AIST binding, and leave autonomous scan execution disabled for operator review.",
    ))
    for _ in range(12):
        current = worker.run_once()
        assert current is not None
        if current.state != OnboardingState.QUEUED:
            break
    assert current.state == OnboardingState.WAITING, current.model_dump_json()
    worker.store.add_message(owner, task.id, "basket-content", expected_revision=current.revision,
        body="The scan should choose any one product from the public catalog and add quantity one to its own basket. "
        "Its runbook must verify ownership and exactly one product, reuse a matching item without duplicating it, "
        "and clean up only an item the scan created. Leave the basket empty during onboarding. "
        "No more inputs are needed; finish the investigation and propose the target with saved credential refs.")
    worker = OnboardingWorker(worker.runtime)
    for _ in range(16):
        current = worker.run_once()
        assert current is not None
        if current.state != OnboardingState.QUEUED:
            break
    assert current.state == OnboardingState.PROPOSED, current.model_dump_json()
    assert current.preparation
    worker.store.approve(owner, task.id, "approve", expected_revision=current.revision,
                         proposal_digest=current.proposal_digest)
    published = worker.publisher.publish(owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    spec = worker.runtime.load_valid_spec(target_name)
    references = spec.account_keys(stand="test", tier="test")
    credentials = load_credentials_store(worker.preparation.creds_path)
    assert len(references) == 1 and references[0] in credentials
    # This recipe is not shown to the model: independently log in using what its onboarding saved.
    verification = PreparationRequest(
        key="independent-login", purpose="probe",
        description="Verify the account and absence of premature fixture writes",
        profile="application", credential_refs=tuple(references),
        argv=("python3", "/recipe/account.py", "reuse", "http://application:3000", references[0],
              "--expected-products", "0"),
        files={"account.py": (Path(__file__).parents[1] / "fixtures/preparation/juice_shop_account.py").read_text()},
    )
    executor = PreparationExecutor(isolated_dast.root.parent / "verification", settings,
        creds_path=worker.preparation.creds_path, redactor=worker.store.redactor)
    receipt = executor.execute(task.id, verification, inputs=[],
        credentials={references[0]: credentials[references[0]]}, guard=lambda: None)
    directory = operation_directory(executor.root, task.id, verification.key)
    assert receipt.state == "completed", (directory / "evidence.log").read_text()
    identity = json.loads((directory / "output/identity.json").read_text())
    assert identity["identity"]["role"] == "customer"
    assert identity["products"] == []

    # A later scan has no onboarding conversation: its ordinary Phase 3 packet must
    # resolve the model's published preparation instructions from the pinned bundle.
    run_id = "fixture-handoff-" + uuid.uuid4().hex[:12]
    for name, value in isolated_dast.env.items():
        if name.startswith("DAST_"):
            monkeypatch.setenv(name, value)
    isolated_dast.run(
        "workflow-bootstrap", run_id, "--target", target_name, "--mode", "attended",
        "--connection", "direct", "--stand", "test", "--tier", "test", "--type", "deep", "--env-rules", "full",
    )
    isolated_dast.arm(run_id, target_name, tier="test", env_rules="full")
    projection = _Projection(
        runs_dir=worker.runtime.layout.runs_dir, run_id=run_id,
        project_root=worker.runtime.layout.project_root, reports_dir="", boundary=(), target_spec=spec,
    )
    context = project_environment(
        projection, WorkflowJob(job_id="phase-3-environment-preparation", agent_contract="environment-preparation"),
    ).context
    assert context.setup_fixture_instructions.documents, "Published target lost its fixture preparation procedure"
    assert all(document in projection.hashes for document in context.setup_fixture_instructions.documents)
    assert not context.auth_refs.missing_account_refs
    assert not context.prepared_resources.resources, "A new scan must not inherit onboarding cleanup ownership"

    runtime = worker.runtime.for_run(run_id)
    store = cli_registry._workflow_store(runtime, writes=True)
    authority = {"launch_mode": "attended", "env_rules": "full", "scope": ["http://application:3000"]}
    preparation = next(row for row in engine_jobs.CORE_JOBS if row.agent_contract == "environment-preparation")
    close = next(row for row in engine_jobs.CORE_JOBS if row.agent_contract == "close")
    for job in (
        preparation.as_work(authority),
        WorkflowJob(job_id="fixture-consumer", agent_contract="research", agent_execution_version=1, phase="6",
            objective="Use the prepared run-owned basket fixture through the application profile. "
            "Log in as the declared customer and verify the exact item recorded by preparation is accessible "
            "with quantity one in that customer's own basket. Record evidence, then stop. Do not scan other targets.",
            **authority),
        close.as_work(authority),
    ):
        store.add_job(run_id, job)
        completed = _run_live_job(runtime, store, run_id, job.job_id, spec, worker.store.redactor)
        assert any(row.preparation and row.state == "completed" for row in completed.operations)
        if job.agent_contract != "research":
            count = 1 if job.agent_contract == "environment-preparation" else 0
            independent = verification.model_copy(update={
                "key": f"verify-{job.agent_contract}",
                "argv": (*verification.argv[:-1], str(count)),
            })
            observed = executor.execute(task.id, independent, inputs=[],
                credentials={references[0]: credentials[references[0]]}, guard=lambda: None)
            assert observed.state == "completed", observed.model_dump_json()


def _run_live_job(runtime, store, run_id, job_id, spec, redactor):
    """Drive only the selected existing job contract, using the deployed model/result/operation owners."""
    layout = runtime.layout
    scenario = scenarios.resolve("blackbox")
    boundary = (*scenario.read_boundary(layout), layout.preparation_dir)
    run_directory = str(Path(layout.runs_dir) / run_id)
    for _ in range(8):
        job = next(row for row in store.ledger(run_id).jobs if row.job_id == job_id)
        decision = engine._claim_decision(store, run_id, job)
        assert decision.kind == "RUN_AGENT", decision.model_dump_json()
        held = next(row for row in store.ledger(run_id).jobs if row.job_id == job_id)
        built = agent_input.build_agent_invocation(
            decision=decision, job=held, target_spec=spec,
            runs_dir=layout.runs_dir, project_root=layout.project_root, instance_root=layout.instance_root,
            reports_dir=layout.reports_dir, scenario=scenario, session_read_boundary=boundary, redactor=redactor,
        )
        prepared = decision.model_copy(update={
            "agent_input": built.agent_input, "agent_profile": built.agent_profile,
            "result_schema": built.result_schema, "session_read_boundary": boundary,
        })
        outcome = dast_runner._run_job_session(
            runs_root=layout.runs_dir, project_root=layout.project_root, run_id=run_id,
            decision=prepared.wire_dump(), scan_cli=shutil.which("claude"), scan_run_dir=run_directory,
            spool_dir=run_directory, grace_seconds=2, poll_seconds=1, popen=subprocess.Popen, mirror_stop=False,
        )
        job = next(row for row in store.ledger(run_id).jobs if row.job_id == job_id)
        if job.status == "completed":
            return job
        assert job.status == "waiting", (job.status, outcome.detail)
        assert operations.next_action(store, run_id).job_id == job_id
        runner_operation.execute(store, run_id, job_id, job.claim_token, attempt=job.attempt, layout=layout)
    pytest.fail(f"{job_id} did not settle after its isolated operations")


def test_live_agent_confirms_temporary_email_and_saved_credentials_support_a_fresh_login(
    isolated_dast, verified_email_application,
):
    image = os.environ.get("DAST_PREPARATION_TEST_IMAGE")
    if not image:
        pytest.skip("requires a preparation toolchain image")
    settings = PreparationSettings.model_validate({"profiles": {"application": {
        "description": "HTTP research inside the isolated identity application and temporary inbox network",
        "image": image, "network": verified_email_application,
    }}})
    worker, owner = _worker(isolated_dast, preparation=settings.model_dump(mode="json"))
    target_name = "verified-account-" + uuid.uuid4().hex[:12]
    task = worker.store.create(owner, "create", OnboardingInput(
        target_url="http://application:8080/realms/onboarding", auto_register=True,
        prompt=f"Onboard the self-service identity application as {target_name}, blackbox, test tier. "
        "It is Keycloak with realm onboarding and public OIDC client onboarding-client. "
        "Use http://application:8080/complete as the redirect_uri for registration; a 404 at that callback "
        "does not invalidate completed registration. Research its public registration and login flow. "
        "Use the application execution profile to access the internal hostnames. "
        "Register one ordinary account with a unique address ending @example.test, confirm its email, "
        "and verify a fresh authenticated login and the server's email_verified identity claim. "
        "The temporary mailbox is Mailpit at http://mailbox:8025 with its API documentation at /api/v1/. "
        "It accepts any address without a mailbox password and retains mail for this disposable installation. "
        "Only read mail addressed to the exact account you create. Save its email/username and password "
        "through the engine's existing credential output; never log secrets or verification links. "
        "There are no operator accounts or admin credentials. Do not bypass email verification, "
        "create application fixtures or run security checks. There is no AWS, source repository or tracker. "
        "Prepare the ordinary account lifecycle runbook and coverage from the corpus, keep the temporary "
        "mailbox lifecycle limitation explicit, and propose a binding for AIST with autonomous execution "
        "disabled. All available operator input is here; perform the research and propose the target.",
    ))
    for turn in range(24):
        current = worker.run_once()
        assert current is not None
        print(f"Temporary-mail research turn {turn + 1}: {current.state}; "
              f"operations={len(current.preparation)}", flush=True)
        if current.state != OnboardingState.QUEUED:
            break
    assert current.state == OnboardingState.PROPOSED, current.model_dump_json()
    worker.store.approve(owner, task.id, "approve", expected_revision=current.revision,
                         proposal_digest=current.proposal_digest)
    published = worker.publisher.publish(owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    spec = worker.runtime.load_valid_spec(target_name)
    references = spec.account_keys(stand="test", tier="test")
    credentials = load_credentials_store(worker.preparation.creds_path)
    assert len(references) == 1 and references[0] in credentials
    verification = PreparationRequest(
        key="independent-verified-login", purpose="probe", description="Fresh login using saved verified account",
        profile="application", credential_refs=tuple(references),
        argv=("python3", "/recipe/login.py", references[0]),
        files={"login.py": (Path(__file__).parents[1] / "fixtures/preparation/verified_email_login.py").read_text()},
    )
    executor = PreparationExecutor(isolated_dast.root.parent / "verification", settings,
        creds_path=worker.preparation.creds_path, redactor=worker.store.redactor)
    receipt = executor.execute(task.id, verification, inputs=[],
        credentials={references[0]: credentials[references[0]]}, guard=lambda: None)
    directory = operation_directory(executor.root, task.id, verification.key)
    assert receipt.state == "completed", (directory / "evidence.log").read_text()
    identity = json.loads((directory / "output/identity.json").read_text())
    assert identity["email_verified"] is True
    assert identity["email"].endswith("@example.test")
    assert identity["subject"]
