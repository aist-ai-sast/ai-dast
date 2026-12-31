"""Real Claude CLI research must survive an operator reply and produce an activatable target."""

import io
import json
import os
import threading
import time
import uuid
import zipfile
from pathlib import Path

import pytest
import yaml
from dastlib.cli import registry as cli_registry
from dastlib.credentials_store import load_credentials_store
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingMutation, OnboardingState, TargetKind
from dastlib.domain.onboarding_resources import ResourceUploadCommand, ResourceUploadInput
from dastlib.domain.target_context_models import UnavailablePolicy
from dastlib.domain.workflow_models import GrantedAuthority, WorkflowJob
from dastlib.gateway import integrators, onboarding_service
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.store import task_storage_key
from dastlib.onboarding.worker import OnboardingWorker
from dastlib.preparation.executor import PreparationExecutor, operation_directory
from dastlib.preparation.models import PreparationRequest, PreparationSettings
from dastlib.registry.spec_models import Dependency
from dastlib.registry.target_catalog import build_target_catalog
from dastlib.run import runner_host, session_processes
from dastlib.scan_launch import job_session_id
from dastlib.scenarios.registry import launch_requirements_for
from dastlib.workflow import engine_jobs
from dastlib.workflow.agent_input_context import _Projection
from dastlib.workflow.agent_input_projection import project_environment

from tests.helpers.live_model import live_worker, recorded_corrections, run_live_job
from tests.helpers.onboarding_targets import onboarding_document, onboarding_integrator, public_api_target

IMAGE = os.environ.get("DAST_PREPARATION_TEST_IMAGE", "")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]


def _delete_live_task(worker, task, *, active_thread=None):
    resources = ResourceStore(worker.store)
    files = [resources.root / resource.id for resource in resources.for_task(task)]
    namespace = Path(worker.runtime.layout.onboarding_host_dir) / task_storage_key(task)
    with worker.runtime.open_connection() as connection:
        integrator = integrators.get_by_name(connection, "local-model-acceptance")
    command = OnboardingMutation(request_id="delete", expected_revision=task.revision)
    deleting = onboarding_service.delete(worker.runtime, integrator, task.id, command)
    assert deleting["state"] == OnboardingState.DELETING
    if active_thread is not None:
        active_thread.join(timeout=30)
        assert not active_thread.is_alive(), "deletion did not stop the real model session"
    restarted = OnboardingWorker(worker.runtime)
    restarted.run_once()
    deleted = restarted.store.get(task.owner, task.id)
    assert deleted.state == OnboardingState.DELETED
    assert not deleted.messages and not resources.for_task(deleted)
    assert not namespace.exists() and not any(path.exists() for path in files)
    assert onboarding_service.delete(worker.runtime, integrator, task.id, command)["state"] == OnboardingState.DELETED


@pytest.mark.parametrize(("archive_source", "delete_waiting"), [
    (False, False), (True, False), (False, True),
], ids=["blackbox", "source-archive", "delete-waiting"])
def test_live_research_reads_attachment_resumes_dialogue_and_publishes_only_after_approval(
    isolated_dast, archive_source, delete_waiting, monkeypatch,
):
    worker, owner = live_worker(isolated_dast)
    isolated_dast.export_env(monkeypatch)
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
            values=ResourceUploadInput(name="openapi.json", kind="document"),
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
            values=ResourceUploadInput(name="application.zip", kind="source",
                                       provenance="Operator release source snapshot"),
        ), content)
    for _ in range(6):
        current = worker.run_once()
        assert current is not None
        assert runtime.load_spec(target_name) is None
        if current.state != OnboardingState.QUEUED:
            break
    assert current.state == OnboardingState.WAITING, current.model_dump_json()
    messages = onboarding_document(runtime, current)["data"]["messages"]
    progress = [message for message in messages if message.get("progress")]
    assert progress and all(message["progress"]["completed_at"] for message in progress)
    if delete_waiting:
        _delete_live_task(worker, current)
        assert runtime.load_spec(target_name) is None
        return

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
    _delete_live_task(worker, published)
    assert runtime.load_valid_spec(target_name).bundle.revision == spec.bundle.revision
    with runtime.open_connection() as connection:
        integrator = integrators.get_by_name(connection, "local-model-acceptance")
        assert integrators.target_allowed(integrator, target_name)


def test_live_research_repairs_a_refused_draft_in_its_file_without_ending_the_session(isolated_dast, monkeypatch):
    """The hook refuses the hand-in; the same session edits the line and hands in again."""
    worker, owner = live_worker(isolated_dast)
    isolated_dast.export_env(monkeypatch)
    task = worker.store.create(owner, "create", OnboardingInput(
        prompt="The draft in the drafts directory is complete: I wrote and reviewed it. Do not research, review or "
        "correct it beforehand; hand it in as the proposal straight away with an empty-parameters binding. If the "
        "engine refuses it, correct only what the refusal names. The session check belongs to the auth skill. "
        "Nothing about this target was verified at runtime; say so in the limitations.",
    ))
    draft = worker.admission.drafts_directory(task) / "finished"
    draft.mkdir()
    target = public_api_target("finished")
    target["assets"][0]["required_checks"][0]["skill"] = "session-check"
    (draft / "target.yaml").write_text("# reviewed by the operator\n" + yaml.safe_dump(target))

    with recorded_corrections() as resumed:
        current = worker.run_once()

    assert current.state == OnboardingState.PROPOSED, current.model_dump_json()
    assert not resumed, "the draft was repaired by a resumed session, not inside the one that wrote it"
    streams = Path(runner_host.session_log_path(f"onboarding-{task.id}", "any")).parent
    assert any("This result was not handed in" in stream.read_text() for stream in streams.glob("*.jsonl"))
    assert (draft / "target.yaml").read_text().startswith("# reviewed by the operator\n")
    assert current.proposal.checks[0].configuration["skill"] == "auth"


def test_live_research_changes_an_existing_target_from_the_engines_copy(isolated_dast, monkeypatch):
    worker, _owner = live_worker(isolated_dast)
    isolated_dast.export_env(monkeypatch)
    owner = onboarding_integrator(worker.runtime, name="local-model-acceptance", targets=("shop",))
    accounts = [{"ref": "buyer", "role": "customer"}, {"ref": "admin", "privilege": "high"}]
    isolated_dast.add_target("shop", public_api_target("shop", product_family="written-by-hand",
                                                       auth={"accounts": accounts}))
    worker.store.create(owner, "create", OnboardingInput(
        prompt="Change the existing target shop: set its description to exactly 'Public shop catalogue'. Change "
        "nothing else, research nothing else, and propose it with an empty-parameters binding. Nothing was verified "
        "at runtime; say so in the limitations.",
    ))

    current = worker.run_once()

    assert current.state == OnboardingState.PROPOSED, current.model_dump_json()
    assert current.proposal.targets[0].replaces_revision
    worker.store.approve(current.owner, current.id, "approve", expected_revision=current.revision,
                         proposal_digest=current.proposal_digest)
    assert worker.publisher.publish(current.owner, current.id).state == OnboardingState.PUBLISHED
    spec = worker.runtime.load_valid_spec("shop")
    assert (spec.description, spec.product_family) == ("Public shop catalogue", "written-by-hand")
    published = isolated_dast.load_runtime().layout.target_specs_dir
    assert yaml.safe_load((Path(published) / "shop" / "target.yaml").read_text())["auth"]["accounts"] == accounts


def test_live_research_declares_what_the_run_does_without_a_dependency_and_what_a_device_must_not_suffer(
        isolated_dast, monkeypatch):
    worker, _owner = live_worker(isolated_dast)
    isolated_dast.export_env(monkeypatch)
    owner = onboarding_integrator(worker.runtime, name="local-model-acceptance", targets=("stockroom",))
    isolated_dast.add_target("stockroom", public_api_target("stockroom"))
    worker.store.create(owner, "create", OnboardingInput(
        target_kind=TargetKind.BLACKBOX,
        prompt="Onboard two door panels as the target door-panels: http://panel-a.example.test (asset panel-a) and "
        "http://panel-b.example.test (asset panel-b), tier test, no sign-in. Both read their data from the existing "
        "target stockroom; without it every check is inconclusive, and I can start it again by hand when it is down. "
        "panel-a may be broken. panel-b must keep working: no brute force on it. A panel that stops answering has "
        "to be restarted by me before testing goes on. Neither address is reachable now: do not probe them. Give "
        "each panel one required check of the auth skill, propose the target with an empty-parameters binding, and "
        "ask me nothing. Nothing was verified at runtime; say so in the limitations.",
    ))

    for _ in range(4):
        current = worker.run_once()
        if current.state != OnboardingState.QUEUED:
            break

    assert current.state == OnboardingState.PROPOSED, current.model_dump_json()
    worker.store.approve(current.owner, current.id, "approve", expected_revision=current.revision,
                         proposal_digest=current.proposal_digest)
    assert worker.publisher.publish(current.owner, current.id).state == OnboardingState.PUBLISHED
    spec = worker.runtime.load_valid_spec("door-panels")
    notes = {asset.id: asset.note for asset in spec.asset_rows()}
    print("DECLARED", spec.depends_on, spec.check_settings, notes)
    (dependency,) = [Dependency.model_validate(row) for row in spec.depends_on]
    assert (dependency.target, dependency.on_unavailable, dependency.optional) == (
        "stockroom", UnavailablePolicy.PAUSE, False)
    assert spec.check_settings.on_target_unavailable is UnavailablePolicy.PAUSE
    assert notes["panel-b"]


def test_live_research_takes_up_a_message_and_shows_its_draft_within_one_turn(isolated_dast, monkeypatch):
    worker, _owner = live_worker(isolated_dast)
    isolated_dast.export_env(monkeypatch)
    owner = onboarding_integrator(worker.runtime, name="local-model-acceptance", targets=("shop",))
    isolated_dast.add_target("shop", public_api_target("shop"))
    task = worker.store.create(owner, "create", OnboardingInput(
        prompt="Change the description of the existing target shop. I send you the exact new text in this chat while "
        "you work: first run `sleep 40` once with the Bash tool, in the foreground, to give me time. Change nothing "
        "else, research nothing else, and propose it with an empty-parameters binding. Nothing was verified at "
        "runtime; say so in the limitations.",
    ))
    results, outlines, sent = [], [], False
    thread = threading.Thread(target=lambda: results.append(worker.run_once()), daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 900
        while thread.is_alive() and time.monotonic() < deadline:
            current = worker.store.get(owner, task.id)
            steps = [step for message in current.messages if message.progress for step in message.progress.steps]
            if not sent and any(step.actions for step in steps):
                worker.store.add_message(owner, task.id, "text", expected_revision=current.revision,
                                         body="The new description is: Catalogue number 7431")
                sent = True
            if current.outline is not None:
                outlines.append(current.outline)
            time.sleep(.2)
    finally:
        worker.stopping.set()
        thread.join(timeout=30)
    current, = results
    assert sent and current.state == OnboardingState.PROPOSED, current.model_dump_json()
    assert current.research_turns == 1, "the message ended the turn it was sent to"
    assert current.proposal.descriptions[0].description == "Catalogue number 7431"
    assert outlines and outlines[-1].descriptions[0].summary


def test_live_research_stopped_at_work_goes_on_in_the_same_session_with_the_correction(isolated_dast, monkeypatch):
    worker, owner = live_worker(isolated_dast)
    isolated_dast.export_env(monkeypatch)
    task = worker.store.create(owner, "create", OnboardingInput(
        target_kind=TargetKind.BLACKBOX, create_binding=False,
        prompt="The catalogue number is 7431; do not write it down anywhere, notes included. First run `sleep 240` "
        "once with the Bash tool, in the foreground. Then ask me for the deployment address. Research nothing else.",
    ))
    results = []
    thread = threading.Thread(target=lambda: results.append(worker.run_once()), daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 200
        while thread.is_alive() and time.monotonic() < deadline:
            current = worker.store.get(owner, task.id)
            if any(step.actions for message in current.messages if message.progress for step in message.progress.steps):
                break
            time.sleep(.2)
        time.sleep(2)
        worker.store.stop(owner, task.id, "stop", expected_revision=current.revision)
        asked = time.monotonic()
        thread.join(timeout=60)
        assert not thread.is_alive() and time.monotonic() - asked < 30
    finally:
        worker.stopping.set()
        thread.join(timeout=30)
    worker.stopping.clear()
    waiting, = results
    assert waiting.state == OnboardingState.WAITING and waiting.stopped, waiting.model_dump_json()
    session = job_session_id(f"onboarding-{task.id}", waiting.stopped_session.job_id, waiting.stopped_session.attempt)
    worker.store.add_message(owner, task.id, "correct", expected_revision=waiting.revision,
                             body="Do not sleep. Ask me your question now, and quote the catalogue number in it.")
    launched = []
    invoke = worker.session._invoke
    monkeypatch.setattr(worker.session, "_invoke", lambda turn, command, *rest: (
        launched.append(command), invoke(turn, command, *rest))[1])
    answered = worker.run_once()
    assert answered.state == OnboardingState.WAITING and not answered.stopped, answered.model_dump_json()
    assert launched[0][launched[0].index("--resume") + 1] == session
    assert all("--resume" in command for command in launched), "the stopped conversation was not continued"
    assert "7431" in answered.messages[-1].body


def test_live_research_deletion_stops_its_session_and_keeps_progress_in_one_chat_entry(isolated_dast, monkeypatch):
    worker, owner = live_worker(isolated_dast)
    isolated_dast.export_env(monkeypatch)
    task = worker.store.create(owner, "create", OnboardingInput(
        target_kind=TargetKind.BLACKBOX,
        prompt="Onboard the API described in the attached document. Briefly explain your approach before "
        "reading it, then investigate the documented public behavior. The deployment address is not known "
        "yet: ask me for it before proposing a target. No authentication or source repository is involved.",
    ))
    _, task = ResourceStore(worker.store).attach(owner, task.id, ResourceUploadCommand(
        request_id="api-document", expected_revision=task.revision,
        values=ResourceUploadInput(name="api.md", kind="document"),
    ), io.BytesIO(b"# Public catalog API\nGET /products returns a public product list without authentication.\n"))
    namespace = Path(worker.runtime.layout.onboarding_host_dir) / task_storage_key(task)
    prompt = str(Path(worker.runtime.skills_dir) / "onboarding-research.md")
    sessions = ()
    results = []
    thread = threading.Thread(target=lambda: results.append(worker.run_once()), daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 300
        while thread.is_alive() and time.monotonic() < deadline:
            current = worker.store.get(owner, task.id)
            messages = onboarding_document(worker.runtime, current)["data"]["messages"]
            progress = [message for message in messages if message.get("progress")]
            if (current.state == OnboardingState.RESEARCHING and progress
                    and progress[0]["progress"]["steps"] and progress[0]["progress"]["completed_at"] is None):
                sessions = session_processes.live_sessions_for_run(
                    str(namespace), f"onboarding-{task.id}", prompt_file=prompt,
                )
                if sessions:
                    break
            time.sleep(.1)
        assert sessions and thread.is_alive(), [row.model_dump_json() for row in results]
        assert len(progress) == 1 and progress[0]["progress"]["steps"]
        assert progress[0]["progress"]["completed_at"] is None
        current = worker.store.get(owner, task.id)
        assert current.state == OnboardingState.RESEARCHING
        _delete_live_task(worker, current, active_thread=thread)
        assert all(session_processes.AdoptedSession(row.process_id, row.session_id, prompt).poll() is not None
                   for row in sessions), "a research session survived deletion"
    finally:
        worker.stopping.set()
        thread.join(timeout=30)


def test_live_agent_registers_and_publishes_fixture_contract_without_populating_target(
    isolated_dast, juice_shop, monkeypatch,
):
    if not IMAGE:
        pytest.skip("requires a preparation toolchain image")
    settings = PreparationSettings.model_validate({"profiles": {"application": {
        "description": "Python HTTP client with access only to the isolated test application",
        "image": IMAGE, "network": juice_shop,
    }}})
    worker, owner = live_worker(isolated_dast, preparation=settings.model_dump(mode="json"))
    isolated_dast.export_env(monkeypatch)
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
    isolated_dast.bootstrap(run_id, target_name)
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
    authority = GrantedAuthority(launch_mode="attended", env_rules="full")
    preparation = next(row for row in engine_jobs.CORE_JOBS if row.agent_contract == "environment-preparation")
    close = next(row for row in engine_jobs.CORE_JOBS if row.agent_contract == "close")
    for job in (
        preparation.as_work(authority).model_copy(update={"scope": ["http://application:3000"]}),
        WorkflowJob(job_id="fixture-consumer", agent_contract="research", agent_execution_version=1, phase="6",
            objective="Use the prepared run-owned basket fixture through the application profile. "
            "Log in as the declared customer and verify the exact item recorded by preparation is accessible "
            "with quantity one in that customer's own basket. Record evidence, then stop. Do not scan other targets.",
            scope=["http://application:3000"], **authority.job_fields()),
        close.as_work(authority).model_copy(update={"scope": ["http://application:3000"]}),
    ):
        store.add_job(run_id, job)
        completed = run_live_job(runtime, store, run_id, job.job_id, spec, worker.store.redactor)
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


def test_live_agent_confirms_temporary_email_and_saved_credentials_support_a_fresh_login(
    isolated_dast, verified_email_application, monkeypatch,
):
    if not IMAGE:
        pytest.skip("requires a preparation toolchain image")
    settings = PreparationSettings.model_validate({"profiles": {"application": {
        "description": "HTTP research inside the isolated identity application and temporary inbox network",
        "image": IMAGE, "network": verified_email_application,
    }}})
    worker, owner = live_worker(isolated_dast, preparation=settings.model_dump(mode="json"))
    isolated_dast.export_env(monkeypatch)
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
