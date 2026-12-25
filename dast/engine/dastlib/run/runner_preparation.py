"""Adapt an admitted run to the shared isolated executor; the workflow retains job ownership."""

import os
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path

from pydantic import TypeAdapter

from dastlib import kernel, org_config, run_folder, secret_scrub
from dastlib.credentials_store import CredentialsUnavailable, stored_records
from dastlib.domain.execution_state import OperationState
from dastlib.domain.file_models import RelativePath
from dastlib.domain.operation_models import OperationExecution
from dastlib.preparation.executor import PreparationExecutor
from dastlib.preparation.models import PreparationInput
from dastlib.run import snapshot_sources
from dastlib.scenarios import registry as scenarios
from dastlib.workflow import launch_authority
from dastlib.workflow.errors import JobConflict, JobInvalid
from dastlib.workflow.operations import stop_requested

_SOURCE_PATH = TypeAdapter(RelativePath)


def _namespace(run_id, job_id):
    """The executor namespace one job's preparations run and leave their evidence under."""
    return f"run:{run_id}:job:{job_id}"


class RunPreparation:
    def __init__(self, store, run_id, job_id, claim_token, *, attempt):
        if store.layout is None or store.load_spec is None:
            raise JobInvalid("isolated operations require the host's runtime layout and target loader")
        self.store, self.run_id, self.job_id = store, run_id, job_id
        self.claim_token, self.attempt = claim_token, attempt
        self.layout = store.layout
        self.namespace = _namespace(run_id, job_id)
        config = org_config.load_org_config(self.layout.instance_root) or {}
        self.repos = config.get("repos") or {}
        self.creds_path = config.get("creds_path")
        self.executor = PreparationExecutor(
            Path(self.layout.preparation_dir), org_config.preparation_settings(config),
            creds_path=self.creds_path,
            redactor=secret_scrub.project_redactor(self.layout.instance_root, self.layout.database_path),
        )

    def guard(self, *, stopping=False):
        job = next(row for row in self.store.ledger(self.run_id).jobs if row.job_id == self.job_id)
        if job.claim_token != self.claim_token or job.attempt != self.attempt:
            raise JobConflict("isolated operation no longer owns this job attempt")
        if not stopping and (job.disposition or stop_requested(self.layout.runs_dir, self.run_id, job)):
            raise JobConflict("isolated operation was stopped")

    def _authority(self, request):
        launch = launch_authority.validate(
            self.layout.runs_dir, self.run_id, database_path=self.layout.database_path,
        )
        target = launch.target
        launch_authority.require_spec_authority(
            self.layout.runs_dir, self.run_id, target, load_spec=self.store.load_spec,
            database_path=self.layout.database_path, moment="before isolated execution",
        )
        spec = launch_authority.load_spec_for_run(
            self.layout.runs_dir, self.run_id, target, load_spec=self.store.load_spec,
            database_path=self.layout.database_path,
        )
        accounts = tuple(spec.account_keys(stand=launch.prepared.stand, tier=launch.prepared.tier))
        if not set(request.credential_refs) <= set(accounts):
            raise JobInvalid("recipe requested credentials outside the admitted target and environment")
        return spec, accounts

    @contextmanager
    def _inputs(self, request, spec):
        available = {}
        bundle = launch_authority.bundle_for_run(
            self.layout.runs_dir, self.run_id, database_path=self.layout.database_path,
        )
        if bundle is not None:
            bundle.verify()
            available["target"] = PreparationInput(Path(bundle.directory), "/target", bundle.revision)
        for job in self.store.ledger(self.run_id).jobs:
            for operation in job.operations:
                if operation.preparation is None:
                    continue
                namespace = _namespace(self.run_id, job.job_id)
                for evidence in self.executor.evidence_files(namespace, operation.preparation):
                    ref = f"{operation.operation_id}:{evidence.name}"
                    available[ref] = PreparationInput(
                        evidence.path, f"/resources/{operation.operation_id}/{evidence.name}", evidence.digest,
                    )
        heads = kernel.json_file_or_default(run_folder.source_heads_file(self.layout.runs_dir, self.run_id), {})
        sources = snapshot_sources.pinned_source_inputs(spec, heads)
        boundary = scenarios.scenario_for(spec).read_boundary(self.layout)
        if any(Path(self.layout.target_sources_dir).resolve().is_relative_to(Path(path).resolve())
               for path in boundary):
            sources = {}
        if not set(request.resource_refs) <= available.keys() | sources.keys():
            raise JobInvalid("recipe requested a resource outside this run's pinned target and operation receipts")
        self.executor.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(dir=self.executor.root, prefix="sources-") as directory:
            for ref in request.resource_refs:
                if ref in sources:
                    source = sources[ref]
                    _SOURCE_PATH.validate_python(source.name)
                    destination = Path(directory) / source.name
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    source.materialize(
                        spec, destination, project_root=self.layout.instance_root, repos=self.repos,
                    )
                    available[ref] = PreparationInput(destination, f"/sources/{source.name}", source.identity)
            yield [available[ref] for ref in request.resource_refs]

    def prepare(self, request):
        self.guard()
        spec, accounts = self._authority(request)
        with self._inputs(request, spec) as inputs:
            try:
                self.executor.prepare(self.namespace, request, inputs=inputs, guard=self.guard,
                                      credential_targets=accounts)
            except ValueError as error:
                raise JobInvalid(str(error)) from error

    def execute(self, operation):
        request = operation.request
        try:
            self.guard()
            spec, accounts = self._authority(request)
            try:
                credentials = stored_records(request.credential_refs, self.creds_path)
            except CredentialsUnavailable as unavailable:
                raise JobInvalid(str(unavailable)) from unavailable
            with self._inputs(request, spec) as inputs:
                receipt = self.executor.execute(
                    self.namespace, request, inputs=inputs,
                    credentials=credentials,
                    guard=self.guard, credential_targets=accounts,
                )
        except (JobConflict, OSError, RuntimeError, ValueError) as error:
            # Interrupt reconciles a previously issued container as well as cancellation before launch.
            receipt = self.executor.interrupt(self.namespace, request, guard=lambda: self.guard(stopping=True))
            detail = self.executor.redactor(str(error))
        else:
            detail = receipt.detail
        artifacts = self._publish(operation.operation_id, receipt)
        return OperationExecution(
            exit_code=receipt.exit_code, output="\n".join(artifacts), detail=detail,
            uncertain=receipt.state == OperationState.UNCERTAIN, preparation=receipt,
            executed=bool(receipt.started_at),
        )

    def _publish(self, operation_id, receipt):
        """Expose verified, secret-free evidence and binary outputs; keep executor state private."""
        run = Path(run_folder.run_dir(self.layout.runs_dir, self.run_id))
        published = []
        for evidence in self.executor.evidence_files(self.namespace, receipt):
            name, source = evidence.name, evidence.path
            destination = run / "artifacts" / "operations" / operation_id / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as output:
                temporary = output.name
                try:
                    with source.open("rb") as stream:
                        shutil.copyfileobj(stream, output)
                    output.flush()
                    os.fsync(output.fileno())
                    os.replace(temporary, destination)
                finally:
                    if os.path.exists(temporary):
                        os.unlink(temporary)
            published.append(destination.relative_to(run).as_posix())
        return published
