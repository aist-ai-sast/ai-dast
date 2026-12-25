"""Integration-scoped onboarding operations. Research runs only in the host worker."""

from contextlib import contextmanager
from functools import partial

from pydantic import ValidationError

from dastlib.domain.onboarding_models import OnboardingTaskView
from dastlib.domain.onboarding_resources import CreateOnboardingCommand, ResourceUploadCommand
from dastlib.domain.policy import TARGET_ONBOARDING_CAPABILITY
from dastlib.gateway.onboarding_descriptor import creation_document, task_document
from dastlib.gateway.onboarding_proposal import ProposalView
from dastlib.integration_contract import ContractErrorCode, DastContractError
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.runtime import bundles_for_runtime, store_for_runtime
from dastlib.onboarding.store import OnboardingConflict, OnboardingNotFound
from dastlib.workflow.skill_arguments import check_description


def _authorize(integrator):
    if TARGET_ONBOARDING_CAPABILITY not in integrator.get("capabilities", ()):
        raise DastContractError(ContractErrorCode.POLICY_DENIED, "target onboarding is not authorized")


@contextmanager
def _store(runtime, integrator):
    _authorize(integrator)
    try:
        yield store_for_runtime(runtime)
    except OnboardingNotFound as error:
        raise DastContractError(ContractErrorCode.UNKNOWN_ONBOARDING_TASK, "unknown onboarding task") from error
    except OnboardingConflict as error:
        raise DastContractError(ContractErrorCode.ONBOARDING_CONFLICT, str(error)) from error


def _view(task, store, runtime):
    return OnboardingTaskView(
        task_id=task.id,
        revision=task.revision,
        state=task.state,
        document=task_document(task, ResourceStore(store).for_task(task), view=ProposalView(
            bundles_for_runtime(runtime), redact=store.redactor,
            describe_check=partial(check_description, runtime.layout.project_root),
        )),
        published_bindings=tuple(task.published_bindings),
    ).model_dump(mode="json")


def descriptor(integrator):
    _authorize(integrator)
    return creation_document().model_dump(mode="json")


def create(runtime, integrator, command, streams=()):
    with _store(runtime, integrator) as store:
        try:
            if isinstance(command, str):
                command = CreateOnboardingCommand.model_validate_json(command)
            return _view(ResourceStore(store).create(str(integrator["id"]), command, streams), store, runtime)
        except (ValidationError, ValueError) as error:
            if isinstance(error, OnboardingConflict):
                raise
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "invalid initial attachments") from error


def read(runtime, integrator, task_id):
    with _store(runtime, integrator) as store:
        return _view(store.get(str(integrator["id"]), task_id), store, runtime)


def message(runtime, integrator, task_id, command):
    with _store(runtime, integrator) as store:
        return _view(
            store.add_message(
                str(integrator["id"]),
                task_id,
                command.request_id,
                expected_revision=command.expected_revision,
                body=command.values.body,
                resource_refs=command.values.resource_refs,
            ),
            store,
            runtime,
        )


def approve(runtime, integrator, task_id, command):
    with _store(runtime, integrator) as store:
        return _view(
            store.approve(
                str(integrator["id"]),
                task_id,
                command.request_id,
                expected_revision=command.expected_revision,
                proposal_digest=command.proposal_digest,
            ),
            store,
            runtime,
        )


def configure(runtime, integrator, task_id, command):
    with _store(runtime, integrator) as store:
        return _view(
            store.configure(
                str(integrator["id"]), task_id, command.request_id,
                expected_revision=command.expected_revision, request=command.values,
                expected_input_revision=command.expected_input_revision,
            ),
            store,
            runtime,
        )


def stop(runtime, integrator, task_id, command):
    with _store(runtime, integrator) as store:
        return _view(store.stop(
            str(integrator["id"]), task_id, command.request_id, expected_revision=command.expected_revision,
        ), store, runtime)


def cancel(runtime, integrator, task_id, command):
    with _store(runtime, integrator) as store:
        return _view(
            store.cancel(
                str(integrator["id"]),
                task_id,
                command.request_id,
                expected_revision=command.expected_revision,
            ),
            store,
            runtime,
        )


def delete(runtime, integrator, task_id, command):
    with _store(runtime, integrator) as store:
        return _view(store.request_delete(
            str(integrator["id"]), task_id, command.request_id, expected_revision=command.expected_revision,
        ), store, runtime)


def remove_attachment(runtime, integrator, task_id, command):
    with _store(runtime, integrator) as store:
        return _view(store.remove_resource(
            str(integrator["id"]), task_id, command.request_id,
            expected_revision=command.expected_revision, resource_id=command.values.resource_id,
        ), store, runtime)


def attach(runtime, integrator, task_id, command_text, stream):
    with _store(runtime, integrator) as store:
        try:
            command = ResourceUploadCommand.model_validate_json(command_text)
            _resource, task = ResourceStore(store).attach(
                str(integrator["id"]),
                task_id,
                command,
                stream=stream,
            )
        except (ValidationError, ValueError) as error:
            if isinstance(error, OnboardingConflict):
                raise
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "invalid resource upload") from error
        return _view(task, store, runtime)
