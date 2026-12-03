"""Tenant/capability boundary for the shared workflow queue service."""

from dastlib import secret_scrub
from dastlib.domain.queue_control_models import QueueAction, QueueCommand, QueuePage, QueueQuery
from dastlib.gateway import integrators, query_service, queue_reads
from dastlib.integration_contract import ContractErrorCode, DastContractError
from dastlib.run.lifecycle import LifecycleArtifactInvalid
from dastlib.workflow import application, queue_descriptor
from dastlib.workflow.errors import (
    JobBudgetExceeded,
    JobConflict,
    JobFieldInvalid,
    JobInvalid,
    JobRevisionConflict,
    WorkflowRunInvalid,
    WorkflowRunNotFound,
)

#: Which capability each affordance needs — every one of them, so there is no default to fall
#: through to. An action absent from this table is withheld from every caller and refused by
#: `control`, which is what makes adding one a deliberate act rather than an exposure.
_ACTION_CAPABILITY = {
    str(queue_descriptor.ADMIT): "queue:control",
    str(QueueAction.ANNOTATE): "run:annotate",
    str(QueueAction.CANCEL): "queue:control",
    str(QueueAction.DELAY): "queue:control",
    str(QueueAction.EDIT): "queue:control",
    str(QueueAction.PAUSE): "queue:control",
    str(QueueAction.RESUME): "queue:control",
}


def _authorize(runtime, integrator, run_id, capability):
    row = query_service.owned_row(runtime.history_db(), integrator_id=integrator["id"], run_id=run_id)
    if row is None:
        raise DastContractError(ContractErrorCode.UNKNOWN_RUN, "unknown run")
    if not integrators.target_allowed(integrator, row[6]) or capability not in integrator.get("capabilities", ()):
        raise DastContractError(ContractErrorCode.POLICY_DENIED, "queue operation is not authorized")


def _permitted(name, capabilities):
    """Whether this caller may perform one named action. An unknown action is permitted to nobody."""
    required = _ACTION_CAPABILITY.get(str(name))
    return bool(required) and required in capabilities


def _withhold_unauthorized(page: QueuePage, capabilities) -> QueuePage:
    """Offer a caller only what it may actually do.

    The projection says what is possible for the work; who is asking is this boundary's question, so
    a read-only integrator renders the queue without controls instead of buttons answering 403.

    Both fields are declared on the row rather than defaulted, so a field the projection renamed
    cannot pass through this filter unread and reach a caller unfiltered.
    """
    return page.model_copy(update={"items": [
        row.model_copy(update={
            "actions": [action for action in row.actions
                        if _permitted(action.name, capabilities)],
            "allowed_actions": [name for name in row.allowed_actions
                                if _permitted(name, capabilities)],
        })
        for row in page.items
    ]})


def query(runtime, integrator, run_id, *, item_id="", **filters):
    """One authorized page, continuing the captured read even while new work is discovered."""
    _authorize(runtime, integrator, run_id, "queue:read")
    query = QueueQuery.model_validate(filters)
    if query.read_id:
        page = queue_reads.restore(runtime.history_db(), owner=integrator["id"], run_id=run_id, read_id=query.read_id)
        read_id = query.read_id
    else:
        page = _call(
            lambda: application.query_queue(
                runtime, run_id, redactor=_redactor(runtime), limit=query.limit if item_id else None, item_id=item_id,
                status=query.status, include_planned=query.include_planned,
            ), runtime,
        )
        read_id = queue_reads.retain(runtime.history_db(), owner=integrator["id"], page=page) \
            if len(page.items) > query.offset + query.limit else ""
    page = queue_reads.slice_page(page, query, read_id=read_id)
    return _withhold_unauthorized(page, integrator.get("capabilities", ())).model_dump(mode="json")


def descriptor(runtime, integrator, run_id):
    """The queue's description of itself, reporting the capabilities this caller actually holds.

    The run-level affordances are filtered here for the same reason the rows are: what may be done
    is the engine's answer, and who may do it is this boundary's.
    """
    _authorize(runtime, integrator, run_id, "queue:read")
    held = sorted(set(integrator.get("capabilities", ())) & set(integrators.QUEUE_CAPABILITIES))
    scrub = _redactor(runtime)
    # `enums.scope` carries this run's armed surface and the relations an agent recorded
    # mid-engagement, so the payload passes the export seam; the redactor handed to the store
    # governs only what the store reads.
    payload = scrub.payload(_call(
        lambda: application.queue_descriptor(
            runtime, run_id, capabilities=held, redactor=scrub,
        ).model_dump(mode="json"),
        runtime,
    ))
    payload["run_actions"] = [action for action in payload["run_actions"]
                              if _permitted(action["name"], held)]
    return payload


def control(runtime, integrator, run_id, payload):
    action = payload.get("action") if isinstance(payload, dict) else None
    capability = _ACTION_CAPABILITY.get(str(action))
    if not capability:
        raise DastContractError(ContractErrorCode.POLICY_DENIED, "queue operation is not authorized")
    _authorize(runtime, integrator, run_id, capability)

    def apply():
        command = QueueCommand.model_validate(payload)
        receipt = application.control_queue(
            runtime, run_id, command, actor=f"integrator:{integrator['id']}",
            redactor=_redactor(runtime),
        )
        return receipt.model_dump(mode="json", exclude={"fingerprint"})

    return _call(apply, runtime)


def _redactor(runtime):
    return secret_scrub.gateway_redactor(runtime.layout.database_path, project_root=runtime.layout.project_root)


def _call(operation, runtime):
    """Map one workflow refusal onto the typed error a form can act on.

    Each branch is selected by the exception's own type. Recovering which input a refusal is about
    by matching its message would break the moment that message is reworded.

    `allowed` passes the same redactor every other payload this service exports passes: its values
    are the run's own armed surface and the relations an agent recorded mid-engagement, which is the
    provenance that seam exists for.
    """
    try:
        return operation()
    except JobBudgetExceeded as error:
        raise DastContractError(
            ContractErrorCode.CHECK_BUDGET_EXHAUSTED, "run check budget exhausted",
        ) from error
    except JobFieldInvalid as error:
        scrub = _redactor(runtime)
        raise DastContractError(
            ContractErrorCode.INVALID_REQUEST, "invalid queue operation",
            field=error.field, allowed=[scrub(value) for value in error.allowed],
        ) from error
    except JobRevisionConflict as error:
        raise DastContractError(
            ContractErrorCode.QUEUE_CONFLICT, str(error),
            field="expected_revision", allowed=(str(error.current_revision),),
        ) from error
    except JobConflict as error:
        raise DastContractError(ContractErrorCode.QUEUE_CONFLICT, str(error)) from error
    except WorkflowRunNotFound as error:
        raise DastContractError(ContractErrorCode.UNKNOWN_RUN, "unknown run") from error
    except (WorkflowRunInvalid, LifecycleArtifactInvalid) as error:
        # The run's own artifacts are unreadable. A read that carried nothing invalid must not be
        # told its request was, so this is the engine's failure and is reported as one. Each is
        # raised by the reader that refused the artifact, never by validating a caller's input:
        # `ValidationError` is a `ValueError`, so catching it here would move every malformed
        # command into this branch.
        raise DastContractError(
            ContractErrorCode.INTERNAL_ERROR, "the run's recorded state cannot be read",
        ) from error
    except (ValueError, JobInvalid) as error:
        # Validation messages can echo caller-provided secrets; public refusal is intentionally bounded.
        raise DastContractError(ContractErrorCode.INVALID_REQUEST, "invalid queue operation") from error
