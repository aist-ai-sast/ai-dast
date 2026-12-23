"""DAST-owned onboarding fields; consumers supply their own visual components."""

from datetime import UTC, datetime
from textwrap import shorten

from dastlib import kernel
from dastlib.domain.onboarding_models import (
    DocumentAction,
    DocumentBlock,
    DocumentFileInput,
    MessageInput,
    OnboardingDocument,
    OnboardingInput,
    OnboardingState,
    OnboardingTask,
)
from dastlib.domain.onboarding_resources import OnboardingCreationInput, OnboardingResource, ResourceInput, ResourceKind
from dastlib.integration_contract import onboarding_href


def _seal(document: OnboardingDocument) -> OnboardingDocument:
    return document.model_copy(
        update={
            "descriptor_digest": kernel.canonical_digest(document.model_dump(exclude={"data", "descriptor_digest"})),
        }
    )


def _input_schema(model, *, resources=(), credential_refs=()):
    """Offer existing attachments and selected credential references."""
    schema = model.model_json_schema()
    schema.pop("title", None)
    choices = {
        "resource_refs": [{"const": resource.id, "title": resource.name} for resource in resources],
        "credential_refs": [{"const": ref, "title": ref} for ref in credential_refs],
    }
    for name, options in choices.items():
        if name not in schema["properties"]:
            continue
        if options:
            schema["properties"][name].update(items={"type": "string", "oneOf": options}, uniqueItems=True)
        else:
            schema["properties"].pop(name)
    return schema


def _resource_labels(schema):
    schema["$defs"]["ResourceKind"] = {
        "type": "string",
        "oneOf": [
            {"const": kind.value, "title": label}
            for kind, label in (
                (ResourceKind.SOURCE, "Source archive"),
                (ResourceKind.DOCUMENT, "Documentation"),
                (ResourceKind.ARTIFACT, "Application / artifact"),
                (ResourceKind.CREDENTIALS, "Credentials (private JSON)"),
            )
        ],
    }


def creation_document() -> OnboardingDocument:
    schema = _input_schema(OnboardingCreationInput)
    _resource_labels(schema)
    schema["$defs"]["ResourceInput"]["properties"].pop("replaces")
    document = OnboardingDocument(
        title="Add a DAST target",
        description=(
            "Describe the target. DAST will investigate it and return a proposal for your approval. "
            "AWS access is optional; unavailable cloud context is reported with its coverage limitations."
        ),
        required_renderers=("form", "multipart"),
        actions=(
            DocumentAction(
                id="create",
                label="Start investigation",
                href=onboarding_href("create"),
                form_schema=schema,
                transport="multipart",
                file_input=DocumentFileInput(field="attachments", label="Add attachment", file_name_field="name"),
                ui_schema={"prompt": {"ui:widget": "textarea"}},
            ),
        ),
    )
    return _seal(document)


def _proposal_view(proposal) -> tuple[list[DocumentBlock], dict]:
    """What the operator approves: the exact targets, checks, review and bindings."""
    blocks, data = [], {}
    if proposal.descriptions:
        blocks.append(
            DocumentBlock(
                id="descriptions",
                kind="table",
                title="Target descriptions",
                data_key="descriptions",
                required=True,
                columns={
                    "target": "Target",
                    "publication": "Publication",
                    "description": "Description",
                    "scenario": "Type",
                    "component_type": "Component",
                },
            )
        )
        replaced = {item.target for item in proposal.targets if item.replaces_revision is not None}
        data["descriptions"] = [
            {**item.model_dump(mode="json"),
             "publication": "Replaces the existing target" if item.target in replaced else "New target"}
            for item in proposal.descriptions
        ]
    if proposal.checks:
        blocks.append(
            DocumentBlock(
                id="checks",
                kind="checks",
                title="Checks in this exact proposal",
                data_key="checks",
                required=True,
                columns={
                    "target": "Target",
                    "asset": "Asset",
                    "category": "Floor / exploration",
                    "id": "Check",
                    "skill": "Method",
                    "scope": "Scope",
                    "configuration": "Parameters",
                },
            )
        )
        data["checks"] = [
            {**item.model_dump(mode="json"), "configuration": {
                key: value for key, value in item.configuration.items()
                if key not in {"id", "skill", "scope"}
            }}
            for item in proposal.checks
        ]
    blocks.extend(
        (
            DocumentBlock(id="proposal", kind="text", title="Proposed targets", data_key="proposal", required=True),
            DocumentBlock(
                id="review", kind="text", title="Checks, access and fixtures", data_key="review", required=True
            ),
            DocumentBlock(
                id="limitations", kind="text", title="Coverage limitations", data_key="limitations", required=True
            ),
            DocumentBlock(
                id="bindings", kind="text", title="Project binding parameters", data_key="bindings", required=True
            ),
        )
    )
    data.update(
        proposal=proposal.summary,
        review=proposal.review,
        limitations=list(proposal.limitations),
        bindings=[
            {"target": target.target, **target.binding.model_dump(mode="json")}
            for target in proposal.targets
            if target.binding is not None
        ],
    )
    return blocks, data


def task_document(task: OnboardingTask, resources: tuple[OnboardingResource, ...] = ()) -> OnboardingDocument:
    blocks = [
        DocumentBlock(id="state", kind="text", title="Investigation status", data_key="state"),
        DocumentBlock(id="conversation", kind="conversation", title="Conversation", data_key="messages", required=True),
    ]
    data = {
        "state": task.state.value,
        "messages": [
            {
                "id": message.id,
                "author": message.role.value,
                "body": message.body,
                "created_at": datetime.fromtimestamp(message.created_at, UTC).isoformat(),
                **({"progress": message.progress.model_dump(mode="json")} if message.progress else {}),
            }
            for message in task.messages
        ],
    }
    actions = []
    attachment_schema = ResourceInput.model_json_schema()
    _resource_labels(attachment_schema)
    attachment_schema["properties"]["replaces"]["oneOf"] = [
        {"const": "", "title": "Add a new attachment"},
        *({"const": resource.id, "title": resource.name} for resource in resources),
    ]
    if resources:
        blocks.append(
            DocumentBlock(
                id="resources",
                kind="table",
                title="Current attachments",
                data_key="resources",
                columns={"name": "File", "kind": "Type", "provenance": "Origin / revision"},
            )
        )
        data["resources"] = [resource.model_dump(mode="json") for resource in resources]
    if task.preparation:
        blocks.append(
            DocumentBlock(
                id="preparation",
                kind="table",
                title="Research operations and access verification",
                data_key="preparation",
                required=True,
                columns={"description": "Operation", "state": "State", "detail": "Evidence / next step"},
            )
        )
        data["preparation"] = [item.model_dump(mode="json") for item in task.preparation]
    if task.pending_preparation is not None:
        blocks.append(
            DocumentBlock(
                id="active-preparation", kind="text", title="Current research operation", data_key="active_preparation"
            )
        )
        data["active_preparation"] = task.pending_preparation.description
    if task.research_error:
        blocks.append(
            DocumentBlock(
                id="research-error",
                kind="text",
                title="Investigation needs attention",
                data_key="research_error",
                required=True,
            )
        )
        data["research_error"] = task.research_error
    if task.publication_error:
        blocks.append(
            DocumentBlock(
                id="publication-error",
                kind="text",
                title="Publication needs attention",
                data_key="publication_error",
                required=True,
            )
        )
        data["publication_error"] = task.publication_error
    if task.published_targets:
        blocks.append(
            DocumentBlock(
                id="published-targets",
                kind="table",
                title="Published targets",
                data_key="published_targets",
                columns={"target": "Target", "revision": "Revision"},
            )
        )
        data["published_targets"] = [target.model_dump(mode="json") for target in task.published_targets]
    context = {"expected_revision": task.revision}
    if task.state not in {OnboardingState.CANCELLED, OnboardingState.PUBLISHING,
                          OnboardingState.DELETING, OnboardingState.DELETED}:
        actions.append(
            DocumentAction(
                id="message",
                after_block="conversation",
                label="Send to this task",
                href=onboarding_href("message", task_id=task.id),
                context=context,
                form_schema=_input_schema(MessageInput, resources=resources),
                ui_schema={"body": {"ui:widget": "textarea"}},
            )
        )
        actions.append(
            DocumentAction(
                id="attach",
                after_block="conversation",
                collapsed=True,
                file_name_field="name",
                label="Attach a resource",
                href=onboarding_href("attach", task_id=task.id),
                context=context,
                transport="file",
                form_schema=attachment_schema,
            )
        )
        settings_schema = _input_schema(OnboardingInput, resources=resources,
                                        credential_refs=task.request.credential_refs)
        settings_schema["default"] = {
            key: value for key, value in task.request.model_dump(mode="json").items()
            if key in settings_schema["properties"]
        }
        actions.append(
            DocumentAction(
                id="configure", after_block="conversation", collapsed=True,
                label="Update investigation settings", href=onboarding_href("configure", task_id=task.id),
                context={"expected_input_revision": task.input_revision}, form_schema=settings_schema,
                ui_schema={"prompt": {"ui:widget": "textarea"}},
            )
        )
    if task.proposal is not None:
        proposal_blocks, proposal_data = _proposal_view(task.proposal)
        blocks.extend(proposal_blocks)
        data.update(proposal_data)
    retry_publication = (
        task.state == OnboardingState.FAILED
        and bool(task.publication_error)
        and task.proposal is not None
        and task.approved_digest == task.proposal_digest
    )
    if task.state == OnboardingState.PROPOSED or retry_publication:
        actions.append(
            DocumentAction(
                id="approve",
                label="Retry this approved publication" if retry_publication else "Approve and publish",
                href=onboarding_href("approve", task_id=task.id),
                input_key="",
                form_schema={"type": "object", "additionalProperties": False},
                context={**context, "proposal_digest": task.proposal_digest},
                confirmation=(
                    "I approve the displayed descriptions, checks, access evidence, limitations and binding parameters."
                ),
            )
        )
    if task.state not in {OnboardingState.CANCELLED, OnboardingState.PUBLISHING, OnboardingState.PUBLISHED,
                          OnboardingState.DELETING, OnboardingState.DELETED}:
        actions.append(
            DocumentAction(
                id="cancel",
                label="Cancel investigation",
                href=onboarding_href("cancel", task_id=task.id),
                context=context,
                input_key="",
                form_schema={"type": "object", "additionalProperties": False},
                confirmation="Stop this investigation. Previously published targets remain available.",
            )
        )
    if task.state not in {OnboardingState.DELETING, OnboardingState.DELETED}:
        actions.append(DocumentAction(
            id="delete", label="Delete onboarding task", method="DELETE",
            href=onboarding_href("delete", task_id=task.id), context=context, input_key="",
            form_schema={"type": "object", "additionalProperties": False},
            confirmation="This deletes the onboarding task, its chat and attached inputs. "
                         "Any active investigation will be stopped. "
                         "Published targets and bindings will remain available.",
        ))
    return _seal(
        OnboardingDocument(
            title=(", ".join(target.target for target in task.proposal.targets) if task.proposal else
                   task.request.target_url or shorten(task.request.prompt, width=100, placeholder="…")
                   or "Target investigation"),
            description=task.request.target_url,
            poll_after_seconds=10
            if task.state
            in {
                OnboardingState.QUEUED,
                OnboardingState.RESEARCHING,
                OnboardingState.PUBLISHING,
                OnboardingState.DELETING,
            }
            else None,
            required_renderers=tuple(dict.fromkeys(("form", "file", *(block.kind for block in blocks)))),
            blocks=tuple(blocks),
            actions=tuple(actions),
            data=data,
        )
    )
