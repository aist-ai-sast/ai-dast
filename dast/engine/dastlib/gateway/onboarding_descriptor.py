"""DAST-owned onboarding fields; consumers supply their own visual components."""

from enum import StrEnum
from textwrap import shorten

from dastlib import kernel
from dastlib.domain.onboarding_models import (
    BlockKind,
    DocumentAction,
    DocumentBlock,
    DocumentFileInput,
    DocumentTab,
    MessageInput,
    Notice,
    NoticeLevel,
    OnboardingDocument,
    OnboardingInput,
    OnboardingState,
    OnboardingTask,
)
from dastlib.domain.onboarding_resources import (
    OnboardingCreationInput,
    OnboardingResource,
    ResourceKind,
    ResourceRemoval,
    ResourceUploadInput,
)
from dastlib.gateway.conversation_view import Activity, ActivityState, conversation_data, working
from dastlib.gateway.onboarding_proposal import ProposalView, counted, publication_effect
from dastlib.integration_contract import onboarding_href


class Renderer(StrEnum):
    """What a consumer must be able to show besides the document's blocks."""

    FORM = "form"
    FILE = "file"
    MULTIPART = "multipart"


#: The form of an action that asks for nothing.
_NO_INPUT = {"type": "object", "additionalProperties": False}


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
                (ResourceKind.SOURCE, "Source archive (ZIP or TAR)"),
                (ResourceKind.DOCUMENT, "Documentation"),
                (ResourceKind.ARTIFACT, "Application / artifact"),
                (ResourceKind.CREDENTIALS, "Credentials (private JSON)"),
            )
        ],
    }


def creation_document() -> OnboardingDocument:
    schema = _input_schema(OnboardingCreationInput)
    _resource_labels(schema)
    document = OnboardingDocument(
        title="Add a DAST target",
        description=(
            "Describe the target. DAST will investigate it and return a proposal for your approval. "
            "AWS access is optional; unavailable cloud context is reported with its coverage limitations."
        ),
        required_renderers=(Renderer.FORM, Renderer.MULTIPART),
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


class StageState(StrEnum):
    DONE = "done"
    ACTIVE = "active"
    WAITING = "waiting"
    FAILED = "failed"


_STAGES = ("Research", "Your review", "Publishing", "Available")


def _status(task: OnboardingTask) -> str:
    return {
        OnboardingState.QUEUED: "Stopping" if task.stopped else "Starting",
        OnboardingState.RESEARCHING: "Stopping" if task.stopped else "DAST is working",
        OnboardingState.WAITING: "Waiting for you" if task.stopped else "Your answer is needed",
        OnboardingState.PROPOSED: "Your decision is needed",
        OnboardingState.PUBLISHING:
            "Retrying the publication" if task.publication_error else "Adding to the catalogue",
        OnboardingState.PUBLISHED: "Available",
        OnboardingState.CANCELLED: "Cancelled",
        OnboardingState.FAILED: "Stopped by an error",
        OnboardingState.DELETING: "Deleting",
        OnboardingState.DELETED: "Deleted",
    }[task.state]


def _activity(task: OnboardingTask, *, approvable: bool) -> Activity | None:
    """None once the work is over. `approvable`: whether the document offers the approval."""
    if task.closed:
        return None
    if task.state in {OnboardingState.QUEUED, OnboardingState.RESEARCHING, OnboardingState.PUBLISHING}:
        return working(task)
    asked = "Reply here to continue"
    if approvable:
        asked = ("Retry the publication or reply here" if task.publication_retryable else
                 "Approve the proposal or reply here")
    return Activity(state=ActivityState.NEEDS_YOU, detail=asked)


def _stages(task: OnboardingTask) -> list[dict]:
    """How far the task is, or nothing once it was stopped."""
    current = {
        OnboardingState.QUEUED: 0, OnboardingState.RESEARCHING: 0, OnboardingState.WAITING: 0,
        OnboardingState.PROPOSED: 1, OnboardingState.PUBLISHING: 2, OnboardingState.PUBLISHED: len(_STAGES),
        OnboardingState.FAILED: 2 if task.publication_failed else 0,
    }.get(task.state)
    if current is None:
        return []
    active = StageState.FAILED if task.state == OnboardingState.FAILED else StageState.ACTIVE
    return [
        {"title": title, "detail": _status(task) if index == current else "",
         "state": StageState.DONE if index < current else active if index == current else StageState.WAITING}
        for index, title in enumerate(_STAGES)
    ]


def _approval(proposal) -> str:
    """Exactly what the approval covers."""
    targets = ", ".join(f"{target.target} ({publication_effect(target).lower()})" for target in proposal.targets)
    return (f"I approve publishing {targets} with {counted(len(proposal.checks), 'check')}, "
            f"{counted(len(proposal.limitations), 'known limitation')} and the files and launch settings shown here.")


def _publication_notice(task: OnboardingTask) -> Notice:
    if task.state == OnboardingState.PUBLISHING:
        following = "DAST keeps retrying. Nothing is needed from you unless this stays."
    elif task.publication_retryable:
        following = ("Resolve the reason and retry: the publication continues where it stopped. "
                     "Or send a message to change the proposal.")
    else:
        following = "Send a message: DAST will prepare the proposal again from what the target holds now."
    published = [target.target for target in task.published_targets if target in task.proposal.targets]
    return Notice(
        level=NoticeLevel.ERROR, reason=task.publication_error, next=following,
        done=f"Published: {', '.join(published)}." if published else "None of the targets is available yet.",
    )


def _materials(task: OnboardingTask, resources) -> tuple[list[DocumentBlock], dict]:
    """What the investigation works from: attachments and the state of each prepared access."""
    blocks, data = [], {}
    if resources:
        blocks.append(
            DocumentBlock(
                id="resources",
                kind=BlockKind.TABLE,
                title="Current attachments",
                data_key="resources",
                tab=DocumentTab.MATERIALS,
                columns={"name": "File", "kind": "Type", "provenance": "Origin / revision"},
            )
        )
        data["resources"] = [resource.model_dump(mode="json") for resource in resources]
    if task.preparation:
        blocks.append(
            DocumentBlock(
                id="preparation",
                kind=BlockKind.TABLE,
                title="Research operations and access verification",
                data_key="preparation",
                tab=DocumentTab.MATERIALS,
                required=True,
                columns={"description": "Operation", "state": "State", "detail": "Evidence / next step"},
            )
        )
        data["preparation"] = [item.model_dump(mode="json") for item in task.preparation]
    return blocks, data


def _notices(task: OnboardingTask, resources) -> tuple[list[DocumentBlock], dict]:
    """What the operator should know on every tab."""
    blocks, data = [], {}
    if task.pending_preparation is not None:
        blocks.append(
            DocumentBlock(
                id="active-preparation", kind=BlockKind.TEXT, title="Current research operation",
                data_key="active_preparation",
            )
        )
        data["active_preparation"] = task.pending_preparation.description

    def notify(name, title, notice):
        blocks.append(DocumentBlock(id=name, kind=BlockKind.NOTICE, title=title, data_key=name, required=True))
        data[name] = notice.model_dump(mode="json")

    if task.publication_failed or (task.state == OnboardingState.PUBLISHING and task.publication_error):
        notify("publication_error", "The publication did not finish", _publication_notice(task))
    elif task.state == OnboardingState.FAILED:
        notify("research_error", "The investigation stopped", Notice(
            level=NoticeLevel.ERROR, reason=task.research_error,
            done="The conversation, the research notes and the target drafts are kept.",
            next="Send a message to continue from there.",
        ))
    unusable = [resource for resource in resources if resource.problem]
    if unusable and task.accepts_input:
        notify("unusable_attachments", "An attachment cannot be used as its type", Notice(
            level=NoticeLevel.INFO, reason=" ".join(f"{item.name}: {item.problem}." for item in unusable),
            next="This does not stop the investigation. Attach the file again in the right form or type, or remove it.",
        ))
    if task.shown_outline is not None and (not task.accepts_input or task.state == OnboardingState.FAILED):
        notify("draft", "This is an unfinished draft", Notice(
            level=NoticeLevel.INFO, reason="The investigation stopped before it was complete. It cannot be approved.",
        ))
    elif task.shown_outline is not None:
        notify("draft", "This is a draft", Notice(
            level=NoticeLevel.INFO, reason="DAST fills it in as the research goes on. It cannot be approved yet.",
            next="Comment on it in the chat at any time. Files, launch settings and the approval come with the "
                 "finished proposal.",
        ))
    if task.proposal_reworked:
        notify("reworked", "This is the previous proposal", Notice(
            level=NoticeLevel.INFO, reason="It does not include your latest messages, so it cannot be approved.",
            next="An updated proposal will replace it here.",
        ))
    return blocks, data


def _attachment_schema(resources) -> dict:
    schema = ResourceUploadInput.model_json_schema()
    _resource_labels(schema)
    # A consumer keeps required fields in view and may fold the rest away; an empty message is accepted.
    schema["required"].append("message")
    schema["properties"]["replaces"]["oneOf"] = [
        {"const": "", "title": "Add a new attachment"},
        *({"const": resource.id, "title": resource.name} for resource in resources),
    ]
    return schema


def _removal_schema(resources) -> dict:
    schema = ResourceRemoval.model_json_schema()
    schema.pop("title", None)
    schema["properties"]["resource_id"]["oneOf"] = [
        {"const": resource.id, "title": resource.name} for resource in resources
    ]
    return schema


def _actions(task: OnboardingTask, resources, *, approvable: bool) -> list[DocumentAction]:
    actions = []
    context = {"expected_revision": task.revision}
    if task.accepts_input:
        actions.append(
            DocumentAction(
                id="message",
                after_block="conversation",
                label="Send to this task",
                href=onboarding_href("message", task_id=task.id),
                context=context,
                form_schema=_input_schema(MessageInput, resources=resources),
                ui_schema={"body": {
                    "ui:widget": "textarea",
                    **({"ui:placeholder": "What should DAST do instead?"} if task.stopped else {}),
                }},
            )
        )
        if task.stoppable:
            actions.append(
                DocumentAction(
                    id="stop",
                    after_block="conversation",
                    label="Stop",
                    href=onboarding_href("stop", task_id=task.id),
                    context=context,
                    input_key="",
                    form_schema=_NO_INPUT,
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
                form_schema=_attachment_schema(resources),
                ui_schema={"message": {"ui:widget": "textarea"}},
            )
        )
        if resources:
            actions.append(
                DocumentAction(
                    id="remove-attachment",
                    after_block="conversation",
                    collapsed=True,
                    label="Remove an attachment",
                    href=onboarding_href("remove-attachment", task_id=task.id),
                    context=context,
                    form_schema=_removal_schema(resources),
                    confirmation="Delete this file from the task. The investigation does not restart; a turn already "
                                 "under way keeps its copy until it ends. "
                                 "Credentials already saved from it stay in the credentials store.",
                )
            )
        settings_schema = _input_schema(OnboardingInput, resources=resources,
                                        credential_refs=task.request.credential_refs)
        settings_schema["default"] = {
            key: value for key, value in task.request.model_dump(mode="json").items()
            if key in settings_schema["properties"]
        }
        if resources:
            # A selected attachment may have been removed or replaced since.
            current = {resource.id for resource in resources}
            settings_schema["default"]["resource_refs"] = [
                reference for reference in task.request.resource_refs if reference in current]
        actions.append(
            DocumentAction(
                id="configure", after_block="conversation", collapsed=True,
                label="Update investigation settings", href=onboarding_href("configure", task_id=task.id),
                context={"expected_input_revision": task.input_revision}, form_schema=settings_schema,
                ui_schema={"prompt": {"ui:widget": "textarea"}},
            )
        )
    if approvable:
        actions.append(
            DocumentAction(
                id="approve",
                label="Retry this approved publication" if task.publication_retryable else "Approve and publish",
                href=onboarding_href("approve", task_id=task.id),
                input_key="",
                prominent=True,
                form_schema=_NO_INPUT,
                context={**context, "proposal_digest": task.proposal_digest},
                confirmation=_approval(task.proposal),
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
                form_schema=_NO_INPUT,
                confirmation="Stop this investigation. Previously published targets remain available.",
            )
        )
    if task.state not in {OnboardingState.DELETING, OnboardingState.DELETED}:
        actions.append(DocumentAction(
            id="delete", label="Delete onboarding task", method="DELETE",
            href=onboarding_href("delete", task_id=task.id), context=context, input_key="",
            form_schema=_NO_INPUT,
            confirmation="This deletes the onboarding task, its chat and attached inputs. "
                         "Any active investigation will be stopped. "
                         "Published targets and bindings will remain available.",
        ))
    return actions


def task_document(
    task: OnboardingTask, resources: tuple[OnboardingResource, ...] = (), *, view: ProposalView,
) -> OnboardingDocument:
    stages = _stages(task)
    outline = task.shown_outline
    proposal = (view.render(task.proposal) if task.proposal is not None else
                view.render_outline(outline) if outline is not None else None)
    approvable = (proposal is not None and proposal.complete
                  and (task.state == OnboardingState.PROPOSED or task.publication_retryable))
    blocks = [
        DocumentBlock(id="stages", kind=BlockKind.STAGES, title="Progress", data_key="stages") if stages else
        DocumentBlock(id="state", kind=BlockKind.TEXT, title="Investigation status", data_key="state"),
        DocumentBlock(id="conversation", kind=BlockKind.CONVERSATION, title="Conversation", data_key="messages",
                      required=True),
    ]
    data = {
        "state": task.state.value,
        "stages": stages,
        **conversation_data(task, _activity(task, approvable=approvable), will_be_read=not task.closed),
    }
    notice_blocks, notice_data = _notices(task, resources)
    blocks.extend(notice_blocks)
    data.update(notice_data)
    if task.published_targets:
        blocks.append(
            DocumentBlock(
                id="published-targets",
                kind=BlockKind.TABLE,
                title="Published targets",
                data_key="published_targets",
                tab=DocumentTab.OVERVIEW,
                columns={"target": "Target", "revision": "Revision"},
            )
        )
        data["published_targets"] = [target.model_dump(mode="json") for target in task.published_targets]
    if proposal is not None:
        blocks.extend(proposal.blocks)
        data.update(proposal.data)
    material_blocks, material_data = _materials(task, resources)
    blocks.extend(material_blocks)
    data.update(material_data)
    return _seal(
        OnboardingDocument(
            title=(", ".join(target.target for target in task.proposal.targets) if task.proposal else
                   ", ".join(described.target for described in outline.descriptions) if outline else
                   "") or (task.request.target_url or shorten(task.request.prompt, width=100, placeholder="…")
                   or "Target investigation"),
            status=_status(task),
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
            required_renderers=tuple(dict.fromkeys((Renderer.FORM, Renderer.FILE, *(block.kind for block in blocks)))),
            blocks=tuple(blocks),
            actions=tuple(_actions(task, resources, approvable=approvable)),
            data=data,
        )
    )
