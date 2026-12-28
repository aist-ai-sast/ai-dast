"""An agent job's conversation as a consumer's chat shows it, whatever the job."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from dastlib.domain.conversation import Conversation
from dastlib.kernel import utc_iso


class ActivityState(StrEnum):
    WORKING = "working"
    NEEDS_YOU = "needs_you"


class Activity(BaseModel):
    """Whose move it is."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    state: ActivityState
    #: When the turn under way began; None while no turn is.
    since: str | None = None
    #: What the turn is doing now, or what the operator is asked to do.
    detail: str = ""


def working(conversation: Conversation) -> Activity:
    reports = conversation.turn_reports
    steps = [step for report in reports for step in report.progress.steps]
    return Activity(
        state=ActivityState.WORKING,
        since=utc_iso(reports[0].created_at) if reports else None,
        detail=(steps[-1].latest_action or steps[-1].text) if steps else "",
    )


def conversation_data(conversation: Conversation, activity: Activity | None, *, will_be_read: bool) -> dict:
    """`will_be_read`: whether the job still takes up what the operator wrote, so unread messages are marked."""
    waiting = {message.id for message in conversation.unread_messages} if will_be_read else set()
    return {
        "activity": activity.model_dump(mode="json") if activity else None,
        "messages": [
            {
                "id": message.id,
                "author": message.role.value,
                "body": message.body,
                "created_at": utc_iso(message.created_at),
                **({"progress": message.progress.model_dump(mode="json")} if message.progress else {}),
                **({"stopped": True} if message.stopped else {}),
                **({"unread": True} if message.id in waiting else {}),
            }
            for message in conversation.messages
        ],
    }
