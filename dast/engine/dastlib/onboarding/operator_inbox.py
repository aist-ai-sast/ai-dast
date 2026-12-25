"""What the operator writes while research works, as its running session receives it."""

from dastlib.domain.onboarding_models import OnboardingClaim, OnboardingMessage
from dastlib.onboarding.store import OnboardingStore
from dastlib.run.session_messages import SessionInbox, SessionMessage

#: A session keeps the files, settings and result schema it was started with.
NEEDS_NEW_TURN = ("This changes what your turn was started with. Bring your notes and drafts up to date and return "
                  "`continue`: the next turn starts with it.")


class OperatorInbox(SessionInbox):
    def __init__(self, store: OnboardingStore, claim: OnboardingClaim):
        self._store = store
        self._claim = claim

    def unread(self):
        task = self._store.held_task(self._claim)
        return [SessionMessage(message.id, self._text(task, message)) for message in task.unread_messages]

    def _text(self, task, message: OnboardingMessage) -> str:
        """The message under a lead-in: the client takes text that starts with `/` for a command of its own."""
        named = ", ".join(
            f"{self._store.resource(task.owner, task.id, reference).name} ({reference})"
            for reference in message.resource_refs)
        return "\n\n".join(filter(None, (
            f"The operator writes:\n{message.body}", named and f"Attachments it refers to: {named}",
            message.changes_inputs and NEEDS_NEW_TURN)))

    def mark_read(self, message_id):
        self._store.mark_read(self._claim, message_id)

    def stopped(self):
        return self._store.held_task(self._claim).stopped
