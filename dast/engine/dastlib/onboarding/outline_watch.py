"""Show the operator the proposal while research is still writing it."""

import logging
import sqlite3

from dastlib.domain.onboarding_models import OnboardingClaim, OnboardingTask
from dastlib.onboarding.admission import ProposalAdmission
from dastlib.onboarding.store import OnboardingStore

logger = logging.getLogger(__name__)


class OutlineWatch:
    """Stores the outline of one turn's drafts each time their files have changed.

    The research goes on whether or not its draft can be shown.
    """

    def __init__(self, store: OnboardingStore, admission: ProposalAdmission, claim: OnboardingClaim,
                 task: OnboardingTask):
        self._store = store
        self._admission = admission
        self._claim = claim
        self._task = task
        self._seen = None

    def refresh(self) -> None:
        try:
            self._refresh()
        except (OSError, sqlite3.Error) as error:
            logger.warning("the draft of %s is not shown yet, trying again: %s", self._task.id, error)

    def _refresh(self) -> None:
        written = self._admission.outline_files(self._task)
        if written == self._seen:
            return
        try:
            outline = self._admission.outline(self._task)
        except ValueError:
            outline = None  # Caught in the middle of an edit: the outline shown before stands until the next change.
        if outline is not None:
            self._store.record_outline(self._claim, outline)
        self._seen = written
