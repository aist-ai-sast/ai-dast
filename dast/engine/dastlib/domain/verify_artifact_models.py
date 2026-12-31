"""Domain models for verification artifacts."""

from __future__ import annotations

from dastlib.domain.authorship import stated_by
from dastlib.domain.domain_base import ArtifactModel, Text


class VerificationArtifact(ArtifactModel):
    """An independent ruling on one recorded verdict, and what it rests on."""

    #: The verdict ruled on and the ruling, as the host records them from the job and its answer.
    source_verdict_id: stated_by(Text) = ""
    item: stated_by(Text) = ""
    target: stated_by(Text) = ""
    verdict: stated_by(Text) = ""
    decisive_evidence: Text = ""
    prod_scope_hypothesis: Text = ""
    follow_up: Text = ""

    def rules_on(self, source_verdict_id: str) -> bool:
        """Whether this is the ruling on that verdict."""
        return bool(source_verdict_id) and self.source_verdict_id == source_verdict_id
