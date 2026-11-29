"""Domain models for verification artifacts."""

from __future__ import annotations

from dastlib.domain.check_result_models import RecordedCheckResults, ResultAddress
from dastlib.domain.domain_base import ArtifactModel, Text


class VerificationArtifact(ArtifactModel):
    source_verdict_id: Text = ""
    item: Text = ""
    target: Text = ""
    verdict: Text = ""
    decisive_evidence: Text = ""
    prod_scope_hypothesis: Text = ""
    follow_up: Text = ""

    def matches(self, *, item, target, source_verdict_id, verdict_rows):
        """Whether this artifact verifies the assigned result, by identity or by legacy address."""
        if self.item != item or not self.verdict.strip():
            return False
        # Verification challenges a check's own verdict, so the results derived from one are not
        # candidates and do not make its label ambiguous.
        sources = RecordedCheckResults.from_list(verdict_rows).source_verdicts()
        if source_verdict_id:
            # The artifact is addressed by what IT carries. Lending it the job's asset would let an
            # artifact that names no target be accepted for a label two assets share.
            return sources.same_result(
                ResultAddress(verdict_id=source_verdict_id, item=item, target=target),
                ResultAddress(verdict_id=self.source_verdict_id, item=self.item, target=self.target),
            )
        source_targets = {row.target for row in sources.rows if row.item == item}
        if len(source_targets) > 1:
            return bool(target) and self.target == target
        return not self.target or not target or self.target == target
