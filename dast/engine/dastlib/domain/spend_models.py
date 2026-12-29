"""Domain models for what a run spent, and on what."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, model_validator

from dastlib.domain.domain_base import ArtifactModel, Count, Rows, Text


class SpendBucket(StrEnum):
    """Where the token collector charges a model call: by how the job ledger answers the attempt its session
    served, or outside any job. Each member is a `TokenSplit` part."""

    ACCEPTED = "accepted"
    DISCARDED = "discarded"
    RUNNING = "running"
    OUTSIDE_JOBS = "outside_jobs"


class TokenSplit(BaseModel):
    """Tokens — input, output, cache read and cache write — split by `SpendBucket`, as the token collector
    stores them. Tolerant of keys it does not know, like the rest of the collector's report, so a stored sample
    stays readable; `total` is the sum of the parts by construction."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    total: int = 0
    accepted: int = 0
    discarded: int = 0
    running: int = 0
    outside_jobs: int = 0

    @model_validator(mode="before")
    @classmethod
    def _total_is_the_sum(cls, value):
        """Whatever `total` a caller or a stored sample states, it is the sum of the parts."""
        if not isinstance(value, dict):
            return value
        return {**value, "total": sum(int(value.get(bucket) or 0) for bucket in SpendBucket)}

    def plus(self, other: TokenSplit) -> TokenSplit:
        return TokenSplit(**{bucket: getattr(self, bucket) + getattr(other, bucket) for bucket in SpendBucket})


if set(TokenSplit.model_fields) != {"total", *SpendBucket}:
    raise RuntimeError("every SpendBucket is one TokenSplit part, and every part but `total` is a SpendBucket")


class ArtifactRead(ArtifactModel):
    """One of the run's own artifacts, and how many logged commands read it by hand.

    Each row names an engine query the run had to write itself, so the count is a work item rather than a
    reprimand: an agent parses an artifact only where nothing answers the question it has.
    """

    artifact: Text = ""
    reads: Count = 0


class ClosedPhase(ArtifactModel):
    """What the phase a run last left cost, as `token-usage.json` keeps it under `last_closed_phase`."""

    phase: Text = ""
    name: Text = ""
    #: The transition that closed the phase; a reader publishes one record per value.
    at: Text = ""
    calls: Count = 0
    tokens: Count = 0
    #: Of everything the run had spent by then.
    share_percent: Count = 0


class RunEconomy(ArtifactModel):
    """What one check cost a run, and the harness overheads that inflate that figure.

    Written into `token-usage.json` and read from there by four surfaces — the metrics endpoint, the
    integration log, the integrator export and `dast audit`. A surface computing any of it for itself is a
    fifth answer free to disagree with the other four.
    """

    #: The figure runs compare on. Total tokens over recorded checks — it moves when the harness gets
    #: heavier, which no per-step cost shows. Zero while `tokens` is zero means the spend is unknown, not
    #: that the run was free: the two inputs come from different artifacts and either can be missing.
    tokens_per_check: Count = 0
    #: Every token the run spent, as the transcript reported it. Zero with a non-zero `checks` says the
    #: transcript could not be read — the one state a per-check figure alone cannot express.
    tokens: Count = 0
    checks: Count = 0
    commands: Count = 0
    #: Shell loops that re-check a file until it appears. Each turn is a model call that does no work.
    waits: Count = 0
    artifact_reads: Count = 0
    by_artifact: Rows[ArtifactRead] = []
    #: Contract files an agent opened rather than being handed what it needed — its own contract, the
    #: scenario's, a phase file. A check skill is excluded: that file is the methodology the agent was
    #: spawned to apply, and counting it would make this figure argue for testing less.
    contract_reads: Count = 0
    by_contract: Rows[ArtifactRead] = []

    def measured(self):
        """Whether this record carries a spend the run actually reported."""
        return bool(self.checks and self.tokens)


#: The measures the two schema-driven surfaces carry — the metric family and the export block — declared
#: once for both. The audit line and the integration log name their measures individually, because each
#: needs its own wording. The two `by_*` breakdowns are absent from all of them: a file name is unbounded
#: label cardinality for the metrics endpoint, and the run's own audit output names them.
PUBLISHED_MEASURES = (
    "tokens_per_check", "tokens", "checks", "commands", "waits", "artifact_reads", "contract_reads",
)
