"""Durable workflow state: the job ledger and the status projected over a run.

The store is the only writer of `work/jobs.json`. Its models live in `dastlib.domain.workflow_models`,
so a reader of the ledger's shape does not import the writer.
"""
