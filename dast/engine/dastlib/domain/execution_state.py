"""Lifecycle shared by host operations and their isolated execution receipts."""

from enum import StrEnum


class OperationState(StrEnum):
    """UNCERTAIN records unknown external effects; it never implies a failed write was rolled back."""

    QUEUED = "queued"
    ISSUED = "issued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    UNCERTAIN = "uncertain"
