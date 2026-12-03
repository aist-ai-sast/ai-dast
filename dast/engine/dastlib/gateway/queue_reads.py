"""Bounded pages of one immutable queue read while the live workflow keeps changing."""

import time

from dastlib import kernel
from dastlib.domain.queue_control_models import QueueContinuation, QueuePage, QueueQuery
from dastlib.integration_contract import ContractErrorCode, DastContractError

# Transport retention, not workflow state: new reads always project the live queue.
READ_RETENTION_SECONDS = 120


def retain(history_db, *, owner, page: QueuePage):
    """Keep the redacted projection in the gateway's existing SQLite store for page continuation."""
    payload = page.model_dump_json()
    identity = kernel.canonical_digest(page.model_dump(mode="json"))
    connection = history_db.connect()
    try:
        with connection:
            connection.execute("DELETE FROM integration_queue_reads WHERE expires_at <= ?", (time.time(),))
            connection.execute(
                "INSERT INTO integration_queue_reads(integrator_id, run_id, read_id, payload, expires_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(integrator_id, run_id, read_id) "
                "DO UPDATE SET expires_at=excluded.expires_at",
                (owner, page.run_id, identity, payload, time.time() + READ_RETENTION_SECONDS),
            )
    finally:
        connection.close()
    return identity


def restore(history_db, *, owner, run_id, read_id) -> QueuePage:
    """Resolve only this integrator's unexpired read; authorization is checked again by the caller."""
    connection = history_db.connect()
    try:
        row = connection.execute(
            "SELECT payload FROM integration_queue_reads "
            "WHERE integrator_id=? AND run_id=? AND read_id=? AND expires_at>?",
            (owner, run_id, read_id, time.time()),
        ).fetchone()
    finally:
        connection.close()
    if row is None:
        raise DastContractError(
            ContractErrorCode.QUEUE_CONFLICT, "queue read expired; start a fresh read", retryable=True,
        )
    return QueuePage.model_validate_json(row[0])


def slice_page(page: QueuePage, query: QueueQuery, *, read_id="") -> QueuePage:
    end = query.offset + query.limit
    more = end < len(page.items)
    return page.model_copy(update={
        "items": page.items[query.offset:end],
        "next_offset": end if more else None,
        "next_page": QueueContinuation(
            href=f"runs/{page.run_id}/queue",
            parameters={"read_id": read_id, "offset": end, "limit": query.limit},
        ) if more else None,
    })
