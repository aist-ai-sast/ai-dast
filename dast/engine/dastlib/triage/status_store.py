"""Persistence for the triage board's status vocabulary and migration markers."""

from __future__ import annotations

from dastlib import kernel as kernel_mod
from dastlib.domain.triage_models import SeedStatus, StatusKind

SEED_STATUSES = [
    (SeedStatus.NOT_REVIEWED, "Not reviewed", "#64748b", 0, 1, StatusKind.PLAIN),
    (SeedStatus.DUPLICATE, "Duplicate", "#8a94a6", 1, 0, StatusKind.DUPLICATE),
    (SeedStatus.FALSE_POSITIVE, "False positive", "#5b6b7f", 2, 0, StatusKind.PLAIN),
    (SeedStatus.RISK_ACCEPTED, "Risk accepted", "#c79100", 3, 0, StatusKind.PLAIN),
    (SeedStatus.ACTION_ITEM, "Action item created", "#1f9d55", 4, 0, StatusKind.JIRA),
]

DISPOSITION_CARRY = "carry-dispositions-to-sidecar-uids"


def migration_completed(connection, name):
    """Return whether a named board migration is complete."""
    return bool(connection.execute("SELECT 1 FROM triage_migrations WHERE name=?", (name,)).fetchone())


def record_migration_completed(connection, name):
    """Mark a named board migration complete without committing its transaction."""
    connection.execute(
        "INSERT OR REPLACE INTO triage_migrations (name, completed_at) VALUES (?,?)",
        (name, kernel_mod.now_utc_z()),
    )


def reopen_migration(connection, name):
    """Mark a named board migration as owed without committing its transaction."""
    connection.execute("DELETE FROM triage_migrations WHERE name=?", (name,))


def status_exists(connection, key):
    return bool(connection.execute("SELECT 1 FROM triage_statuses WHERE key=?", (key,)).fetchone())


def next_status_order(connection):
    """Return an order after every status currently on the board."""
    return connection.execute("SELECT COALESCE(MAX(ord),0)+1 FROM triage_statuses").fetchone()[0]


def add_status(connection, *, key, label, color, order_index, is_open, kind, replace=True):
    """Write one status without committing; refuse duplicates when ``replace`` is false."""
    row = (key, label, color, order_index, int(is_open), kind)
    if replace:
        connection.execute(
            "INSERT OR REPLACE INTO triage_statuses (key, label, color, ord, open, kind) VALUES (?,?,?,?,?,?)",
            row,
        )
    else:
        connection.execute(
            "INSERT INTO triage_statuses (key, label, color, ord, open, kind) VALUES (?,?,?,?,?,?)",
            row,
        )


def triage_seed(connection):
    """Populate the default vocabulary only when the status table is empty."""
    if not connection.execute("SELECT COUNT(*) FROM triage_statuses").fetchone()[0]:
        for key, label, color, order_index, is_open, kind in SEED_STATUSES:
            add_status(
                connection,
                key=key,
                label=label,
                color=color,
                order_index=order_index,
                is_open=is_open,
                kind=kind,
            )
        connection.commit()
