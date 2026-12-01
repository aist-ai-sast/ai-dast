"""Database projections used while supervising and recovering gateway runs."""

from dastlib.integration_contract import IN_FLIGHT_STATES
from dastlib.store import history_store as history_store_mod


def update_status(history_db, run_id, status, *, now):
    connection = history_db.connect()
    try:
        history_store_mod.update_integration_run(connection, run_id, status=status, now=now)
        connection.commit()
    finally:
        connection.close()


def in_flight_rows(history_db):
    """Every run the table still holds in flight: `(run_id, integrator_public_id, target, status)`."""
    connection = history_db.connect()
    try:
        return connection.execute(
            "SELECT run_id, integrator_public_id, target, status FROM integration_runs "
            f"WHERE status IN ({','.join('?' * len(IN_FLIGHT_STATES))})",  # noqa: S608
            tuple(state.value for state in IN_FLIGHT_STATES),
        ).fetchall()
    finally:
        connection.close()
