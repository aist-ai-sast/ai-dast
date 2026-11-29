"""Database projections used while supervising and recovering gateway runs."""

from dastlib.store import history_store as history_store_mod


def update_status(history_db, run_id, status, *, now):
    connection = history_db.connect()
    try:
        history_store_mod.update_integration_run(connection, run_id, status=status, now=now)
        connection.commit()
    finally:
        connection.close()


def running_rows(history_db):
    connection = history_db.connect()
    try:
        return connection.execute(
            "SELECT run_id, integrator_public_id, target FROM integration_runs WHERE status='running'"
        ).fetchall()
    finally:
        connection.close()
