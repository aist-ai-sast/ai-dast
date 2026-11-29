"""The two guards on the history store's `integration_runs` writers.

Both writers take their columns as `**kwargs`, so an unlisted name is not a caller error the language catches —
the catch-all collects it — and the guard is the only thing between a typo and a row written without the value
its caller supplied.

The two writers differ in what else the guard holds, and only one of them interpolates anything the caller
chose. `insert_integration_run` builds its column list from `INSERTABLE_RUN_COLUMNS`, filtered by the keys it
was given, so a caller's name never reaches the statement text. `update_integration_run` interpolates the
caller's key into the assignment list, which is why that one is also the injection bound the module's own
comment names.
"""

import sqlite3

import pytest
from dastlib.store import history_store as history_store_mod


def _integration_runs_table():
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE integration_runs ("
        "run_id TEXT PRIMARY KEY, integrator_public_id TEXT, target TEXT, tier TEXT, depth TEXT, "
        "status TEXT, created_at TEXT, updated_at TEXT, selection_json TEXT)"
    )
    return conn


def test_an_insert_naming_a_column_the_table_does_not_have_is_refused():
    """A caller's typo has to be refused rather than dropped on the floor.

    `intergrator_public_id=` is collected by the `**columns` catch-all, and without the guard the filtered column
    list simply omits it, so the write goes ahead without the value its caller supplied. What happens next depends
    on the column: `integrator_public_id` is `NOT NULL` in `sql/schema.sql`, so the real table answers with an
    integrity error naming a constraint rather than the mistake, and a nullable one would take a default silently.
    The guard turns both into a `ValueError` naming the key. This test's table declares the column nullable, which
    is why the assertion is on the refusal and on no row existing.
    """
    conn = _integration_runs_table()

    with pytest.raises(ValueError, match="intergrator_public_id"):
        history_store_mod.insert_integration_run(
            conn, "run-1", intergrator_public_id="pub-1", target="a-target", status="accepted"
        )

    assert conn.execute("SELECT COUNT(*) FROM integration_runs").fetchone()[0] == 0


def test_an_update_naming_a_column_outside_the_updatable_set_is_refused():
    """Same guard on the update path, and here the set is narrower than the table.

    `UPDATABLE_RUN_COLUMNS` is what a state transition may set beside `status` and `updated_at` — a column that
    exists but is not in it, such as `target`, is refused rather than written, because a run's identity is not
    something a transition revises.
    """
    conn = _integration_runs_table()
    history_store_mod.insert_integration_run(
        conn, "run-1", integrator_public_id="pub-1", target="a-target", status="accepted"
    )

    with pytest.raises(ValueError, match="target"):
        history_store_mod.update_integration_run(
            conn, "run-1", status="running", now="2026-08-04T00:00:00Z", target="another-target"
        )

    assert conn.execute("SELECT target,status FROM integration_runs").fetchall() == [("a-target", "accepted")]
