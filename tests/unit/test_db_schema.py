import sqlite3
from pathlib import Path

import pytest
from dastlib.store import (
    db_schema as db_schema_mod,
    indexing as indexing_mod,
)

ENGINE_ROOT = str(Path(__file__).resolve().parents[2])


def test_db_applies_external_schema_migrations_to_legacy_database(isolated_dast):
    with sqlite3.connect(isolated_dast.db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE runs (
              run_id TEXT PRIMARY KEY, run_date TEXT, stand TEXT, run_type TEXT, type_basis TEXT,
              connection TEXT, cloud_db_version TEXT,
              src_legacy_api TEXT, src_legacy_core TEXT, src_legacy_ui TEXT,
              prev_run_id TEXT, created_at TEXT
            );
            CREATE TABLE check_results (
              run_id TEXT, target TEXT, item TEXT,
              status TEXT,
              hypothesis TEXT, reasoning TEXT,
              evidence_seqs TEXT,
              evidence_files TEXT,
              audited INTEGER DEFAULT 0,
              PRIMARY KEY (run_id, target, item)
            );
            """
        )

    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    conn.close()

    with sqlite3.connect(isolated_dast.db_path) as conn:
        run_columns = {row[1] for row in conn.execute("PRAGMA table_info(runs)")}
        check_columns = {row[1] for row in conn.execute("PRAGMA table_info(check_results)")}
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    assert "target" in run_columns
    assert "check_id" in check_columns
    # The normalized per-repo table is created even on a legacy DB.
    assert "run_source_heads" in tables


def test_fresh_schema_uses_normalized_source_heads(isolated_dast):
    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    conn.close()

    with sqlite3.connect(isolated_dast.db_path) as conn:
        run_columns = {row[1] for row in conn.execute("PRAGMA table_info(runs)")}
        integration_columns = {row[1]: row for row in conn.execute("PRAGMA table_info(integration_runs)")}
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    assert "run_source_heads" in tables
    # A fresh DB carries no org-specific fixed source columns.
    assert not any(column.startswith("src_") for column in run_columns)
    assert integration_columns["contract_version"][4] == "'2.0'"
    assert "trigger_resolution_json" in integration_columns


def test_interrupted_migration_rolls_back_and_can_be_retried(isolated_dast, monkeypatch, tmp_path):
    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    migration = tmp_path / "004_interrupted.sql"
    migration.write_text(
        "CREATE TABLE should_roll_back (id INTEGER PRIMARY KEY);\n"
        "INSERT INTO table_that_does_not_exist(id) VALUES (1);\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(db_schema_mod, "migration_paths", lambda _ctx: [str(migration)])

    with pytest.raises(sqlite3.OperationalError):
        db_schema_mod.apply_schema(conn, project_root=runtime.layout.project_root)

    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    recorded = conn.execute("SELECT name FROM schema_migrations WHERE name='004_interrupted.sql'").fetchone()
    assert "should_roll_back" not in tables
    assert recorded is None

    migration.write_text("CREATE TABLE migration_retried (id INTEGER PRIMARY KEY);\n", encoding="utf-8")
    db_schema_mod.apply_schema(conn, project_root=runtime.layout.project_root)
    db_schema_mod.apply_schema(conn, project_root=runtime.layout.project_root)

    retry_table = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='migration_retried'"
    ).fetchone()
    applied_count = conn.execute(
        "SELECT COUNT(*) FROM schema_migrations WHERE name='004_interrupted.sql'"
    ).fetchone()[0]
    conn.close()

    assert retry_table == ("migration_retried",)
    assert applied_count == 1


def test_index_run_records_every_repo_head_for_any_org(isolated_dast):
    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    baseline_meta = {
        "run_id": "2026-07-15_acme_light_acme-web",
        "run_date": "2026-07-15",
        "stand": "acme",
        "run_type": "light",
        "type_basis": "override",
        "connection": "direct",
        "created_at": "2026-07-15T00:00:00",
        "target": "acme-web",
        # Repository names belong to the organization and need no corresponding schema columns.
        "source_heads": {"acme_api": "aaaa1111", "acme_ui": "bbbb2222"},
    }
    indexing_mod._insert_run_row(conn, baseline_meta["run_id"], baseline_meta)
    conn.commit()

    rows = dict(
        conn.execute(
            "SELECT repo, head FROM run_source_heads WHERE run_id=?",
            (baseline_meta["run_id"],),
        ).fetchall()
    )
    conn.close()

    assert rows == {"acme_api": "aaaa1111", "acme_ui": "bbbb2222"}


def test_a_process_that_waited_while_another_applied_the_migrations_opens_the_database(tmp_path):
    """Two services open the shared database at once after an upgrade; neither may fail on the other's work."""
    database = tmp_path / "shared.db"
    other = sqlite3.connect(database)

    class Waiting(sqlite3.Connection):
        overtaken = False

        def execute(self, sql, *args):
            if sql == "BEGIN IMMEDIATE" and not self.overtaken:
                self.overtaken = True
                db_schema_mod.apply_schema(other, project_root=ENGINE_ROOT)
            return super().execute(sql, *args)

    waiting = sqlite3.connect(database, factory=Waiting)
    db_schema_mod.apply_schema(waiting, project_root=ENGINE_ROOT)

    assert waiting.overtaken
    recorded = waiting.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0]
    assert recorded == len(db_schema_mod.migration_paths(ENGINE_ROOT))
