"""Create the database schema and apply immutable migrations."""

import glob
import hashlib
import os


class MigrationDriftError(RuntimeError):
    pass


def _checksum(sql):
    return hashlib.sha256(sql.encode()).hexdigest()


def _is_verified_duplicate_column(conn, statement, error):
    message = str(error).lower()
    if "duplicate column name" not in message:
        return False
    words = statement.replace("\n", " ").split()
    try:
        table = words[2]
        column = words[5]
    except (IndexError, ValueError):
        return False
    columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}  # noqa: S608
    return column in columns


def _is_recorded(conn, name, checksum):
    existing = conn.execute("SELECT checksum FROM schema_migrations WHERE name=?", (name,)).fetchone()
    if existing and existing[0] != checksum:
        raise MigrationDriftError(f"migration checksum changed: {name}")
    return existing is not None


def _apply_migration(conn, path):
    name = os.path.basename(path)
    with open(path, encoding="utf-8") as handle:
        sql = handle.read()
    checksum = _checksum(sql)
    if _is_recorded(conn, name, checksum):
        return
    statements = [statement.strip() for statement in sql.split(";") if statement.strip()]
    conn.execute("BEGIN IMMEDIATE")
    try:
        if _is_recorded(conn, name, checksum):
            # Another process applied it while this one waited for the write lock.
            conn.rollback()
            return
        for statement in statements:
            try:
                conn.execute(statement)
            except Exception as exc:
                if not _is_verified_duplicate_column(conn, statement, exc):
                    raise
        conn.execute(
            "INSERT INTO schema_migrations(name, checksum, applied_at) VALUES (?, ?, CURRENT_TIMESTAMP)",
            (name, checksum),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def schema_path(project_root):
    return os.path.join(project_root, "sql", "schema.sql")


def migration_paths(project_root):
    return sorted(glob.glob(os.path.join(project_root, "sql", "migrations", "*.sql")))


def load_schema_sql(project_root):
    with open(schema_path(project_root), encoding="utf-8") as fh:
        return fh.read()


def apply_schema(conn, *, project_root):
    conn.executescript(load_schema_sql(project_root))
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "name TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at TEXT NOT NULL)"
    )
    conn.commit()
    for path in migration_paths(project_root):
        _apply_migration(conn, path)
