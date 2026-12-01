"""Host-owned grants; the shared conversation contains only their display projection."""

import os
import stat
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from dastlib import kernel
from dastlib.domain.onboarding_models import TaskAccess

#: The SQLite journal mode a cross-database grant needs, as the pragma sets it and reports it back.
_ROLLBACK_JOURNAL = "delete"


def task_storage_key(task) -> str:
    """A task's storage namespace includes its owner and never contains caller-selected paths."""
    return kernel.canonical_digest((task.owner, task.id)).removeprefix("sha256:")


class AccessRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access: TaskAccess = Field(default_factory=TaskAccess)
    imported: dict[str, tuple[str, ...]] = Field(default_factory=dict)
    retired: set[str] = Field(default_factory=set)


class HostAccess:
    """Join host grants to the conversation transaction using SQLite's attached rollback journal.

    The database and its parent must be host-owned and absent from gateway mounts. Shared
    documents, receipt projections and command history never authorize access to host secrets.
    """

    def __init__(self, database: Path):
        self.database = database
        database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory = database.parent.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid() or directory.st_mode & 0o077:
            raise ValueError("host access directory must be owned by the runner with mode 0700")
        descriptor = os.open(database, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                raise ValueError("host access database must be a private runner-owned regular file")
        finally:
            os.close(descriptor)

    def attach(self, connection):
        connection.execute("ATTACH DATABASE ? AS host_access", (str(self.database),))
        # Cross-database atomic commit requires disk databases with rollback journals, not WAL.
        for schema in ("main", "host_access"):
            mode = connection.execute(f"PRAGMA {schema}.journal_mode={_ROLLBACK_JOURNAL}").fetchone()[0]
            if mode != _ROLLBACK_JOURNAL:
                raise ValueError("onboarding grants require SQLite rollback journals")
        connection.execute(
            "CREATE TABLE IF NOT EXISTS host_access.tasks ("
            "owner TEXT NOT NULL, task_id TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(owner, task_id))"
        )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS host_access.commands ("
            "owner TEXT NOT NULL, request_id TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(owner, request_id))"
        )

    @staticmethod
    def _read(connection, task):
        row = connection.execute(
            "SELECT document FROM host_access.tasks WHERE owner=? AND task_id=?", (task.owner, task.id)
        ).fetchone()
        return AccessRecord.model_validate_json(row[0]) if row else AccessRecord()

    @staticmethod
    def _write(connection, task, record):
        connection.execute(
            "INSERT INTO host_access.tasks VALUES (?, ?, ?) "
            "ON CONFLICT(owner, task_id) DO UPDATE SET document=excluded.document",
            (task.owner, task.id, record.model_dump_json()),
        )
        task.access = record.access

    def resolve(self, connection, task):
        record = self._read(connection, task)
        replaced = connection.execute(
            "SELECT json_extract(document, '$.replaces') FROM main.onboarding_resources "
            "WHERE owner=? AND task_id=?", (task.owner, task.id),
        ).fetchall()
        retired = {f"resource:{row[0]}" for row in replaced if row[0]} - record.retired
        if retired:
            removed = {ref for source in retired for ref in record.imported.get(source, ())}
            record.access = record.access.model_copy(update={
                "credential_refs": tuple(ref for ref in record.access.credential_refs if ref not in removed),
            })
            record.retired.update(retired)
            self._write(connection, task, record)
        return record.access

    @staticmethod
    def repeated(connection, owner, request_id, body):
        if not request_id:
            raise ValueError("a request id is required")
        row = connection.execute(
            "SELECT digest FROM host_access.commands WHERE owner=? AND request_id=?", (owner, request_id)
        ).fetchone()
        if row and row[0] != kernel.canonical_digest(body):
            raise ValueError("host request id was already used with different content")
        return row is not None

    def replace(self, connection, task, request_id, body, access):
        record = self._read(connection, task)
        record.access = access
        self._write(connection, task, record)
        connection.execute(
            "INSERT INTO host_access.commands VALUES (?, ?, ?)",
            (task.owner, request_id, kernel.canonical_digest(body)),
        )

    def imported(self, connection, task, source, references):
        """Record a host import once; replaying its receipt cannot undo a later revocation."""
        record = self._read(connection, task)
        if source in record.retired:
            raise ValueError("credential input was replaced")
        if source in record.imported:
            if record.imported[source] != tuple(references):
                raise ValueError("credential import changed its references")
            return
        record.imported[source] = tuple(references)
        record.access = record.access.model_copy(update={
            "credential_refs": tuple(dict.fromkeys((*record.access.credential_refs, *references))),
        })
        self._write(connection, task, record)
