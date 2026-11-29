"""Expire Responder database rows; file retention belongs to tmpfiles and logrotate."""

import argparse
import sqlite3
import time
from pathlib import Path


def expire(responder, days):
    if days < 1:
        raise ValueError("retention days must be positive")
    cutoff = time.time() - days * 86400
    database = Path(responder) / "Responder.db"
    if database.exists():
        with sqlite3.connect(database.as_uri() + "?mode=rw", uri=True) as db:
            db.execute("PRAGMA secure_delete=ON")
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for table in ("responder", "Poisoned", "DHCP"):
                if table in tables:
                    db.execute(f'DELETE FROM "{table}" WHERE timestamp < datetime(?, \'unixepoch\')',
                               (cutoff,))
            db.commit()
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--responder", required=True)
    parser.add_argument("--days", required=True, type=int)
    args = parser.parse_args()
    expire(args.responder, args.days)
