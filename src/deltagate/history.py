"""Atomic, queryable local regression result archive."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from typing import Iterator

from .engine import Report
from .models import Snapshot


class History:
    def __init__(self, path: str | Path):
        self.path = str(path)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=30)
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL, account_id TEXT NOT NULL, document TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runs (
                    id INTEGER PRIMARY KEY, created_at TEXT NOT NULL,
                    before_id INTEGER NOT NULL REFERENCES snapshots(id),
                    after_id INTEGER NOT NULL REFERENCES snapshots(id),
                    status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL REFERENCES runs(id),
                    fingerprint TEXT NOT NULL, source TEXT NOT NULL,
                    target TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_fingerprint ON findings(fingerprint);
            """)
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def fingerprint(source: str, target: str, action: str, resource: str,
                    steps: list[dict[str, str]]) -> str:
        # The same principals can be connected by distinct mechanisms;
        # include operation and direction to identify the exact escalation path.
        path = [[step.get("operation"), step.get("from"), step.get("to")] for step in steps]
        content = json.dumps([source, target, action, resource, path], separators=(",", ":"))
        return sha256(content.encode()).hexdigest()[:24]

    @staticmethod
    def _snapshot(db: sqlite3.Connection, snapshot: Snapshot) -> int:
        document = json.dumps(snapshot.to_dict(), sort_keys=True)
        digest = sha256(document.encode()).hexdigest()
        db.execute("INSERT OR IGNORE INTO snapshots(sha256, created_at, account_id, document) VALUES (?,?,?,?)",
                   (digest, datetime.now(timezone.utc).isoformat(), snapshot.account_id, document))
        row = db.execute("SELECT id FROM snapshots WHERE sha256=?", (digest,)).fetchone()
        assert row is not None
        return row[0]

    def save(self, before: Snapshot, after: Snapshot, report: Report) -> int:
        from dataclasses import asdict
        with self.connect() as db:
            b = self._snapshot(db, before)
            a = self._snapshot(db, after)
            run = db.execute("INSERT INTO runs(created_at,before_id,after_id,status) VALUES (?,?,?,?)",
                             (datetime.now(timezone.utc).isoformat(), b, a, report.status))
            assert run.lastrowid is not None
            for item in report.findings:
                fp = self.fingerprint(item.source, item.target, item.action, item.resource, item.steps)
                db.execute("INSERT INTO findings(run_id,fingerprint,source,target,action,resource,detail) VALUES(?,?,?,?,?,?,?)",
                    (run.lastrowid, fp, item.source, item.target, item.action, item.resource,
                     json.dumps(asdict(item), sort_keys=True)))
            return run.lastrowid

    def first_seen(self, fingerprint: str) -> dict[str, str] | None:
        with self.connect() as db:
            row = db.execute("""SELECT r.id, r.created_at, f.source, f.target, f.action
                FROM findings f JOIN runs r ON r.id=f.run_id
                WHERE f.fingerprint=? ORDER BY r.created_at, r.id LIMIT 1""", (fingerprint,)).fetchone()
        return dict(zip(("run_id", "created_at", "source", "target", "action"), row)) if row else None
