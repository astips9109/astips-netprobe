"""SQLite result store for NetProbe."""
import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    kind      TEXT NOT NULL,
    subtype   TEXT,
    target    TEXT,
    status    TEXT NOT NULL,
    summary   TEXT,
    data      TEXT,
    duration  REAL
);
CREATE INDEX IF NOT EXISTS idx_results_ts ON results(ts);
CREATE INDEX IF NOT EXISTS idx_results_kind ON results(kind);
"""


class DB:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.lock = threading.Lock()
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        return c

    def save(self, kind, subtype, target, status, summary, data, duration):
        with self.lock, self._conn() as c:
            cur = c.execute(
                "INSERT INTO results(ts,kind,subtype,target,status,summary,data,duration)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (time.time(), kind, subtype, target, status,
                 json.dumps(summary, default=str), json.dumps(data, default=str), duration))
            return cur.lastrowid

    @staticmethod
    def _row(r, full=False):
        d = {k: r[k] for k in ("id", "ts", "kind", "subtype", "target", "status", "duration")}
        d["summary"] = json.loads(r["summary"] or "{}")
        if full:
            d["data"] = json.loads(r["data"] or "{}")
        return d

    def list(self, kind=None, since=None, until=None, limit=500, full=False):
        q, args = "SELECT * FROM results WHERE 1=1", []
        if kind:
            q += " AND kind=?"
            args.append(kind)
        if since:
            q += " AND ts>=?"
            args.append(float(since))
        if until:
            q += " AND ts<=?"
            args.append(float(until))
        q += " ORDER BY ts DESC LIMIT ?"
        args.append(int(limit))
        with self._conn() as c:
            return [self._row(r, full) for r in c.execute(q, args)]

    def get(self, rid):
        with self._conn() as c:
            r = c.execute("SELECT * FROM results WHERE id=?", (rid,)).fetchone()
            return self._row(r, True) if r else None

    def delete(self, rid=None):
        with self.lock, self._conn() as c:
            if rid is None:
                c.execute("DELETE FROM results")
            else:
                c.execute("DELETE FROM results WHERE id=?", (rid,))
        # reclaim pages so deleted results don't linger in the file
        c = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            c.execute("VACUUM")
        finally:
            c.close()
