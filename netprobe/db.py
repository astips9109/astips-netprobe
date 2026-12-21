# Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved.
# Proprietary and confidential. Unauthorized copying, distribution or use is prohibited.
"""SQLite store: results, monitors, alert rules, alerts, agents, settings."""
import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, kind TEXT NOT NULL, subtype TEXT,
    target TEXT, status TEXT NOT NULL, summary TEXT, data TEXT, duration REAL);
CREATE INDEX IF NOT EXISTS idx_results_ts ON results(ts);
CREATE INDEX IF NOT EXISTS idx_results_kind ON results(kind);
CREATE TABLE IF NOT EXISTS monitors (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, endpoint TEXT NOT NULL,
    payload TEXT NOT NULL, interval_s INTEGER NOT NULL, agent_id INTEGER, enabled INTEGER DEFAULT 1,
    created REAL, last_run REAL, last_status TEXT, last_result_id INTEGER, kind TEXT,
    subtype TEXT, target TEXT);
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, kind TEXT, subtype TEXT,
    monitor_id INTEGER, condition TEXT NOT NULL, metric TEXT, op TEXT, threshold REAL,
    severity TEXT DEFAULT 'warning', webhook TEXT, enabled INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id INTEGER, key TEXT, monitor_id INTEGER,
    agent TEXT, kind TEXT, subtype TEXT, target TEXT, state TEXT, severity TEXT, message TEXT,
    value TEXT, first_ts REAL, last_ts REAL, cleared_ts REAL, count INTEGER DEFAULT 1,
    result_id INTEGER);
CREATE INDEX IF NOT EXISTS idx_alerts_state ON alerts(state);
CREATE TABLE IF NOT EXISTS agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, url TEXT NOT NULL, token TEXT,
    verify_tls INTEGER DEFAULT 1, created REAL, last_seen REAL, last_info TEXT);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
"""

DEFAULT_RULES = [
    ("Test failed", None, None, "status_fail", None, None, None, "critical"),
    ("Route changed", "trace", None, "path_change", None, None, None, "warning"),
    ("UDP loss above 1%", "perf", None, "metric", "loss_pct", ">", 1, "warning"),
    ("Voice quality (MOS) below 3.6", "qos", None, "metric", "min_mos", "<", 3.6, "warning"),
    ("HTTP response slower than 2 s", "service", "http", "metric", "max_total_ms", ">", 2000, "warning"),
    ("Certificate expires within 30 days", "service", "http", "metric", "min_cert_days", "<", 30, "warning"),
]


class DB:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.path = path
        self.lock = threading.Lock()
        with self._conn() as c:
            new = c.execute("SELECT name FROM sqlite_master WHERE name='rules'").fetchone() is None
            c.executescript(SCHEMA)
            cols = {r[1] for r in c.execute("PRAGMA table_info(results)")}
            for col, typ in (("agent", "TEXT"), ("monitor_id", "INTEGER")):
                if col not in cols:
                    c.execute("ALTER TABLE results ADD COLUMN %s %s" % (col, typ))
            c.execute("CREATE INDEX IF NOT EXISTS idx_results_mon ON results(monitor_id)")
            if new:
                c.executemany("INSERT INTO rules(name,kind,subtype,condition,metric,op,threshold,severity)"
                              " VALUES (?,?,?,?,?,?,?,?)", DEFAULT_RULES)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=15)
        c.row_factory = sqlite3.Row
        return c

    # ---- generic helpers
    def q(self, sql, args=()):
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql, args)]

    def x(self, sql, args=()):
        with self.lock, self._conn() as c:
            return c.execute(sql, args).lastrowid

    # ---- results
    def save(self, kind, subtype, target, status, summary, data, duration, agent=None,
             monitor_id=None):
        return self.x(
            "INSERT INTO results(ts,kind,subtype,target,status,summary,data,duration,agent,monitor_id)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (time.time(), kind, subtype, target, status, json.dumps(summary, default=str),
             json.dumps(data, default=str), duration, agent, monitor_id))

    @staticmethod
    def _row(r, full=False):
        d = {k: r[k] for k in ("id", "ts", "kind", "subtype", "target", "status", "duration",
                               "agent", "monitor_id")}
        d["summary"] = json.loads(r["summary"] or "{}")
        if full:
            d["data"] = json.loads(r["data"] or "{}")
        return d

    def list(self, kind=None, since=None, until=None, limit=500, full=False, monitor_id=None,
             subtype=None, target=None, agent=None, before_id=None):
        q, args = "SELECT * FROM results WHERE 1=1", []
        for col, val in (("kind", kind), ("monitor_id", monitor_id), ("subtype", subtype),
                         ("target", target)):
            if val not in (None, ""):
                q += " AND %s=?" % col
                args.append(val)
        if agent is not None:
            q += " AND IFNULL(agent,'')=?"
            args.append(agent)
        if since:
            q += " AND ts>=?"
            args.append(float(since))
        if until:
            q += " AND ts<=?"
            args.append(float(until))
        if before_id:
            q += " AND id<?"
            args.append(int(before_id))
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
        self.vacuum()

    def purge(self, older_than_ts):
        with self.lock, self._conn() as c:
            n = c.execute("DELETE FROM results WHERE ts<?", (older_than_ts,)).rowcount
            c.execute("DELETE FROM alerts WHERE state='cleared' AND cleared_ts<?", (older_than_ts,))
        if n:
            self.vacuum()
        return n

    def vacuum(self):
        """Reclaim pages so deleted results (and anything in them) don't linger in the file."""
        c = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        try:
            c.execute("VACUUM")
        finally:
            c.close()

    # ---- settings
    def setting(self, key, default=None):
        r = self.q("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(r[0]["value"]) if r else default

    def set_setting(self, key, value):
        self.x("INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
               (key, json.dumps(value)))
