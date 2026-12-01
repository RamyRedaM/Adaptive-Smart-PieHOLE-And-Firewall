# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""SQLite persistence for Smart PieHOLE."""
import os
import queue
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks(
    domain TEXT PRIMARY KEY, source TEXT, score REAL, reason TEXT, added_at INTEGER);
CREATE TABLE IF NOT EXISTS allows(domain TEXT PRIMARY KEY, added_at INTEGER, note TEXT);
CREATE TABLE IF NOT EXISTS suspects(
    domain TEXT PRIMARY KEY, score REAL, reason TEXT,
    first_seen INTEGER, last_seen INTEGER, hits INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS queries(
    ts INTEGER, client TEXT, domain TEXT, qtype TEXT, status TEXT, reason TEXT, ms REAL,
    upstream TEXT DEFAULT '', cached INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_q_ts ON queries(ts);
CREATE INDEX IF NOT EXISTS idx_q_client ON queries(client, ts);
CREATE TABLE IF NOT EXISTS feedback(domain TEXT PRIMARY KEY, label INTEGER, ts INTEGER);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS groups(
    id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT DEFAULT '',
    enabled INTEGER DEFAULT 1, use_gravity INTEGER DEFAULT 1, use_learned INTEGER DEFAULT 1,
    created INTEGER DEFAULT (strftime('%s','now')));
CREATE TABLE IF NOT EXISTS clients(
    id INTEGER PRIMARY KEY, ident TEXT UNIQUE NOT NULL, name TEXT DEFAULT '', comment TEXT DEFAULT '',
    blocking INTEGER DEFAULT 1, paused_until INTEGER DEFAULT 0,
    created INTEGER DEFAULT (strftime('%s','now')));
CREATE TABLE IF NOT EXISTS client_groups(client_id INTEGER, group_id INTEGER, PRIMARY KEY(client_id, group_id));
CREATE TABLE IF NOT EXISTS rules(
    id INTEGER PRIMARY KEY, domain TEXT NOT NULL, action TEXT NOT NULL, kind TEXT NOT NULL,
    client_id INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1, comment TEXT DEFAULT '',
    created INTEGER DEFAULT (strftime('%s','now')), UNIQUE(domain, action, kind, client_id));
CREATE TABLE IF NOT EXISTS rule_groups(rule_id INTEGER, group_id INTEGER, PRIMARY KEY(rule_id, group_id));
CREATE TABLE IF NOT EXISTS adlists(
    id INTEGER PRIMARY KEY, url TEXT UNIQUE NOT NULL, enabled INTEGER DEFAULT 1, comment TEXT DEFAULT '',
    count INTEGER DEFAULT 0, status TEXT DEFAULT 'pending', updated INTEGER DEFAULT 0,
    created INTEGER DEFAULT (strftime('%s','now')));
CREATE TABLE IF NOT EXISTS adlist_groups(adlist_id INTEGER, group_id INTEGER, PRIMARY KEY(adlist_id, group_id));
CREATE TABLE IF NOT EXISTS controls(
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, target_type TEXT NOT NULL DEFAULT 'all',
    target_id INTEGER DEFAULT 0, services TEXT DEFAULT '[]', block_all INTEGER DEFAULT 0,
    scheduled INTEGER DEFAULT 0, days TEXT DEFAULT '0123456', start TEXT DEFAULT '00:00',
    end TEXT DEFAULT '23:59', enabled INTEGER DEFAULT 1,
    created INTEGER DEFAULT (strftime('%s','now')));
CREATE TABLE IF NOT EXISTS devices(
    ip TEXT PRIMARY KEY, mac TEXT DEFAULT '', hostname TEXT DEFAULT '',
    first_seen INTEGER, last_seen INTEGER, queries INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS local_dns(
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL,
    UNIQUE(name, type, value));
CREATE TABLE IF NOT EXISTS audit(ts INTEGER, user TEXT, ip TEXT, action TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE TABLE IF NOT EXISTS mac_blocks(
    id INTEGER PRIMARY KEY, mac TEXT UNIQUE NOT NULL, name TEXT DEFAULT '', comment TEXT DEFAULT '',
    enabled INTEGER DEFAULT 1, scheduled INTEGER DEFAULT 0, days TEXT DEFAULT '0123456',
    start TEXT DEFAULT '22:00', end TEXT DEFAULT '06:00',
    created INTEGER DEFAULT (strftime('%s','now')));
CREATE TABLE IF NOT EXISTS app_rules(
    client_id INTEGER NOT NULL, app TEXT NOT NULL, mode TEXT NOT NULL, PRIMARY KEY(client_id, app));
CREATE TABLE IF NOT EXISTS curfews(
    client_id INTEGER PRIMARY KEY, start TEXT DEFAULT '22:00', end TEXT DEFAULT '06:00',
    days TEXT DEFAULT '0123456', enabled INTEGER DEFAULT 1);
INSERT OR IGNORE INTO groups(id, name, description) VALUES (0, 'Default', 'Every device not assigned to another group');
INSERT OR IGNORE INTO curfews(client_id) VALUES (0);
"""


class Database:
    def __init__(self, data_dir):
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "piehole.db")
        self.conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self._migrate_queries()
        self.conn.executescript(SCHEMA)
        self.lock = threading.RLock()
        self._q = queue.Queue(maxsize=200000)
        self._stop = threading.Event()
        threading.Thread(target=self._write_loop, name="db-writer", daemon=True).start()

    def _migrate_queries(self):
        cols = [r[1] for r in self.conn.execute("PRAGMA table_info(queries)")]
        if cols and "upstream" not in cols:
            self.conn.execute("ALTER TABLE queries ADD COLUMN upstream TEXT DEFAULT ''")
            self.conn.execute("ALTER TABLE queries ADD COLUMN cached INTEGER DEFAULT 0")
            self.conn.commit()

    # ---------- generic ----------
    def execute(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    def rows(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        r = self.rows(sql, args)
        return r[0] if r else None

    def scalar(self, sql, args=()):
        with self.lock:
            r = self.conn.execute(sql, args).fetchone()
        return r[0] if r else None

    # ---------- query log ----------
    privacy = 0  # 0 everything, 1 hide domains, 2 hide domains + clients, 3 anonymous (no log)

    def log_query(self, client, domain, qtype, status, reason, ms, upstream="", cached=0):
        if self.privacy >= 3:
            return
        if self.privacy >= 1:
            domain, reason = "hidden", ""
        if self.privacy >= 2:
            client = "0.0.0.0"
        try:
            self._q.put_nowait((int(time.time()), client, domain, qtype, status, reason or "",
                                round(ms, 2), upstream, int(cached)))
        except queue.Full:
            pass

    def _write_loop(self):
        while not self._stop.wait(1.0):
            self.flush()

    def flush(self):
        rows = []
        while True:
            try:
                rows.append(self._q.get_nowait())
            except queue.Empty:
                break
        if rows:
            with self.lock:
                self.conn.executemany("INSERT INTO queries VALUES (?,?,?,?,?,?,?,?,?)", rows)
                self.conn.commit()

    def prune(self, days):
        self.execute("DELETE FROM queries WHERE ts < ?", (int(time.time()) - days * 86400,))
        self.execute("DELETE FROM audit WHERE ts < ?", (int(time.time()) - 90 * 86400,))

    # ---------- learned blocks / suspects / feedback ----------
    def add_block(self, domain, source, score, reason):
        self.execute("INSERT OR REPLACE INTO blocks VALUES (?,?,?,?,?)",
                     (domain, source, score, reason, int(time.time())))
        self.execute("DELETE FROM suspects WHERE domain=?", (domain,))

    def remove_block(self, domain):
        self.execute("DELETE FROM blocks WHERE domain=?", (domain,))

    def blocks(self):
        return self.rows("SELECT * FROM blocks ORDER BY added_at DESC")

    def upsert_suspect(self, domain, score, reason):
        now = int(time.time())
        self.execute("INSERT INTO suspects VALUES (?,?,?,?,?,1) ON CONFLICT(domain) DO UPDATE SET "
                     "hits=hits+1, last_seen=excluded.last_seen, score=excluded.score, reason=excluded.reason",
                     (domain, score, reason, now, now))

    def remove_suspect(self, domain):
        self.execute("DELETE FROM suspects WHERE domain=?", (domain,))

    def suspects(self, limit=1000):
        return self.rows("SELECT * FROM suspects ORDER BY score DESC, hits DESC LIMIT ?", (limit,))

    def add_feedback(self, domain, label):
        self.execute("INSERT OR REPLACE INTO feedback VALUES (?,?,?)", (domain, int(label), int(time.time())))

    def feedback(self):
        return [(r["domain"], r["label"]) for r in self.rows("SELECT domain,label FROM feedback")]

    # ---------- meta ----------
    def set_meta(self, key, value):
        self.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, str(value)))

    def get_meta(self, key, default=None):
        v = self.scalar("SELECT value FROM meta WHERE key=?", (key,))
        return default if v is None else v

    # ---------- devices ----------
    def upsert_devices(self, items):
        """items: list of (ip, mac, first, last, count_delta)"""
        with self.lock:
            self.conn.executemany(
                "INSERT INTO devices(ip,mac,first_seen,last_seen,queries) VALUES (?,?,?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen, queries=queries+excluded.queries, "
                "mac=CASE WHEN excluded.mac!='' THEN excluded.mac ELSE mac END", items)
            self.conn.commit()

    # ---------- audit ----------
    def audit(self, user, ip, action, detail=""):
        self.execute("INSERT INTO audit VALUES (?,?,?,?,?)", (int(time.time()), user, ip, action, str(detail)[:500]))

    def close(self):
        self._stop.set()
        self.flush()
        with self.lock:
            self.conn.close()
