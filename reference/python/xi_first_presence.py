"""Offline qualification of the observed Phi seat observer contract."""
import hashlib
import json
import math
import sqlite3
import time
from pathlib import Path

MAX_MESSAGES = 200
MAX_CARDS = 200
MAX_BYTES = 512 * 1024
MAX_POLLS = 20


def require(condition):
    if not condition:
        raise ValueError("Observer rejected data or policy")


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def integer(value):
    return type(value) is int and 0 <= value < 2**63


def string(value):
    return type(value) is str and len(value) <= 16384


def exact(value, keys):
    return type(value) is dict and set(value) == set(keys.split())


def validate(page, after):
    require(exact(page, "seat messages next_cursor latest_id has_more return_context"))
    require(len(canonical(page).encode()) <= MAX_BYTES)
    require(page["seat"] == "Phi")  # provisional literal, not confirmed by structural report
    n, latest, more = page["next_cursor"], page["latest_id"], page["has_more"]
    require(integer(n) and integer(latest) and after <= n <= latest and type(more) is bool)
    require(more == (n < latest))
    messages = page["messages"]
    require(type(messages) is list and len(messages) <= MAX_MESSAGES)
    prior = after
    for m in messages:
        require(exact(m, "id author body created source reply_to reactions"))
        require(integer(m["id"]) and prior < m["id"] <= n)
        require(all(string(m[k]) for k in ("author", "body", "source")))
        require(type(m["created"]) in (int, float) and math.isfinite(m["created"]))
        require(m["reply_to"] is None or integer(m["reply_to"]))
        # Nonempty reaction item shape has not been observed.
        require(type(m["reactions"]) is list and not m["reactions"])
        prior = m["id"]
    require(n == prior and (not more or n > after))
    ctx = page["return_context"]
    require(exact(ctx, "schema seat source cards unavailable return_path"))
    require(all(string(ctx[k]) for k in ("schema", "seat", "source")))
    require(ctx["seat"] == page["seat"])
    require(type(ctx["unavailable"]) is list and not ctx["unavailable"])
    route = ctx["return_path"]
    require(exact(route, "read update archive http_read http_update note_policy"))
    require(all(string(v) for v in route.values()))
    cards = ctx["cards"]
    require(type(cards) is list and len(cards) <= MAX_CARDS)
    seen = set()
    for c in cards:
        require(exact(c, "schema visibility key kind status owner content next source tags record_id recorded_by recorded_at"))
        require(all(string(v) for k,v in c.items() if k != "tags"))
        require(bool(c["record_id"]) and c["record_id"] not in seen)
        seen.add(c["record_id"])
        require(type(c["tags"]) is list and len(c["tags"]) <= 64 and all(string(t) for t in c["tags"]))
    return n


class SyntheticReader:
    """No credential, socket, routes or POST capability."""
    def __init__(self, pages):
        self.pages = iter(pages)
        self.calls = []

    def get(self, after, limit):
        self.calls.append((after, limit))
        return next(self.pages)


class Observer:
    """Transactional local ledger. This candidate accepts only synthetic readers."""
    def __init__(self, db, reader, pause_file):
        require(type(reader) is SyntheticReader)
        self._initialize(db, reader, pause_file, "SYNTHETIC_UNTRUSTED_EXTERNAL_DATA")

    def _initialize(self, db, reader, pause_file, provenance):
        self.reader = reader
        self.provenance = provenance
        self.pause_file = Path(pause_file)
        self.conn = sqlite3.connect(db)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS cursor_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), cursor INTEGER NOT NULL);
        INSERT OR IGNORE INTO cursor_state VALUES(1,0);
        CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, digest TEXT NOT NULL, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS carry_versions(record_id TEXT NOT NULL, digest TEXT NOT NULL, payload TEXT NOT NULL,
            PRIMARY KEY(record_id,digest));
        CREATE TABLE IF NOT EXISTS observations(seq INTEGER PRIMARY KEY, after_cursor INTEGER NOT NULL,
            next_cursor INTEGER NOT NULL, page_digest TEXT NOT NULL, provenance TEXT NOT NULL,
            carry_context TEXT NOT NULL, message_ids TEXT NOT NULL);
        """)
        self.conn.commit()
        try:
            require(self.conn.execute(
                "SELECT COUNT(*) FROM observations WHERE provenance != ?",
                (self.provenance,)).fetchone()[0] == 0)
        except BaseException:
            self.close()
            raise

    def close(self):
        self.conn.close()

    def cursor(self):
        return self.conn.execute("SELECT cursor FROM cursor_state WHERE singleton=1").fetchone()[0]

    def paused(self):
        try:
            self.pause_file.lstat()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return True

    def poll_once(self):
        require(not self.paused())
        after = self.cursor()
        page = self.reader.get(after, MAX_MESSAGES)
        n = validate(page, after)
        require(not self.paused())
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            require(self.cursor() == after and not self.paused())
            require(self.conn.execute("SELECT COUNT(*) FROM observations WHERE provenance != ?",
                                      (self.provenance,)).fetchone()[0] == 0)
            for m in page["messages"]:
                h = fingerprint(m)
                existing = self.conn.execute("SELECT digest FROM messages WHERE id=?", (m["id"],)).fetchone()
                require(existing is None or existing[0] == h)
                self.conn.execute("INSERT OR IGNORE INTO messages VALUES(?,?,?)", (m["id"],h,canonical(m)))
            for c in page["return_context"]["cards"]:
                self.conn.execute("INSERT OR IGNORE INTO carry_versions VALUES(?,?,?)",
                                  (c["record_id"],fingerprint(c),canonical(c)))
            # The original context retains ordering, source claims and all inert route strings.
            self.conn.execute("INSERT INTO observations(after_cursor,next_cursor,page_digest,provenance,carry_context,message_ids) VALUES(?,?,?,?,?,?)",
                              (after,n,fingerprint(page),self.provenance,canonical(page["return_context"]),canonical([m["id"] for m in page["messages"]])))
            pending = self.conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
            require(pending <= 1000)
            require(not self.paused())
            self.conn.execute("UPDATE cursor_state SET cursor=? WHERE singleton=1",(n,))
            self.conn.commit()
        except BaseException:
            self.conn.rollback()
            raise
        return page["has_more"]

    def run(self, max_polls=1, interval=5, sleep=time.sleep):
        require(type(max_polls) is int and 1 <= max_polls <= MAX_POLLS)
        require(type(interval) in (int,float) and 5 <= interval <= 60)
        completed = 0
        for i in range(max_polls):
            if self.paused():
                break
            self.poll_once()
            completed += 1
            if i+1 == max_polls:
                break
            sleep(interval)
        return completed
