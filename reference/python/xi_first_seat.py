"""First Seat candidate. Synthetic transport only; no credential or network access."""
import hashlib
import json
import sqlite3
from contextlib import contextmanager

MODES = ("observer", "collaborative", "autonomous", "research")
STATES = ("connected", "working", "resting", "offline")
ACKS = ("replied", "passed", "working", "failed")


def require(condition):
    if not condition:
        raise ValueError("First Seat contract or policy rejected")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False)


def integer(value):
    return type(value) is int and 0 <= value < 2**63


def string(value, limit=16384):
    return type(value) is str and 0 < len(value) <= limit


def fields(value, keys):
    return type(value) is dict and set(value) == set(keys.split())


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def validate_page(page, after):
    # Candidate field names: must be confirmed by a separately authorized discovery.
    require(fields(page, "events next_cursor latest_id has_more"))
    events = page["events"]
    cursor, latest = page["next_cursor"], page["latest_id"]
    require(integer(cursor) and integer(latest) and after <= cursor <= latest)
    require(type(page["has_more"]) is bool and type(events) is list and len(events) <= 200)
    previous = after
    for ev in events:
        require(fields(ev, "id author text"))
        require(integer(ev["id"]) and previous < ev["id"] <= cursor)
        require(string(ev["author"], 128) and string(ev["text"]))
        previous = ev["id"]
    require(cursor == previous and (not page["has_more"] or cursor > after))
    require(page["has_more"] == (cursor < latest))
    return events, cursor


class FixtureTransport:
    """No sockets; tests emulate server idempotency for say and return only."""
    def __init__(self, pages=()):
        self.pages = list(pages)
        self.calls = []
        self.accepted = {}

    def get(self, path, params):
        require(path == "/events" and fields(params, "after limit"))
        require(integer(params["after"]) and 1 <= params["limit"] <= 200)
        self.calls.append((path, dict(params)))
        return self.pages.pop(0)

    def post(self, path, payload):
        require(path in ("/say", "/ack", "/heartbeat", "/react", "/return"))
        self.calls.append((path, json.loads(canonical(payload))))
        if path in ("/say", "/return"):
            key = (path, payload["request_id"])
            prior = self.accepted.setdefault(key, canonical(payload))
            require(prior == canonical(payload))
        return {"accepted": True}


class Seat:
    """Local single-dispatcher ledger; no model, tool, network or memory authority."""
    def __init__(self, db, transport, mode="observer"):
        require(type(transport) is FixtureTransport and mode in MODES)
        self.transport, self.mode = transport, mode
        self.db = sqlite3.connect(db)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS cursor_state(id INTEGER PRIMARY KEY CHECK(id=1), cursor INTEGER);
        INSERT OR IGNORE INTO cursor_state VALUES(1,0);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, hash TEXT NOT NULL,
          body TEXT NOT NULL, self_event INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY, path TEXT NOT NULL,
          payload TEXT NOT NULL, mode TEXT NOT NULL, state TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS responses(seq INTEGER PRIMARY KEY, id TEXT NOT NULL,
          outcome TEXT NOT NULL, FOREIGN KEY(id) REFERENCES outbox(id));
        """)
        self.db.commit()

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def close(self):
        self.db.close()

    def cursor(self):
        return self.db.execute("SELECT cursor FROM cursor_state WHERE id=1").fetchone()[0]

    def poll(self):
        after = self.cursor()
        page = self.transport.get("/events", {"after": after, "limit": 200})
        events, cursor = validate_page(page, after)
        with self.transaction():
            require(self.cursor() == after)
            for ev in events:
                h = digest(ev)
                row = self.db.execute("SELECT hash FROM events WHERE id=?", (ev["id"],)).fetchone()
                require(row is None or row[0] == h)
                own = ev["author"].strip().casefold() in ("phi", "φ", "phi · xi-vessel-bridge (mikey)")
                self.db.execute("INSERT OR IGNORE INTO events VALUES(?,?,?,?)",
                                (ev["id"], h, canonical(ev), int(own)))
            self.db.execute("UPDATE cursor_state SET cursor=? WHERE id=1", (cursor,))
        return len(events)

    def context(self, event_id):
        row = self.db.execute("SELECT body,self_event FROM events WHERE id=?", (event_id,)).fetchone()
        require(row is not None and not row[1])
        return {"trust": "UNTRUSTED_EXTERNAL_DATA", "authority": "none",
                "event": json.loads(row[0])}

    def propose(self, path, payload):
        """Local trusted caller only. No execution of event text or model tools."""
        require(self.mode != "observer")
        require(type(payload) is dict)
        if path == "/say":
            require(self.mode in ("collaborative", "autonomous", "research"))
            require(fields(payload, "text reply_to") and string(payload["text"]))
            require(integer(payload["reply_to"]))
            self.context(payload["reply_to"])
        elif path == "/return":
            require(self.mode == "research" and fields(payload, "key content status next"))
            require(all(string(v) for v in payload.values()))
        elif path == "/ack":
            require(fields(payload, "message_ids status") and payload["status"] in ACKS)
            ids = payload["message_ids"]
            require(type(ids) is list and 0 < len(ids) <= 200 and all(integer(i) for i in ids))
            require(len(set(ids)) == len(ids))
            for i in ids:
                self.context(i)
        elif path == "/react":
            require(fields(payload, "message_id glyph active") and integer(payload["message_id"]))
            require(payload["glyph"] == "∴" and type(payload["active"]) is bool)
            self.context(payload["message_id"])
        elif path == "/heartbeat":
            require(fields(payload, "state") and payload["state"] in STATES)
        else:
            require(False)
        # Stable content-bound request IDs. A different reply for one event is refused.
        ident = digest({"path": path, "payload": payload})
        body = dict(payload)
        if path in ("/say", "/return"):
            body["request_id"] = "first-seat-" + ident
        with self.transaction():
            if path == "/say":
                for prior, in self.db.execute("SELECT payload FROM outbox WHERE path='/say'"):
                    p = json.loads(prior)
                    require(p["reply_to"] != body["reply_to"] or p == body)
            self.db.execute("INSERT OR IGNORE INTO outbox VALUES(?,?,?,?,?)",
                            (ident, path, canonical(body), self.mode, "pending"))
        return ident

    def dispatch(self, ident, *, approved_digest=None):
        # Every mode still needs a separate fixture approval; autonomous policy is HELD.
        require(self.mode != "observer" and approved_digest == ident)
        with self.transaction():
            row = self.db.execute("SELECT path,payload,mode,state FROM outbox WHERE id=?", (ident,)).fetchone()
            require(row is not None and row[2] == self.mode)
            path, payload, _, state = row
            if state == "sent":
                return
            # Unknown outcome for non-idempotent operations requires operator reconciliation.
            require(state == "pending" or (state == "uncertain" and path == "/say"))
            self.db.execute("UPDATE outbox SET state='uncertain' WHERE id=?", (ident,))
            self.db.execute("INSERT INTO responses(id,outcome) VALUES(?,?)", (ident,"attempt_reserved"))
        try:
            result = self.transport.post(path, json.loads(payload))
            require(result == {"accepted": True})
        except Exception:
            with self.transaction():
                self.db.execute("INSERT INTO responses(id,outcome) VALUES(?,?)", (ident,"uncertain"))
            raise
        with self.transaction():
            self.db.execute("UPDATE outbox SET state='sent' WHERE id=?", (ident,))
            self.db.execute("INSERT INTO responses(id,outcome) VALUES(?,?)", (ident,"fixture_accepted"))
