"""Offline single-message transaction rehearsal. No transport implementation."""
import sqlite3
from contextlib import contextmanager
from pathlib import Path
import os
import json
from xi_first_presence import fingerprint, canonical, require
from xi_voice_governance import evaluate

APP_ID = 0x58495431
# Independent invented identity, never evidence of real seat ownership.
FIXTURE = {"seat": "fixture-phi", "author": "fixture-researcher",
           "reply_to": 1, "body": "Invented question", "classification": "SYNTHETIC_ONLY"}
PAYLOAD = {"seat": FIXTURE["seat"], "reply_to": 1,
           "text": "Invented answer for single-message rehearsal.",
           "request_id": "synthetic-first-transmission-001",
           "target_digest": fingerprint(FIXTURE)}
DIGEST = fingerprint(PAYLOAD)
SCHEMA = {
    "state": "CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1), stopped INTEGER NOT NULL CHECK(stopped IN (0,1)), phase TEXT NOT NULL, digest TEXT NOT NULL)",
    "history": "CREATE TABLE history(seq INTEGER PRIMARY KEY, action TEXT NOT NULL, digest TEXT NOT NULL)",
    "peer": "CREATE TABLE peer(id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL)"
}
HISTORY = {"draft": ["created"], "approved": ["created","approved"],
           "rejected": ["created","rejected"], "uncertain": ["created","approved","reserved"],
           "confirmed": ["created","approved","reserved","confirmed"]}


class Rehearsal:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            with self.tx():
                app = self.db.execute("PRAGMA application_id").fetchone()[0]
                objects = self.db.execute("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").fetchall()
                if app == 0 and not objects:
                    self.db.execute("PRAGMA application_id="+str(APP_ID))
                    for ddl in SCHEMA.values():
                        self.db.execute(ddl)
                    self.db.execute("INSERT INTO state VALUES(1,0,'draft',?)",(DIGEST,))
                    self.record("created")
                else:
                    require(app == APP_ID and dict(objects)==SCHEMA)
                require(self.db.execute("PRAGMA integrity_check").fetchall()==[("ok",)])
                self.inspect()
        except BaseException:
            self.db.close()
            raise

    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def close(self):
        self.db.close()

    def record(self, action):
        self.db.execute("INSERT INTO history(action,digest) VALUES(?,?)",(action,DIGEST))

    def inspect(self):
        rows = self.db.execute("SELECT stopped,phase,digest FROM state").fetchall()
        require(len(rows)==1)
        stopped,phase,digest = rows[0]
        require(stopped in (0,1) and digest==DIGEST and phase in HISTORY)
        history = self.db.execute("SELECT action,digest FROM history ORDER BY seq").fetchall()
        require(history==[(a,DIGEST) for a in HISTORY[phase]+(["stop"] if stopped else [])])
        peer = self.db.execute("SELECT digest FROM peer").fetchall()
        require(peer in ([],[(DIGEST,)]))
        require(phase in ("uncertain","confirmed") or not peer)
        require(phase!="confirmed" or peer==[(DIGEST,)])
        return stopped,phase,bool(peer)

    def approve(self, digest, approve):
        require(type(approve) is bool and digest==DIGEST)
        with self.tx():
            stopped,phase,_ = self.inspect()
            require(not stopped and phase=="draft")
            action = "approved" if approve else "rejected"
            self.db.execute("UPDATE state SET phase=?",(action,))
            self.record(action)

    def attempt(self, digest, fault="none"):
        require(digest==DIGEST and fault in ("none","before_peer","after_peer"))
        with self.tx():
            stopped,phase,peer = self.inspect()
            decision = evaluate(action="simulate",classification="SYNTHETIC_ONLY",
                active=not stopped,binding_valid=digest==DIGEST,
                history_valid=True,human_approved=phase=="approved",
                duplicate_clear=not peer and phase=="approved")
            require(decision.permitted and not decision.posting_authority)
            self.db.execute("UPDATE state SET phase='uncertain'")
            self.record("reserved")
        # Reservation is durable before the simulated effect. No retry path.
        if fault=="before_peer":
            return self.report()
        with self.tx():
            stopped,phase,peer = self.inspect()
            require(not stopped and phase=="uncertain" and not peer)
            self.db.execute("INSERT INTO peer VALUES(1,?)",(DIGEST,))
        if fault=="after_peer":
            return self.report()
        return self.reconcile()

    def reconcile(self):
        with self.tx():
            stopped,phase,peer = self.inspect()
            require(not stopped and phase in ("uncertain","confirmed"))
            if phase=="uncertain" and peer:
                self.db.execute("UPDATE state SET phase='confirmed'")
                self.record("confirmed")
        return self.report()

    def stop(self):
        with self.tx():
            stopped,_,_ = self.inspect()
            if not stopped:
                self.db.execute("UPDATE state SET stopped=1")
                self.record("stop")

    def report(self):
        with self.tx():
            stopped,phase,peer=self.inspect()
        return {"schema":"PhiXi.FirstTransmission.Rehearsal.v1",
                "classification":"SYNTHETIC_ONLY","phase":phase,
                "simulated_peer_receipts":int(peer),"stopped":bool(stopped),
                "fixture_identity_verified":True,"live_identity_verified":False,
                "posting_authority":False,"transmitted":False}


def local_path():
    require(os.name=="nt")
    from xi_first_window import regular
    root=Path(os.environ["LOCALAPPDATA"])
    require(root.is_absolute() and root.drive and not str(root).startswith(chr(92)*2))
    regular(root,directory=True)
    for folder in (root/"Phi369",root/"Phi369"/"XiFirstTransmissionSynthetic"):
        folder.mkdir(exist_ok=True)
        regular(folder,directory=True)
    path=folder/"transmission-synthetic.sqlite"
    for suffix in ("","-wal","-shm","-journal"):
        candidate=Path(str(path)+suffix)
        if os.path.lexists(candidate):
            require(regular(candidate).st_nlink==1)
    return path


def main():
    try:
        r=Rehearsal(local_path())
        try:
            print(json.dumps(r.report()))
            print(canonical(PAYLOAD))
            print("Digest:",DIGEST)
            command=input("APPROVE SYNTHETIC / REJECT / SIMULATE / RECONCILE / STOP / EXIT: ")
            if command=="APPROVE SYNTHETIC":
                r.approve(DIGEST,True)
            elif command=="REJECT":
                r.approve(DIGEST,False)
            elif command=="SIMULATE":
                r.attempt(DIGEST,"after_peer")
            elif command=="RECONCILE":
                r.reconcile()
            elif command=="STOP":
                r.stop()
            elif command!="EXIT":
                return 1
            print(json.dumps(r.report()))
        finally:
            r.close()
        return 0
    except (Exception,KeyboardInterrupt):
        print("First Transmission refused or stopped; no external action.")
        return 1

if __name__=="__main__":
    raise SystemExit(main())
