"""Partner-reported /say contract rehearsal. No network or credential interface."""
import json
import re
import sqlite3
import time
import os
from pathlib import Path
from contextlib import contextmanager
from xi_first_presence import canonical, fingerprint, require
from xi_voice_governance import evaluate

APP_ID=0x58495031
TTL=300
MAX_BODY=32768
# A single fixed invented message and target, never sourced from a room.
PAYLOAD={"text":"Invented First Passage qualification.","request_id":"fixture-passage-001","reply_to":1}
DIGEST=fingerprint(PAYLOAD)
ERRORS={
    "Use a stable request_id for retries":"validation_refused",
    "text must contain 1–100000 characters":"validation_refused",
    "reply_to must be a message id":"validation_refused",
    "reply_to message does not exist":"validation_refused",
    "request_id already belongs to different content":"conflict",
    "Invalid body size":"validation_refused",
    "JSON object required":"validation_refused",
    "Unknown operation":"validation_refused",
    "Phi seat is in observer mode (read-only); ask at the Table to lift it":"observer_refused",
}
SCHEMA={
    "state":"CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1), stopped INTEGER NOT NULL CHECK(stopped IN (0,1)), phase TEXT NOT NULL, digest TEXT NOT NULL, issued INTEGER, expires INTEGER, message_id INTEGER, advisory INTEGER NOT NULL CHECK(advisory IN (0,1)))",
    "history":"CREATE TABLE history(seq INTEGER PRIMARY KEY, action TEXT NOT NULL, digest TEXT NOT NULL)",
}
OUTCOMES={"accepted","already_posted","validation_refused","conflict","observer_refused","auth_refused","uncertain"}


def positive(x):
    return type(x) is int and 0<x<2**63


def validate_request(p):
    require(type(p) is dict and set(p)=={"text","request_id","reply_to"})
    require(type(p["text"]) is str and 0<len(p["text"])<=4096 and bool(p["text"].strip()))
    require(type(p["request_id"]) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",p["request_id"]) is not None)
    require(positive(p["reply_to"]))
    require(len(canonical(p).encode("utf-8"))<=MAX_BODY)
    return fingerprint(p)


def decode(raw):
    require(type(raw) is bytes and len(raw)<=MAX_BODY)
    def pairs(items):
        out={}
        for k,v in items:
            require(k not in out)
            out[k]=v
        return out
    return json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,
                      parse_constant=lambda _: require(False))


def classify(status,raw):
    """Unrecognized or malformed responses remain uncertain, never retried."""
    try:
        require(type(status) is int)
        d=decode(raw)
        require(type(d) is dict)
        if status==200:
            require(set(d) in ({"id","already_posted"},{"id","already_posted","reply_check"}))
            require(positive(d["id"]) and type(d["already_posted"]) is bool)
            advisory="reply_check" in d
            if advisory:
                # Partner supplied field names but not exact types. Do not
                # interpret values; require an object with the reported fields.
                # Any unrecognized advisory becomes uncertain, not a refusal.
                require(type(d["reply_check"]) is dict and set(d["reply_check"])==
                        {"addressed","reply_to","reply_to_author","suggested_reply_to","note"})
            return ("already_posted" if d["already_posted"] else "accepted",d["id"],advisory)
        require(set(d)=={"error"} and type(d["error"]) is str)
        if status==400 and d["error"] in ERRORS:
            return ERRORS[d["error"]],None,False
        if status==401 and d["error"]=="Seat credential required":
            return "auth_refused",None,False
    except (ValueError,UnicodeError,RecursionError,TypeError,KeyError):
        pass
    return "uncertain",None,False


FIXTURES={
    "accept":(200,b'{"id":2,"already_posted":false}'),
    "duplicate":(200,b'{"id":2,"already_posted":true}'),
    "advisory":(200,canonical({"id":2,"already_posted":False,"reply_check":{
        "addressed":"Fixture A","reply_to":1,"reply_to_author":"Fixture B",
        "suggested_reply_to":3,"note":"Invented advisory"}}).encode()),
    "observer":(400,canonical({"error":"Phi seat is in observer mode (read-only); ask at the Table to lift it"}).encode()),
    "auth":(401,b'{"error":"Seat credential required"}'),
    "conflict":(400,b'{"error":"request_id already belongs to different content"}'),
    "gateway":(502,b'{"error":"Phi seat transport unavailable"}'),
    "lost":(None,None),
    "malformed":(200,b'{"id":2}'),
}


class Passage:
    application_id = APP_ID
    def __init__(self,path):
        self.db=sqlite3.connect(path,isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            with self.tx():
                app=self.db.execute("PRAGMA application_id").fetchone()[0]
                objects=dict(self.db.execute("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'"))
                if app==0 and not objects:
                    self.db.execute("PRAGMA application_id="+str(self.application_id))
                    for ddl in SCHEMA.values():self.db.execute(ddl)
                    self.db.execute("INSERT INTO state VALUES(1,0,'draft',?,NULL,NULL,NULL,0)",(DIGEST,))
                    self.record("created")
                else:require(app==self.application_id and objects==SCHEMA)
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

    def close(self):self.db.close()

    def event_digest(self,action,issued=None,expires=None,mid=None,advisory=0):
        if action=="approved":
            return fingerprint({"payload_digest":DIGEST,"classification":"SYNTHETIC_ONLY",
                                "issued":issued,"expires":expires,"single_use":True})
        if action in OUTCOMES:
            return fingerprint({"payload_digest":DIGEST,"outcome":action,
                                "message_id":mid,"advisory":advisory})
        return DIGEST

    def record(self,action,**binding):
        self.db.execute("INSERT INTO history(action,digest) VALUES(?,?)",
                        (action,self.event_digest(action,**binding)))

    def inspect(self):
        rows=self.db.execute("SELECT stopped,phase,digest,issued,expires,message_id,advisory FROM state").fetchall()
        require(len(rows)==1)
        stopped,phase,digest,issued,expires,mid,advisory=rows[0]
        require(stopped in (0,1) and digest==DIGEST and validate_request(PAYLOAD)==DIGEST)
        require(phase in {"draft","approved","rejected","reserved"}|OUTCOMES)
        expected=["created"]
        if phase=="rejected":expected+=["rejected"]
        elif phase!="draft":
            expected+=["approved"]
            require(type(issued) is int and type(expires) is int and expires==issued+TTL)
            if phase!="approved":expected+=["reserved"]
            if phase in OUTCOMES:expected+=[phase]
        if phase in ("draft","rejected"):require(issued is None and expires is None)
        require((positive(mid) if phase in ("accepted","already_posted") else mid is None))
        require(advisory in (0,1) and (not advisory or mid is not None))
        require(self.db.execute("SELECT action,digest FROM history ORDER BY seq").fetchall()==
                [(a,self.event_digest(a,issued,expires,mid,advisory)) for a in expected+(["stop"] if stopped else [])])
        return stopped,phase,issued,expires,mid,advisory

    def approve(self,digest,yes,now=None):
        now=int(time.time()) if now is None else now
        require(type(now) is int and now>=0 and digest==DIGEST and type(yes) is bool)
        with self.tx():
            stopped,phase,*_=self.inspect()
            require(not stopped and phase=="draft")
            action="approved" if yes else "rejected"
            self.db.execute("UPDATE state SET phase=?,issued=?,expires=?",
                            (action,now if yes else None,now+TTL if yes else None))
            self.record(action,issued=now,expires=now+TTL)

    def attempt(self,digest,scenario,now=None):
        now=int(time.time()) if now is None else now
        require(type(now) is int and digest==DIGEST and scenario in FIXTURES)
        with self.tx():
            stopped,phase,issued,expires,*_=self.inspect()
            decision=evaluate(action="simulate",classification="SYNTHETIC_ONLY",
                active=not stopped,binding_valid=digest==DIGEST,history_valid=True,
                human_approved=phase=="approved" and issued<=now<expires,
                duplicate_clear=phase=="approved")
            require(decision.permitted and not decision.posting_authority)
            self.db.execute("UPDATE state SET phase='reserved'")
            self.record("reserved")
        # A crash here leaves a durable reservation; no resume/retry API.
        outcome,mid,advisory=classify(*FIXTURES[scenario])
        with self.tx():
            stopped,phase,*_=self.inspect()
            require(not stopped and phase=="reserved")
            self.db.execute("UPDATE state SET phase=?,message_id=?,advisory=?",(outcome,mid,int(advisory)))
            self.record(outcome,mid=mid,advisory=int(advisory))
        return self.report()

    def stop(self):
        with self.tx():
            stopped,*_=self.inspect()
            if not stopped:
                self.db.execute("UPDATE state SET stopped=1")
                self.record("stop")

    def report(self):
        with self.tx():
            stopped,phase,_,_,mid,advisory=self.inspect()
        return {"schema":"PhiXi.FirstPassage.Qualification.v1","classification":"SYNTHETIC_ONLY",
                "phase":"uncertain" if phase=="reserved" else phase,"simulated_message_id":mid,
                "reply_advisory_present":bool(advisory),"stopped":bool(stopped),
                "posting_authority":False,"transmitted":False,"automatic_retry":False,
                "live_identity_verified":False}


def local_path():
    require(os.name=="nt")
    from xi_first_window import regular
    root=Path(os.environ["LOCALAPPDATA"])
    require(root.is_absolute() and root.drive and not str(root).startswith(chr(92)*2))
    regular(root,directory=True)
    for folder in (root/"Phi369",root/"Phi369"/"XiFirstPassageSynthetic"):
        folder.mkdir(exist_ok=True)
        regular(folder,directory=True)
    path=folder/"passage-synthetic.sqlite"
    for suffix in ("","-wal","-shm","-journal"):
        candidate=Path(str(path)+suffix)
        if os.path.lexists(candidate):require(regular(candidate).st_nlink==1)
    return path


def main():
    try:
        p=Passage(local_path())
        try:
            print(json.dumps(p.report()))
            print(canonical(PAYLOAD))
            print("Digest:",DIGEST)
            command=input("APPROVE SYNTHETIC / REJECT / SIMULATE ADVISORY / STOP / EXIT: ")
            if command=="APPROVE SYNTHETIC":p.approve(DIGEST,True)
            elif command=="REJECT":p.approve(DIGEST,False)
            elif command=="SIMULATE ADVISORY":p.attempt(DIGEST,"advisory")
            elif command=="STOP":p.stop()
            elif command!="EXIT":return 1
            print(json.dumps(p.report()))
        finally:p.close()
        return 0
    except (Exception,KeyboardInterrupt):
        print("First Passage refused or stopped; no external action.")
        return 1

if __name__=="__main__":
    raise SystemExit(main())
