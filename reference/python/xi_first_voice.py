"""Synthetic response rehearsal. No transport, credentials or actual-ledger access."""
import json
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
import os

from xi_roundtable_fixture import fixture_page
from xi_first_presence import canonical, fingerprint, require
from xi_voice_governance import evaluate, REVISION

APP_ID = 0x58495631
FIXTURE = fixture_page()
BINDINGS = {m["id"]: fingerprint(m) for m in FIXTURE["messages"]}
# Historical digest domain retained so R1.0 drafts survive upgrade.
POLICY = "LOCAL_SYNTHETIC_ONLY_JOYVEIN_UNAVAILABLE"


class Voice:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA foreign_keys=ON")
            with self.tx():
                app = self.db.execute("PRAGMA application_id").fetchone()[0]
                objects = self.db.execute("SELECT name,type FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").fetchall()
                if app == 0 and not objects:
                    self.db.execute("PRAGMA application_id="+str(APP_ID))
                    self.db.execute("CREATE TABLE control(id INTEGER PRIMARY KEY CHECK(id=1), stopped INTEGER NOT NULL CHECK(stopped IN (0,1)))")
                    self.db.execute("INSERT INTO control VALUES(1,0)")
                    self.db.execute("CREATE TABLE drafts(id TEXT PRIMARY KEY, reply_to INTEGER NOT NULL, binding TEXT NOT NULL, payload TEXT NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('draft','approved','rejected','simulated')))")
                    self.db.execute("CREATE TABLE decisions(seq INTEGER PRIMARY KEY, draft_id TEXT NOT NULL REFERENCES drafts(id), action TEXT NOT NULL, digest TEXT NOT NULL)")
                    self.db.execute("CREATE TABLE receipts(reply_to INTEGER PRIMARY KEY, draft_id TEXT UNIQUE NOT NULL REFERENCES drafts(id), digest TEXT NOT NULL)")
                else:
                    require(app == APP_ID and set(objects)=={(x,"table") for x in ("control","drafts","decisions","receipts")})
                require(self.db.execute("PRAGMA integrity_check").fetchall()==[("ok",)])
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

    def active(self):
        require(self.db.execute("SELECT stopped FROM control WHERE id=1").fetchone()==(0,))

    def draft(self, reply_to, text):
        require(type(reply_to) is int and reply_to in BINDINGS)
        require(type(text) is str and 0 < len(text.strip()) <= 4096 and len(text)<=4096)
        require(not any(ord(c)<32 and c not in "\n\t" for c in text))
        ident = uuid.uuid4().hex
        payload = {"text":text,"request_id":"synthetic-"+ident,"reply_to":reply_to}
        digest = fingerprint({"payload":payload,"binding":BINDINGS[reply_to],"policy":POLICY})
        with self.tx():
            self.active()
            require(self.db.execute("SELECT count(*) FROM drafts").fetchone()[0]<1000)
            require(self.db.execute("SELECT 1 FROM receipts WHERE reply_to=?",(reply_to,)).fetchone() is None)
            self.db.execute("INSERT INTO drafts VALUES(?,?,?,?,?, 'draft')",(ident,reply_to,BINDINGS[reply_to],canonical(payload),digest))
            self.db.execute("INSERT INTO decisions(draft_id,action,digest) VALUES(?, 'created',?)",(ident,digest))
        return ident

    def preview(self, ident):
        row = self.db.execute("SELECT reply_to,binding,payload,digest,state FROM drafts WHERE id=?",(ident,)).fetchone()
        require(row is not None)
        reply,binding,raw,digest,state = row
        payload=json.loads(raw)
        require(type(reply) is int and reply in BINDINGS and binding==BINDINGS[reply])
        require(set(payload)=={"text","request_id","reply_to"} and payload["reply_to"]==reply and payload["request_id"]=="synthetic-"+ident)
        require(fingerprint({"payload":payload,"binding":binding,"policy":POLICY})==digest)
        return {"id":ident,"payload":payload,"digest":digest,"state":state,"policy":POLICY,
                "posting_authority":False,"classification":"SYNTHETIC_ONLY",
                "governance_revision":REVISION}

    def history_valid(self, ident, digest, state):
        expected = {
            "draft": ["created"],
            "approved": ["created", "approved"],
            "rejected": ["created", "rejected"],
            "simulated": ["created", "approved", "simulated"],
        }
        rows = self.db.execute(
            "SELECT action,digest FROM decisions WHERE draft_id=? ORDER BY seq",
            (ident,)).fetchall()
        return state in expected and rows == [(a,digest) for a in expected[state]]

    def decide(self, ident, digest, approve):
        require(type(approve) is bool)
        with self.tx():
            self.active()
            p=self.preview(ident)
            require(p["state"]=="draft" and p["digest"]==digest)
            require(self.history_valid(ident,digest,"draft"))
            status="approved" if approve else "rejected"
            self.db.execute("UPDATE drafts SET state=? WHERE id=?",(status,ident))
            self.db.execute("INSERT INTO decisions(draft_id,action,digest) VALUES(?,?,?)",(ident,status,digest))

    def simulate(self, ident, digest):
        with self.tx():
            self.active()
            p=self.preview(ident)
            require(p["digest"]==digest and p["state"] in ("approved","simulated"))
            require(self.db.execute("SELECT count(*) FROM decisions WHERE draft_id=? AND action='approved' AND digest=?",(ident,digest)).fetchone()==(1,))
            reply=p["payload"]["reply_to"]
            prior=self.db.execute("SELECT draft_id,digest FROM receipts WHERE reply_to=?",(reply,)).fetchone()
            decision = evaluate(
                action="simulate", classification=p["classification"], active=True,
                binding_valid=p["digest"]==digest,
                history_valid=self.history_valid(ident,digest,p["state"]),
                human_approved=p["state"] in ("approved","simulated"),
                duplicate_clear=(prior is None and p["state"]=="approved") or
                                (prior==(ident,digest) and p["state"]=="simulated"))
            require(decision.permitted and not decision.posting_authority)
            if prior is None:
                require(p["state"]=="approved")
                self.db.execute("INSERT INTO receipts VALUES(?,?,?)",(reply,ident,digest))
                self.db.execute("UPDATE drafts SET state='simulated' WHERE id=?",(ident,))
                self.db.execute("INSERT INTO decisions(draft_id,action,digest) VALUES(?, 'simulated',?)",(ident,digest))
            else:
                require(prior==(ident,digest) and p["state"]=="simulated")
        return {"status":"SIMULATED_ONLY","draft_id":ident,"digest":digest,"transmitted":False,"posting_authority":False,
                "governance_revision":REVISION,"governance_decision":decision.reason}

    def stop(self):
        with self.tx():
            self.db.execute("UPDATE control SET stopped=1 WHERE id=1")

    def list_drafts(self):
        return self.db.execute("SELECT id,reply_to,state FROM drafts ORDER BY rowid").fetchall()


def local_path():
    require(os.name=="nt")
    from xi_first_window import regular
    root=Path(os.environ["LOCALAPPDATA"])
    require(root.is_absolute() and root.drive and not str(root).startswith("\\\\"))
    regular(root, directory=True)
    for folder in (root/"Phi369",root/"Phi369"/"XiFirstVoiceSynthetic"):
        folder.mkdir(exist_ok=True)
        regular(folder,directory=True)
    path=folder/"voice-synthetic.sqlite"
    for suffix in ("","-wal","-shm","-journal"):
        p=Path(str(path)+suffix)
        if os.path.lexists(p):
            require(regular(p).st_nlink == 1)
    return path


def display(voice):
    import tkinter as tk
    from tkinter import ttk, messagebox
    root=tk.Tk()
    root.title("Phi First Voice — SYNTHETIC ONLY")
    root.geometry("950x700")
    ttk.Label(root,text="Synthetic rehearsal only. Independent approval gate; no external authority.").pack()
    ttk.Label(root,text="Never enter private room content or credentials.").pack()
    target=tk.StringVar(value="1")
    ttk.Combobox(root,textvariable=target,values=["1","2"],state="readonly").pack()
    context=tk.StringVar()
    def show_target(*_):
        context.set(FIXTURE["messages"][int(target.get())-1]["body"])
    target.trace_add("write",show_target);show_target()
    ttk.Label(root,textvariable=context,wraplength=850).pack()
    editor=tk.Text(root,height=5);editor.pack(fill="x")
    choices=tk.Listbox(root,height=7);choices.pack(fill="x")
    preview=tk.Text(root,height=12,state="disabled");preview.pack(fill="both",expand=True)
    selected=[None]
    def refresh():
        choices.delete(0,"end")
        for ident,reply,state in voice.list_drafts():
            choices.insert("end",f"{ident} | reply {reply} | {state}")
    def render(p):
        preview.configure(state="normal");preview.delete("1.0","end")
        preview.insert("end",json.dumps(p,indent=2,ensure_ascii=True));preview.configure(state="disabled")
    def select(_=None):
        if choices.curselection():
            ident=choices.get(choices.curselection()[0]).split()[0]
            selected[0]=voice.preview(ident);render(selected[0])
    def guarded(fn):
        def call():
            try: fn()
            except Exception: messagebox.showwarning("First Voice","Action refused; no external action.")
        return call
    def create():
        ident=voice.draft(int(target.get()),editor.get("1.0","end-1c"))
        editor.delete("1.0","end");refresh();selected[0]=voice.preview(ident);render(selected[0])
    def decide(yes):
        p=selected[0];require(p is not None)
        if messagebox.askyesno("Human review","Approve exact displayed synthetic payload?" if yes else "Reject displayed draft?"):
            voice.decide(p["id"],p["digest"],yes);refresh();selected[0]=voice.preview(p["id"]);render(selected[0])
    def simulate():
        p=selected[0];require(p is not None)
        render(voice.simulate(p["id"],p["digest"]));refresh()
    choices.bind("<<ListboxSelect>>",lambda _: guarded(select)())
    for label,action in (("Create synthetic draft",create),("Approve",lambda:decide(True)),("Reject",lambda:decide(False)),("Simulate only",simulate),("Emergency stop (persistent)",lambda:(voice.stop(),root.destroy()))):
        ttk.Button(root,text=label,command=guarded(action)).pack(side="left")
    refresh();root.mainloop()


def main():
    try:
        voice=Voice(local_path())
        try: display(voice)
        finally: voice.close()
        return 0
    except (Exception,KeyboardInterrupt):
        print("First Voice refused or stopped; no private details printed.")
        return 1

if __name__=="__main__":
    raise SystemExit(main())
