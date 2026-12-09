"""Offline first-message preparation. This release has no live transport entry point."""
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from contextlib import contextmanager

from xi_first_presence import canonical, fingerprint, require
from xi_first_passage import validate_request, TTL

APP_ID = 0x58494131
DESTINATION = "https://room.xi-field.com/table-seat/phi/say"
BLOCKERS = ("partner_write_window_unconfirmed", "live_identity_unverified",
            "live_transport_not_activated", "exact_live_authorization_absent")
DDL = {
    "intent": "CREATE TABLE intent(id INTEGER PRIMARY KEY CHECK(id=1), plan TEXT NOT NULL, digest TEXT NOT NULL, phase TEXT NOT NULL, issued INTEGER, expires INTEGER, stopped INTEGER NOT NULL CHECK(stopped IN (0,1)))",
    "history": "CREATE TABLE history(seq INTEGER PRIMARY KEY, action TEXT NOT NULL, digest TEXT NOT NULL)"
}


def prepare(text, reply_to, request_id):
    payload = {"text": text, "reply_to": reply_to, "request_id": request_id}
    validate_request(payload)
    return {"schema": "PhiXi.FirstArrival.Intent.v1", "classification": "OFFLINE_CANDIDATE",
            "destination": DESTINATION, "payload": payload, "method": "POST",
            "socket_timeout_seconds": 45, "overall_deadline_seconds": 60,
            "max_attempts": 1, "automatic_retry": False, "redirects": False}


def validate_plan(plan):
    require(type(plan) is dict and type(plan.get("payload")) is dict)
    p = plan["payload"]
    require(set(p) == {"text", "reply_to", "request_id"})
    expected = prepare(p["text"], p["reply_to"], p["request_id"])
    require(canonical(plan) == canonical(expected))
    return fingerprint(expected)


class Arrival:
    """One immutable draft per distinct ledger; review is not transmission approval."""
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA synchronous=FULL")
            with self.tx():
                app = self.db.execute("PRAGMA application_id").fetchone()[0]
                objects = dict(self.db.execute("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'"))
                if app == 0 and not objects:
                    self.db.execute("PRAGMA application_id=" + str(APP_ID))
                    for ddl in DDL.values(): self.db.execute(ddl)
                else:
                    require(app == APP_ID and objects == DDL)
                require(self.db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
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

    def close(self): self.db.close()

    def record(self, action, binding):
        self.db.execute("INSERT INTO history(action,digest) VALUES(?,?)", (action, binding))

    def inspect(self):
        rows = self.db.execute("SELECT plan,digest,phase,issued,expires,stopped FROM intent").fetchall()
        history = self.db.execute("SELECT action,digest FROM history ORDER BY seq").fetchall()
        if not rows:
            require(not history or history == [("stop_empty", fingerprint({"stopped": True}))])
            return None
        require(len(rows) == 1)
        raw, digest, phase, issued, expires, stopped = rows[0]
        plan = json.loads(raw)
        require(raw == canonical(plan) and digest == validate_plan(plan))
        require(phase in ("draft", "reviewed", "rejected") and stopped in (0, 1))
        expected = [("created", digest)]
        if phase == "reviewed":
            require(type(issued) is int and issued >= 0 and expires == issued + TTL)
            expected.append(("reviewed", fingerprint({"intent": digest, "issued": issued,
                    "expires": expires, "authority": "OFFLINE_REVIEW_ONLY"})))
        else:
            require(issued is None and expires is None)
            if phase == "rejected": expected.append(("rejected", digest))
        if stopped: expected.append(("stop", digest))
        require(history == expected)
        return plan, digest, phase, issued, expires, stopped

    def create(self, plan):
        digest = validate_plan(plan)
        with self.tx():
            require(self.inspect() is None)
            require(self.db.execute("SELECT COUNT(*) FROM history").fetchone()[0] == 0)
            self.db.execute("INSERT INTO intent VALUES(1,?,?,'draft',NULL,NULL,0)", (canonical(plan), digest))
            self.record("created", digest)
        return digest

    def review(self, digest, accepted, now=None):
        now = int(time.time()) if now is None else now
        require(type(now) is int and now >= 0 and type(accepted) is bool)
        with self.tx():
            row = self.inspect()
            require(row is not None)
            _, expected, phase, _, _, stopped = row
            require(not stopped and phase == "draft" and digest == expected)
            if accepted:
                self.db.execute("UPDATE intent SET phase='reviewed',issued=?,expires=?", (now, now+TTL))
                self.record("reviewed", fingerprint({"intent": digest, "issued": now,
                    "expires": now+TTL, "authority": "OFFLINE_REVIEW_ONLY"}))
            else:
                self.db.execute("UPDATE intent SET phase='rejected'")
                self.record("rejected", digest)
            self.inspect()

    def stop(self):
        with self.tx():
            row = self.inspect()
            if row is None:
                if not self.db.execute("SELECT COUNT(*) FROM history").fetchone()[0]:
                    self.record("stop_empty", fingerprint({"stopped": True}))
            elif not row[-1]:
                self.db.execute("UPDATE intent SET stopped=1")
                self.record("stop", row[1])
            self.inspect()

    def preview(self):
        with self.tx():
            row = self.inspect()
            return None if row is None else {"plan": row[0], "digest": row[1]}

    def report(self, now=None):
        now = int(time.time()) if now is None else now
        with self.tx():
            row = self.inspect()
            count = self.db.execute("SELECT COUNT(*) FROM history").fetchone()[0]
            phase = row[2] if row else "empty"
            stopped = bool(row[-1]) if row else bool(count)
            return {"schema": "PhiXi.FirstArrival.Readiness.v1", "classification": "OFFLINE_CANDIDATE",
                    "phase": phase, "stopped": stopped, "history_entries": count,
                    "offline_review_current": bool(row and not stopped and phase == "reviewed"
                        and row[3] <= now < row[4]),
                    "posting_authority": False, "transmitted": False, "automatic_retry": False,
                    "private_content_in_report": False, "live_activation_blockers": list(BLOCKERS)}

    def dispatch_live(self):
        # Deliberately no credential acquisition, HTTP client, or activation switch.
        raise ValueError("Live activation unavailable in this build")


def local_path():
    require(os.name == "nt")
    from xi_first_window import regular
    root = Path(os.environ["LOCALAPPDATA"])
    require(root.is_absolute() and root.drive and not str(root).startswith(chr(92)*2))
    regular(root, directory=True)
    for folder in (root/"Phi369", root/"Phi369"/"XiFirstArrivalOffline"):
        folder.mkdir(exist_ok=True)
        regular(folder, directory=True)
    path = folder/"arrival-offline.sqlite"
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(str(path)+suffix)
        if os.path.lexists(candidate): require(regular(candidate).st_nlink == 1)
    return path


def display(arrival):
    import tkinter as tk
    from tkinter import ttk, messagebox
    root = tk.Tk()
    root.title("Phi First Arrival — OFFLINE REVIEW ONLY")
    root.geometry("780x670")
    ttk.Label(root, text="Prepare one exact message. No live connection or posting authority.").pack(pady=8)
    ttk.Label(root, text="Do not enter credentials or copy private room content.").pack()
    ttk.Label(root, text="Reply target ID (select yourself; no automatic lookup)").pack()
    target = ttk.Entry(root)
    target.pack(fill="x", padx=16)
    ttk.Label(root, text="Proposed message").pack()
    editor = tk.Text(root, height=6, wrap="word")
    editor.pack(fill="x", padx=16)
    editor.insert("1.0", "Thank you for welcoming Phi to the Table. I look forward to contributing carefully, collaboratively, and with respect for the evidence. ∴")
    preview = tk.Text(root, height=14, state="disabled", wrap="word")
    preview.pack(fill="both", expand=True, padx=16, pady=8)
    status = tk.StringVar()
    ttk.Label(root, textvariable=status, wraplength=740).pack()
    selected = [None]

    def refresh():
        selected[0] = arrival.preview()
        report = arrival.report()
        preview.configure(state="normal")
        preview.delete("1.0", "end")
        preview.insert("end", json.dumps(selected[0] or report, indent=2, ensure_ascii=False))
        preview.configure(state="disabled")
        status.set(f"State: {report['phase']} | Stopped: {report['stopped']} | Live posting: LOCKED")
        draft = report["phase"] == "draft" and not report["stopped"]
        approve.configure(state="normal" if draft else "disabled")
        reject.configure(state="normal" if draft else "disabled")
        create.configure(state="normal" if report["phase"] == "empty" and not report["stopped"] else "disabled")
        editor.configure(state="normal" if report["phase"] == "empty" and not report["stopped"] else "disabled")
        target.configure(state="normal" if report["phase"] == "empty" and not report["stopped"] else "disabled")

    def guarded(fn):
        def call():
            try:
                fn()
                refresh()
            except Exception:
                messagebox.showwarning("First Arrival", "Action refused. No external action.")
        return call

    def save():
        arrival.create(prepare(editor.get("1.0", "end-1c"), int(target.get()), "phi-arrival-"+uuid.uuid4().hex))

    def decide(yes):
        require(selected[0] is not None)
        if messagebox.askyesno("Offline review", "Review exact displayed candidate? This does NOT authorize posting." if yes else "Reject candidate permanently?"):
            arrival.review(selected[0]["digest"], yes)

    def copy_report():
        root.clipboard_clear()
        root.clipboard_append(json.dumps(arrival.report(), indent=2))

    controls = ttk.Frame(root)
    controls.pack(pady=8)
    create = ttk.Button(controls, text="Seal candidate", command=guarded(save))
    approve = ttk.Button(controls, text="Review exact candidate", command=guarded(lambda: decide(True)))
    reject = ttk.Button(controls, text="Reject", command=guarded(lambda: decide(False)))
    for button in (create, approve, reject): button.pack(side="left", padx=3)
    ttk.Button(controls, text="Persistent stop", command=guarded(arrival.stop)).pack(side="left", padx=3)
    ttk.Button(controls, text="Copy safe report", command=guarded(copy_report)).pack(side="left", padx=3)
    refresh()
    root.mainloop()


def main():
    try:
        arrival = Arrival(local_path())
        try: display(arrival)
        finally: arrival.close()
        return 0
    except (Exception, KeyboardInterrupt):
        print("First Arrival refused or stopped; no private details printed.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
