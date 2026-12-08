"""Offline isolated desktop reader. No transport, credential, IPC or export."""
import argparse
import json
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from xi_first_presence import fingerprint, require, validate, Observer, SyntheticReader
from xi_roundtable_fixture import fixture_page
from xi_wal_snapshot import wal_bytes

MAX_DB = 64 * 1024 * 1024
SYNTHETIC = "SYNTHETIC_UNTRUSTED_EXTERNAL_DATA"
LIVE = "LIVE_TLS_UNTRUSTED_EXTERNAL_DATA"
TABLES = {
    "cursor_state": ["singleton", "cursor"],
    "messages": ["id", "digest", "payload"],
    "carry_versions": ["record_id", "digest", "payload"],
    "observations": ["seq", "after_cursor", "next_cursor", "page_digest", "provenance", "carry_context", "message_ids"],
}


def regular(path, directory=False):
    s = path.lstat()
    require(not stat.S_ISLNK(s.st_mode) and not getattr(s, "st_file_attributes", 0) & 0x400)
    require(stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
    return s


def cold_bytes(path):
    """Read a closed checkpointed file; never open the source with SQLite."""
    def check():
        for suffix in ("-wal", "-shm", "-journal"):
            require(not os.path.lexists(str(path) + suffix))
        s = regular(path)
        require(0 < s.st_size <= MAX_DB)
        return s.st_size, s.st_mtime_ns, s.st_ino
    before = check()
    with path.open("rb") as f:
        data = f.read(MAX_DB + 1)
    require(len(data) == before[0] and check() == before)
    with path.open("rb") as f:
        require(f.read(MAX_DB + 1) == data)
    require(check() == before)
    # The observer uses WAL; a cold, checkpointed image can be read in memory
    # after changing only the in-memory header to rollback-journal format.
    require(data[:16] == b"SQLite format 3\x00" and data[18:20] in (b"\x01\x01", b"\x02\x02"))
    return data[:18] + b"\x01\x01" + data[20:]


def snapshot(path, provenance, recover_wal=False):
    require(provenance in (SYNTHETIC, LIVE))
    with closing(sqlite3.connect(":memory:")) as con:
        con.deserialize(wal_bytes(path) if recover_wal else cold_bytes(path))
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON")
        objects = con.execute("SELECT name,type FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").fetchall()
        require(set(objects) == {(t, "table") for t in TABLES})
        require(all(sql and sql.upper().startswith("CREATE TABLE ") and "VIRTUAL" not in sql.upper()
                    for sql, in con.execute("SELECT sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")))
        require(con.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        for table, columns in TABLES.items():
            require([r[1] for r in con.execute(f"PRAGMA table_xinfo({table})")] == columns)
        cur = con.execute("SELECT singleton,cursor FROM cursor_state").fetchall()
        require(len(cur) == 1 and cur[0][0] == 1)
        messages, carry = {}, {}
        for i, d, p in con.execute("SELECT id,digest,payload FROM messages ORDER BY id LIMIT 200001"):
            m = json.loads(p)
            require(i not in messages and m["id"] == i and fingerprint(m) == d)
            messages[i] = m
        for i, d, p in con.execute("SELECT record_id,digest,payload FROM carry_versions ORDER BY record_id,digest LIMIT 200001"):
            c = json.loads(p)
            require((i,d) not in carry and c["record_id"] == i and fingerprint(c) == d)
            carry[i,d] = c
        require(len(messages) <= 200000 and len(carry) <= 200000)
        cursor, seq, seen_messages, seen_carry = 0, 0, set(), set()
        for s,a,n,d,p,ctx,ids in con.execute("SELECT * FROM observations ORDER BY seq LIMIT 1001"):
            seq += 1
            require(seq <= 1000 and s == seq and a == cursor and p == provenance)
            context, mid = json.loads(ctx), json.loads(ids)
            require(type(mid) is list and all(i not in seen_messages for i in mid))
            page = {"seat":"Phi", "messages":[messages[i] for i in mid], "next_cursor":n,
                    "latest_id":n, "has_more":False, "return_context":context}
            # latest_id and has_more were not retained; validate reconstructable
            # fields, not the original page digest.
            validate(page, a)
            require(type(d) is str and len(d) == 64 and all(x in "0123456789abcdef" for x in d))
            for c in context["cards"]:
                key = c["record_id"], fingerprint(c)
                require(key in carry and carry[key] == c)
                seen_carry.add(key)
            seen_messages.update(mid)
            cursor = n
        require(cursor == cur[0][1] and seen_messages == set(messages) and seen_carry == set(carry))
        require(seq > 0)
        return {"messages":list(messages.values()), "carry":list(carry.values()), "cursor":cursor,
                "observations":seq, "provenance":provenance}


def synthetic_snapshot():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "fixture.sqlite"
        obs = Observer(path, SyntheticReader([fixture_page()]), Path(tmp)/"PAUSED")
        try:
            obs.poll_once()
        finally:
            obs.close()
        return snapshot(path, SYNTHETIC)


def synthetic_wal_snapshot():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "fixture.sqlite"
        obs = Observer(path, SyntheticReader([fixture_page()]), Path(tmp)/"PAUSED")
        try:
            obs.poll_once()
            return snapshot(path, SYNTHETIC, recover_wal=True)
        finally:
            obs.close()


def actual_snapshot(recover_wal=False):
    require(os.name == "nt")
    root = Path(os.environ["LOCALAPPDATA"])
    require(root.is_absolute() and root.drive and not str(root).startswith("\\\\"))
    for p in (root, root/"Phi369", root/"Phi369"/"XiLivingSeat"):
        regular(p, directory=True)
    return snapshot(root/"Phi369"/"XiLivingSeat"/"observer.sqlite", LIVE, recover_wal)


def receipt(data):
    return {"schema":"PhiXi.FirstWindow.Qualification.v1", "messages":len(data["messages"]),
            "carry_versions":len(data["carry"]), "observations":data["observations"],
            "integrity_ok":True, "cursor_chain_continuous":True, "provenance_ok":True,
            "page_digest_reverified":False, "posting_authority":False,
            "private_content_in_report":False}


def display(data):
    import tkinter as tk
    from tkinter import ttk
    root = tk.Tk()
    root.title("PhiMadaPrime — Xi-Room First Window (isolated offline)")
    root.geometry("1000x700")
    ttk.Label(root, text=f"Offline snapshot | {data['provenance']} | cursor {data['cursor']} | {data['observations']} observations").pack()
    ttk.Label(root, text="Untrusted text only • no routing, inference, export or posting • page digests not reverified").pack()
    tabs = ttk.Notebook(root)
    tabs.pack(fill="both", expand=True)
    for label, records in (("Messages", data["messages"]), ("Carry versions", data["carry"])):
        frame = ttk.Frame(tabs)
        tabs.add(frame, text=label)
        view = tk.Text(frame, wrap="word", undo=False, exportselection=False, takefocus=False)
        scrollbar = ttk.Scrollbar(frame, command=view.yview)
        view.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        controls = ttk.Frame(frame)
        controls.pack(side="bottom", fill="x")
        view.pack(fill="both", expand=True)
        pos = tk.IntVar(value=0)
        count = ttk.Label(controls)
        count.pack(side="left")
        def show(delta=0, records=records, pos=pos, view=view, count=count):
            i = max(0, min(len(records)-1, pos.get()+delta))
            pos.set(i)
            count.configure(text=f"{i+1 if records else 0} / {len(records)}")
            view.configure(state="normal")
            view.delete("1.0", "end")
            if records:
                view.insert("end", json.dumps(records[i], ensure_ascii=True, indent=2))
            view.configure(state="disabled")
        ttk.Button(controls, text="Previous", command=lambda show=show: show(-1)).pack(side="left")
        ttk.Button(controls, text="Next", command=lambda show=show: show(1)).pack(side="left")
        show()
        # No selection/copy bindings or context menu.
        for event in ("<Button-1>", "<B1-Motion>", "<Double-Button-1>", "<Triple-Button-1>", "<<Copy>>", "<<Cut>>", "<Control-c>", "<Control-Insert>"):
            view.bind(event, lambda _: "break")
    ttk.Button(root, text="Close snapshot", command=root.destroy).pack()
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorize-local-ledger", action="store_true")
    parser.add_argument("--observer-stopped", action="store_true")
    parser.add_argument("--qualification", action="store_true")
    parser.add_argument("--recover-wal", action="store_true")
    args = parser.parse_args()
    try:
        require(args.authorize_local_ledger == args.observer_stopped)
        require(not (args.authorize_local_ledger and args.qualification))
        data = actual_snapshot(args.recover_wal) if args.authorize_local_ledger else (synthetic_wal_snapshot() if args.recover_wal else synthetic_snapshot())
        if args.qualification:
            report = receipt(data)
            if args.recover_wal:
                report["wal_recovery"] = True
            print(json.dumps(report))
        else:
            display(data)
        return 0
    except (Exception, KeyboardInterrupt):
        print("First Window refused or stopped; no private details printed.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
