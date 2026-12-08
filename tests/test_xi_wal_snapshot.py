import sqlite3
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"reference"/"python"))
import xi_wal_snapshot as wal
import xi_first_window as window
from xi_first_presence import Observer, SyntheticReader
from xi_roundtable_fixture import fixture_page


class WalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name)/"fixture.sqlite"
        self.obs = Observer(self.db, SyntheticReader([fixture_page()]), self.db.parent/"PAUSED")
        self.addCleanup(self.obs.close)
        self.obs.poll_once()
        self.paths = [Path(str(self.db)+s) for s in ("","-wal","-shm")]
        self.expected = self.obs.conn.execute("SELECT count(*) FROM messages").fetchone()[0]
        self.original = [p.read_bytes() for p in self.paths]

    def test_recovery_matches_sqlite_and_preserves_all_bytes(self):
        result = window.snapshot(self.db, window.SYNTHETIC, True)
        self.assertEqual(len(result["messages"]), self.expected)
        self.assertEqual(len(result["carry"]), 1)
        self.assertEqual(result["cursor"], 2)
        self.assertEqual(result["observations"], 1)
        self.assertEqual([p.read_bytes() for p in self.paths], self.original)

    def test_multi_commit_recovery(self):
        # Exercise a checkpointed base plus multiple later transactions.
        self.obs.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        pages = []
        for i in range(3, 43):
            page = fixture_page()
            page["messages"] = [dict(page["messages"][0], id=i, body="fixture"*100)]
            page["next_cursor"] = page["latest_id"] = i
            pages.append(page)
        self.obs.reader = SyntheticReader(pages)
        for _ in pages:
            self.obs.poll_once()
        before = [p.read_bytes() for p in self.paths]
        result = window.snapshot(self.db, window.SYNTHETIC, True)
        self.assertEqual((len(result["messages"]),result["observations"],result["cursor"]),(42,41,42))
        self.assertEqual([p.read_bytes() for p in self.paths],before)

    def test_cold_default_refuses_wal(self):
        with self.assertRaises(ValueError):
            window.snapshot(self.db, window.SYNTHETIC)

    def test_corruption_and_truncation_refused(self):
        db, raw, _ = self.original
        for bad in (raw[:-1], raw[:20]+bytes([raw[20]^1])+raw[21:], raw[:-1]+bytes([raw[-1]^1])):
            with self.assertRaises(ValueError):
                wal.replay(db,bad)

    def test_wrong_provenance(self):
        with self.assertRaises(ValueError):
            window.snapshot(self.db, window.LIVE, True)

    def test_uncommitted_tail_ignored(self):
        db, raw, _ = self.original
        page_size = int.from_bytes(raw[8:12],"big")
        order = "<" if raw[:4] == bytes.fromhex("377f0682") else ">"
        last = raw[-(24+page_size):]
        seed = struct.unpack(">2I",last[16:24])
        header = struct.pack(">2I",1,0)
        payload = bytes(page_size)
        tail = header + raw[16:24] + struct.pack(">2I",*wal.checksum(header+payload,order,seed)) + payload
        self.assertEqual(wal.replay(db,raw+tail),wal.replay(db,raw))

    def test_missing_shm_refused(self):
        # Mock metadata failure instead of disturbing SQLite's open fixture.
        with patch.object(Path,"lstat",side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):
                wal.wal_bytes(self.db)

    def test_qualification_synthetic(self):
        self.assertEqual(window.receipt(window.synthetic_wal_snapshot())["messages"],2)

    def test_gate_before_access(self):
        with patch.object(window,"actual_snapshot") as actual, patch.object(sys,"argv",["reader","--recover-wal","--authorize-local-ledger"]):
            self.assertEqual(window.main(),1)
            actual.assert_not_called()

if __name__ == "__main__":
    unittest.main()
