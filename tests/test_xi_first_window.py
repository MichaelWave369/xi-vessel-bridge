from contextlib import closing
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"reference"/"python"))
import xi_first_window as w
from xi_first_presence import Observer, SyntheticReader
from xi_roundtable_fixture import fixture_page


class FirstWindowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/"fixture.sqlite"
        o = Observer(self.path, SyntheticReader([fixture_page()]), self.path.parent/"PAUSED")
        o.poll_once()
        o.close()

    def test_snapshot_preserves_bytes(self):
        before = self.path.read_bytes()
        data = w.snapshot(self.path, w.SYNTHETIC)
        self.assertEqual(len(data["messages"]), 2)
        self.assertEqual(len(data["carry"]), 1)
        self.assertEqual(before, self.path.read_bytes())
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertFalse(w.receipt(data)["page_digest_reverified"])

    def test_wrong_provenance(self):
        with self.assertRaises(ValueError):
            w.snapshot(self.path, w.LIVE)

    def test_wal_refused(self):
        Path(str(self.path)+"-wal").touch()
        with self.assertRaises(ValueError):
            w.snapshot(self.path, w.SYNTHETIC)

    def test_tampered_message(self):
        with closing(sqlite3.connect(self.path)) as c, c:
            c.execute("UPDATE messages SET digest=?", ("0"*64,))
        with self.assertRaises(ValueError):
            w.snapshot(self.path, w.SYNTHETIC)

    def test_cursor_mismatch(self):
        with closing(sqlite3.connect(self.path)) as c, c:
            c.execute("UPDATE cursor_state SET cursor=99")
        with self.assertRaises(ValueError):
            w.snapshot(self.path, w.SYNTHETIC)

    def test_extra_schema(self):
        with closing(sqlite3.connect(self.path)) as c, c:
            c.execute("CREATE VIEW extra AS SELECT * FROM messages")
        with self.assertRaises(ValueError):
            w.snapshot(self.path, w.SYNTHETIC)

    def test_gate(self):
        with patch.object(w, "actual_snapshot") as live, patch.object(sys, "argv", ["reader", "--authorize-local-ledger"]):
            self.assertEqual(w.main(), 1)
            live.assert_not_called()

    def test_synthetic_receipt(self):
        r = w.receipt(w.synthetic_snapshot())
        self.assertEqual(r["messages"], 2)
        self.assertFalse(r["private_content_in_report"])
        self.assertFalse(r["posting_authority"])


if __name__ == "__main__":
    unittest.main()
