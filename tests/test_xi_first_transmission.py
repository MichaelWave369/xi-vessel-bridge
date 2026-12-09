import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"reference"/"python"))
from xi_first_transmission import Rehearsal,DIGEST

class TransmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"test.sqlite"
        self.r=Rehearsal(self.path)
        self.addCleanup(lambda:self.r.close())

    def restart(self):
        self.r.close()
        self.r=Rehearsal(self.path)

    def test_no_approval(self):
        with self.assertRaises(ValueError): self.r.attempt(DIGEST)

    def test_exact_approval(self):
        with self.assertRaises(ValueError): self.r.approve("bad",True)
        with self.assertRaises(ValueError): self.r.approve(DIGEST,1)

    def test_rejection(self):
        self.r.approve(DIGEST,False)
        with self.assertRaises(ValueError): self.r.attempt(DIGEST)

    def test_single_effect(self):
        self.r.approve(DIGEST,True)
        report=self.r.attempt(DIGEST)
        self.assertEqual(report["phase"],"confirmed")
        self.assertFalse(report["transmitted"])
        self.assertFalse(report["posting_authority"])
        self.assertFalse(report["live_identity_verified"])
        with self.assertRaises(ValueError): self.r.attempt(DIGEST)
        self.assertEqual(report,self.r.reconcile())

    def test_uncertain_before_peer(self):
        self.r.approve(DIGEST,True)
        self.r.attempt(DIGEST,"before_peer")
        self.restart()
        self.assertEqual(self.r.reconcile()["phase"],"uncertain")
        with self.assertRaises(ValueError): self.r.attempt(DIGEST)
        self.assertEqual(self.r.report()["simulated_peer_receipts"],0)

    def test_uncertain_after_peer(self):
        self.r.approve(DIGEST,True)
        self.r.attempt(DIGEST,"after_peer")
        self.restart()
        with self.assertRaises(ValueError): self.r.attempt(DIGEST)
        self.assertEqual(self.r.reconcile()["phase"],"confirmed")
        self.assertEqual(self.r.report()["simulated_peer_receipts"],1)

    def test_stop_persists(self):
        self.r.approve(DIGEST,True)
        self.r.attempt(DIGEST,"after_peer")
        self.r.stop()
        self.restart()
        with self.assertRaises(ValueError): self.r.reconcile()
        with self.assertRaises(ValueError): self.r.attempt(DIGEST)
        self.assertTrue(self.r.report()["stopped"])

    def test_history_tamper(self):
        self.r.approve(DIGEST,True)
        self.r.db.execute("DELETE FROM history WHERE action='approved'")
        with self.assertRaises(ValueError): self.r.attempt(DIGEST)
        self.assertEqual(self.r.db.execute("SELECT count(*) FROM peer").fetchone(),(0,))

    def test_foreign_database(self):
        import sqlite3
        from contextlib import closing
        path=self.path.with_name("other.sqlite")
        with closing(sqlite3.connect(path)) as c, c:
            c.execute("CREATE TABLE unrelated(x)")
        before=path.read_bytes()
        with self.assertRaises(ValueError): Rehearsal(path)
        self.assertEqual(before,path.read_bytes())

    def test_stop_before_attempt(self):
        self.r.approve(DIGEST,True)
        self.r.stop()
        self.restart()
        with self.assertRaises(ValueError): self.r.attempt(DIGEST)
        self.assertEqual(self.r.report()["simulated_peer_receipts"],0)
