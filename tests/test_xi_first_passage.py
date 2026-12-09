import unittest
import tempfile
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"reference"/"python"))
from xi_first_passage import Passage, DIGEST, PAYLOAD, validate_request, classify, FIXTURES, ERRORS, canonical

class PassageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"passage.sqlite"
        self.p=Passage(self.path)
        self.addCleanup(lambda:self.p.close())

    def restart(self):
        self.p.close()
        self.p=Passage(self.path)

    def test_request_limits(self):
        for k,v in (("text",""),("text","x"*4097),("request_id","x"*65),("request_id","x x"),("reply_to",True),("reply_to","1"),("reply_to",0)):
            with self.assertRaises(ValueError):validate_request({**PAYLOAD,k:v})
        self.assertEqual(validate_request(PAYLOAD),DIGEST)
        with self.assertRaises(ValueError):validate_request({**PAYLOAD,"author":"Phi"})

    def test_response_variants(self):
        expected={"accept":"accepted","duplicate":"already_posted","advisory":"accepted","observer":"observer_refused",
                  "auth":"auth_refused","conflict":"conflict","gateway":"uncertain","lost":"uncertain","malformed":"uncertain"}
        for scenario,outcome in expected.items():
            self.assertEqual(classify(*FIXTURES[scenario])[0],outcome)
        self.assertEqual(classify(*FIXTURES["advisory"]),("accepted",2,True))
        for reason,outcome in ERRORS.items():
            self.assertEqual(classify(400,canonical({"error":reason}).encode())[0],outcome)

    def test_malformed(self):
        for raw in (b'{"id":true,"already_posted":false}',b'{"id":2,"id":3,"already_posted":false}',
                    b'{"id":2,"already_posted":0}',b'{"id":2,"already_posted":false,"reply_check":{}}',
                    b'{"error":"unknown"}',b'\xff',b'x'*32769):
            self.assertEqual(classify(200,raw)[0],"uncertain")

    def test_no_approval(self):
        with self.assertRaises(ValueError):self.p.attempt(DIGEST,"accept",100)

    def test_exact_expiry(self):
        with self.assertRaises(ValueError):self.p.approve("bad",True,100)
        self.p.approve(DIGEST,True,100)
        self.restart()
        for now in (99,400,401,True):
            with self.assertRaises(ValueError):self.p.attempt(DIGEST,"accept",now)
        self.assertEqual(self.p.report()["phase"],"approved")

    def test_reject(self):
        self.p.approve(DIGEST,False,100)
        with self.assertRaises(ValueError):self.p.attempt(DIGEST,"accept",101)

    def test_single_attempt_advisory(self):
        self.p.approve(DIGEST,True,100)
        r=self.p.attempt(DIGEST,"advisory",101)
        self.assertEqual(r["phase"],"accepted")
        self.assertTrue(r["reply_advisory_present"])
        self.assertFalse(r["posting_authority"])
        self.restart()
        self.assertEqual(self.p.report(),r)
        with self.assertRaises(ValueError):self.p.attempt(DIGEST,"accept",102)

    def test_uncertainty(self):
        self.p.approve(DIGEST,True,100)
        self.p.attempt(DIGEST,"lost",101)
        self.restart()
        self.assertEqual(self.p.report()["phase"],"uncertain")
        with self.assertRaises(ValueError):self.p.attempt(DIGEST,"accept",102)

    def test_crash_reservation(self):
        self.p.approve(DIGEST,True,100)
        with patch("xi_first_passage.classify",side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):self.p.attempt(DIGEST,"accept",101)
        self.restart()
        self.assertEqual(self.p.report()["phase"],"uncertain")
        with self.assertRaises(ValueError):self.p.attempt(DIGEST,"accept",102)

    def test_stop(self):
        self.p.approve(DIGEST,True,100)
        self.p.stop();self.restart()
        self.assertTrue(self.p.report()["stopped"])
        with self.assertRaises(ValueError):self.p.attempt(DIGEST,"accept",101)

    def test_history_tamper(self):
        self.p.approve(DIGEST,True,100)
        self.p.db.execute("DELETE FROM history WHERE action='approved'")
        with self.assertRaises(ValueError):self.p.attempt(DIGEST,"accept",101)

    def test_expiry_tamper(self):
        self.p.approve(DIGEST,True,100)
        self.p.db.execute("UPDATE state SET issued=200,expires=500")
        with self.assertRaises(ValueError):self.p.attempt(DIGEST,"accept",201)

    def test_receipt_tamper(self):
        self.p.approve(DIGEST,True,100)
        self.p.attempt(DIGEST,"accept",101)
        self.p.db.execute("UPDATE state SET message_id=3")
        with self.assertRaises(ValueError):self.p.report()

    def test_foreign_database_refused(self):
        import sqlite3
        from contextlib import closing
        path=self.path.with_name("other.sqlite")
        with closing(sqlite3.connect(path)) as c,c:
            c.execute("CREATE TABLE other(x)")
        before=path.read_bytes()
        with self.assertRaises(ValueError):Passage(path)
        self.assertEqual(path.read_bytes(),before)
