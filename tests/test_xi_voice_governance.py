import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"reference"/"python"))
from xi_voice_governance import evaluate
from xi_first_voice import Voice


class GovernanceTests(unittest.TestCase):
    def test_strict_gate(self):
        args = dict(action="simulate", classification="SYNTHETIC_ONLY",
                    active=True, binding_valid=True, history_valid=True,
                    human_approved=True, duplicate_clear=True)
        self.assertTrue(evaluate(**args).permitted)
        self.assertFalse(evaluate(**args).posting_authority)
        for key in ("active","binding_valid","history_valid","human_approved","duplicate_clear"):
            for invalid in (False,None,1,"true"):
                with self.subTest(key=key, invalid=invalid):
                    self.assertFalse(evaluate(**(args | {key:invalid})).permitted)
        for action in ("POST","say","ack","react","heartbeat","return",None):
            self.assertFalse(evaluate(**(args | {"action":action})).permitted)
        self.assertFalse(evaluate(**(args | {"classification":"LIVE"})).permitted)

    def test_history_tamper_refused_atomically(self):
        with tempfile.TemporaryDirectory() as tmp:
            v=Voice(Path(tmp)/"synthetic.sqlite")
            try:
                ident=v.draft(1,"invented answer")
                digest=v.preview(ident)["digest"]
                v.decide(ident,digest,True)
                v.db.execute("DELETE FROM decisions WHERE action='created'")
                with self.assertRaises(ValueError): v.simulate(ident,digest)
                self.assertEqual(v.db.execute("SELECT count(*) FROM receipts").fetchone(),(0,))
                self.assertEqual(v.preview(ident)["state"],"approved")
            finally: v.close()

    def test_duplicate_history_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            v=Voice(Path(tmp)/"synthetic.sqlite")
            try:
                ident=v.draft(1,"invented answer")
                digest=v.preview(ident)["digest"]
                v.db.execute("INSERT INTO decisions(draft_id,action,digest) VALUES(?, 'created',?)",(ident,digest))
                with self.assertRaises(ValueError): v.decide(ident,digest,True)
            finally: v.close()

    def test_receipt_governance_and_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"synthetic.sqlite"
            v=Voice(path)
            ident=v.draft(1,"invented answer")
            digest=v.preview(ident)["digest"]
            v.decide(ident,digest,True)
            receipt=v.simulate(ident,digest)
            v.close()
            v=Voice(path)
            try:
                self.assertEqual(receipt,v.simulate(ident,digest))
                self.assertEqual(receipt["governance_decision"],"SIMULATION_ONLY")
                self.assertFalse(receipt["posting_authority"])
            finally: v.close()
