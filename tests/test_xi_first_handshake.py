import copy
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"reference"/"python"))
from xi_first_handshake import (FixturePeer, REQUEST, NOW, identity, signed,
    qualify, run_fixture, receipt, LIVE_GATES, Ed25519PrivateKey)

class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.peer=FixturePeer()
        self.id=signed("identity",identity())
        self.r=self.peer.simulate(REQUEST)
        self.kw={"conflict_refused":True,"effect_count":1}

    def check(self, **kw):
        return qualify(self.id,self.r,self.r,self.r,**(self.kw|kw))

    def test_fixture(self):
        r=run_fixture()
        self.assertTrue(r["fixture_identity_verified"])
        self.assertEqual(r["simulated_effects"],1)
        self.assertEqual(r["outstanding_live_gates"],list(LIVE_GATES))
        for k in ("live_identity_verified","live_transport_ready","posting_authority","transmitted"):
            self.assertFalse(r[k])

    def test_wrong_signer(self):
        self.id=signed("identity",identity(),Ed25519PrivateKey.from_private_bytes(bytes([74])*32))
        with self.assertRaises(ValueError): self.check()

    def test_identity_substitution(self):
        for k in ("seat","author_id","peer","nonce","contract_digest"):
            self.id=signed("identity",{**identity(),k:"wrong"})
            with self.assertRaises(ValueError): self.check()

    def test_stale_future_and_challenge(self):
        for now in (NOW-1,NOW+61,True):
            with self.assertRaises(ValueError): self.check(now=now)
        with self.assertRaises(ValueError): self.check(nonce="changed")

    def test_receipt_binding(self):
        for k in receipt():
            self.r=signed("receipt",{**receipt(),k:"wrong"})
            with self.assertRaises(ValueError): self.check()

    def test_unknown_fields(self):
        self.id["posting_authority"]=True
        with self.assertRaises(ValueError): self.check()

    def test_no_conflict_evidence(self):
        for invalid in (False,None,1):
            with self.assertRaises(ValueError):self.check(conflict_refused=invalid)
        for invalid in (0,2,True):
            with self.assertRaises(ValueError):self.check(effect_count=invalid)

    def test_replay_lookup_and_conflict(self):
        self.assertEqual(self.peer.simulate(REQUEST),self.r)
        with self.assertRaises(ValueError):self.peer.simulate({**REQUEST,"text":"changed"})
        with self.assertRaises(ValueError):self.peer.lookup("unknown")
        self.assertEqual(self.peer.lookup(REQUEST["request_id"]),self.r)
        self.assertEqual(self.peer.effects,1)

    def test_mutation_not_peer_state(self):
        self.r["payload"]["message_id"]=3
        self.assertEqual(self.peer.lookup(REQUEST["request_id"])["payload"]["message_id"],2)
        with self.assertRaises(ValueError):self.check()

    def test_missing_lookup_refused(self):
        with self.assertRaises(ValueError):
            qualify(self.id,self.r,self.r,None,**self.kw)
