import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference/python"))
from xi_roundtable_fixture import build_fixture
from xi_first_presence import fingerprint


class RoundtableFixtureTests(unittest.TestCase):
    def test_replay_matches_committed_fixture(self):
        expected = json.loads((ROOT / "fixtures/grand-roundtable/synthetic-ledger.json").read_text(encoding="utf-8"))
        self.assertEqual(build_fixture(), expected)
        self.assertEqual(build_fixture(), expected)

    def test_ledger_provenance_and_digests(self):
        f = build_fixture()
        self.assertEqual(f["cursor"], 2)
        self.assertEqual(f["observations"][0]["message_ids"], [1, 2])
        self.assertEqual(f["observations"][0]["provenance"], "SYNTHETIC_UNTRUSTED_EXTERNAL_DATA")
        for row in f["messages"] + f["carry_versions"]:
            self.assertEqual(row["digest"], fingerprint(row["payload"]))

    def test_no_authority(self):
        f = build_fixture()
        self.assertEqual(f["classification"], "SYNTHETIC_ONLY")
        self.assertFalse(any(f[k] for k in ("posting_authority", "inference_authority", "memory_promotion_authority")))


if __name__ == "__main__":
    unittest.main()
