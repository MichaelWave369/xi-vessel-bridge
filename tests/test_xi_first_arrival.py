import json
import tempfile
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "reference/python"))
from xi_first_arrival import Arrival, prepare, validate_plan, DESTINATION
from xi_first_passage import Passage


class ArrivalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/"arrival.sqlite"
        self.a = Arrival(self.path)
        self.addCleanup(lambda: self.a.close())
        self.plan = prepare("Invented offline message.", 1, "fixture-arrival")

    def test_exact_plan_and_review(self):
        d = self.a.create(self.plan)
        self.assertEqual(self.a.preview(), {"plan": self.plan, "digest": d})
        with self.assertRaises(ValueError): self.a.review("0"*64, True)
        self.a.review(d, True, now=100)
        self.assertTrue(self.a.report(now=399)["offline_review_current"])
        self.assertFalse(self.a.report(now=400)["offline_review_current"])
        self.assertFalse(self.a.report(now=99)["offline_review_current"])
        self.assertFalse(self.a.report(now=101)["posting_authority"])
        with self.assertRaises(ValueError): self.a.review(d, True, now=101)
        with self.assertRaises(ValueError): self.a.create(self.plan)
        with self.assertRaises(ValueError): self.a.dispatch_live()

    def test_invalid_plans(self):
        for key, value in (("destination", "https://invalid.example"), ("max_attempts", 2),
                           ("automatic_retry", True), ("redirects", True),
                           ("socket_timeout_seconds", 1), ("classification", "LIVE")):
            p = dict(self.plan, **{key: value})
            with self.assertRaises(ValueError): validate_plan(p)
        for text, target, ident in (("", 1, "id"), ("x", True, "id"), ("x", 1, "bad id")):
            with self.assertRaises(ValueError): prepare(text, target, ident)

    def test_report_sanitized(self):
        d = self.a.create(self.plan)
        self.a.review(d, True)
        report = json.dumps(self.a.report())
        for value in ("Invented offline message", "fixture-arrival", DESTINATION, d):
            self.assertNotIn(value, report)
        self.assertFalse(self.a.report()["transmitted"])

    def test_stop_restart(self):
        d = self.a.create(self.plan)
        self.a.stop()
        self.a.close()
        self.a = Arrival(self.path)
        self.assertTrue(self.a.report()["stopped"])
        with self.assertRaises(ValueError): self.a.review(d, True)
        with self.assertRaises(ValueError): self.a.dispatch_live()

    def test_stop_empty(self):
        self.a.stop()
        with self.assertRaises(ValueError): self.a.create(self.plan)
        self.assertTrue(self.a.report()["stopped"])

    def test_reject_terminal(self):
        d = self.a.create(self.plan)
        self.a.review(d, False)
        with self.assertRaises(ValueError): self.a.review(d, True)
        self.assertEqual(self.a.report()["phase"], "rejected")

    def test_tamper_refused(self):
        d = self.a.create(self.plan)
        self.a.review(d, True, now=100)
        self.a.db.execute("UPDATE intent SET expires=500")
        with self.assertRaises(ValueError): self.a.report()

    def test_historical_store_refused(self):
        path = Path(self.tmp.name)/"old.sqlite"
        old = Passage(path)
        old.stop()
        old.close()
        before = path.read_bytes()
        with self.assertRaises(ValueError): Arrival(path)
        self.assertEqual(path.read_bytes(), before)

    def test_concurrent_instances(self):
        d = self.a.create(self.plan)
        b = Arrival(self.path)
        try:
            b.review(d, True)
            with self.assertRaises(ValueError): self.a.review(d, True)
            self.a.stop()
            self.assertTrue(b.report()["stopped"])
        finally: b.close()
