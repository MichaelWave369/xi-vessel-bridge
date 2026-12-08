import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"reference/python"))
from xi_first_presence import Observer, SyntheticReader, validate
from xi_first_contact import summarize


def card():
    c = {k:"synthetic" for k in "schema visibility key kind status owner content next source record_id recorded_by recorded_at".split()}
    c["tags"] = ["fixture"]
    return c


def page(id=1, latest=None):
    if latest is None: latest=id
    return {"seat":"Phi","messages":[{"id":id,"author":"fixture","body":"synthetic",
        "created":1.25,"source":"fixture","reply_to":None,"reactions":[]}],
        "next_cursor":id,"latest_id":latest,"has_more":id<latest,
        "return_context":{"schema":"fixture","seat":"Phi","source":"fixture","cards":[card()],
        "unavailable":[],"return_path":{k:"https://invalid.example/inert" for k in
        "read update archive http_read http_update note_policy".split()}}}


class PresenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"test.sqlite"
        self.pause=Path(self.tmp.name)/"PAUSED"

    def observer(self,pages):
        x=Observer(self.db,SyntheticReader(pages),self.pause)
        self.addCleanup(x.close)
        return x

    def test_discovery_messages(self):
        self.assertEqual(summarize(page(),0)["event_count"],1)

    def test_two_pages_and_restart(self):
        o=self.observer([page(1,2)])
        o.poll_once()
        n=self.observer([page(2,2)])
        self.assertEqual(n.cursor(),1)
        n.poll_once()
        self.assertEqual(n.cursor(),2)
        self.assertEqual(n.conn.execute("SELECT count(*) FROM messages").fetchone()[0],2)
        self.assertEqual(n.conn.execute("SELECT count(*) FROM carry_versions").fetchone()[0],1)

    def test_changed_card_preserves_history(self):
        p=page(2)
        p["return_context"]["cards"][0]["content"]="new synthetic revision"
        o=self.observer([page(),p])
        o.poll_once(); o.poll_once()
        self.assertEqual(o.conn.execute("SELECT count(*) FROM carry_versions").fetchone()[0],2)

    def test_invalid_does_not_advance(self):
        p=page()
        p["return_context"]["cards"][0]["tags"]=False
        o=self.observer([p])
        with self.assertRaises(ValueError): o.poll_once()
        self.assertEqual(o.cursor(),0)
        self.assertEqual(o.conn.execute("SELECT count(*) FROM messages").fetchone()[0],0)

    def test_transaction_rollback(self):
        o=self.observer([page()])
        o.conn.execute("CREATE TRIGGER fail BEFORE INSERT ON carry_versions BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(Exception): o.poll_once()
        self.assertEqual(o.cursor(),0)
        self.assertEqual(o.conn.execute("SELECT count(*) FROM messages").fetchone()[0],0)

    def test_pause(self):
        o=self.observer([page()])
        self.pause.touch()
        self.assertEqual(o.run(),0)
        self.assertEqual(o.reader.calls,[])

    def test_bounds_and_inert_paths(self):
        o=self.observer([page(1,2),page(2)])
        sleeps=[]
        self.assertEqual(o.run(2,sleep=sleeps.append),2)
        self.assertEqual(sleeps,[5])
        self.assertEqual(o.reader.calls,[(0,200),(1,200)])
        self.assertFalse(hasattr(o.reader,"post"))

    def test_bad_schema(self):
        for key,val in [("seat","other"),("has_more",1),("next_cursor",0),("latest_id",-1)]:
            p=page(); p[key]=val
            with self.assertRaises(ValueError): validate(p,0)

    def test_unobserved_reactions_fail_closed(self):
        p=page(); p["messages"][0]["reactions"]=[{"unknown":"fixture"}]
        with self.assertRaises(ValueError): validate(p,0)

    def test_idle_poll_and_pause_during_sleep(self):
        p=page(); p["messages"]=[]; p["next_cursor"]=0; p["latest_id"]=0
        o=self.observer([p,p])
        self.assertEqual(o.run(2,sleep=lambda _:self.pause.touch()),1)
        self.assertEqual(o.reader.calls,[(0,200)])

    def test_only_synthetic(self):
        with self.assertRaises(ValueError): Observer(self.db,object(),self.pause)

if __name__=="__main__": unittest.main()
