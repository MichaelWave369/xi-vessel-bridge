import contextlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "reference/python"))
import xi_first_contact as fc

FAKE = "synthetic-test-secret-only"
PAGE = {"events": [{"id": 11, "author": "Phi", "text": "private synthetic content",
                    "sender": {"seat": "private synthetic identity"}}],
        "next_cursor": 11, "latest_id": 15, "has_more": True}


class FirstContactTests(unittest.TestCase):
    def test_structural_only(self):
        t = Mock()
        t.get.return_value = PAGE
        report = fc.discover(t)
        raw = json.dumps(report)
        self.assertNotIn("private synthetic", raw)
        self.assertFalse(report["stable_author_identity_verified"])
        self.assertEqual(report["pages"][0]["possible_phi_display_fields"], ["author"])
        self.assertTrue(report["pages"][0]["next_less_than_latest"])

    def test_pagination(self):
        t = Mock()
        t.get.side_effect = [PAGE, dict(PAGE, next_cursor=15, has_more=False)]
        self.assertEqual(len(fc.discover(t, 3)["pages"]), 2)
        self.assertEqual([c.args for c in t.get.call_args_list], [(0,), (11,)])

    def test_nonadvancing_cursor(self):
        t = Mock()
        t.get.return_value = dict(PAGE, next_cursor=0)
        fc.discover(t, 3)
        t.get.assert_called_once_with(0)

    def test_unknown_schema(self):
        t = Mock()
        t.get.return_value = {"messages": [{"body": "synthetic"}]}
        result = fc.discover(t, 3)
        self.assertFalse(result["pages"][0]["cursor_fields_recognized"])
        t.get.assert_called_once()

    def test_duplicate_and_oversized_json(self):
        for raw in [b'{"x":1,"x":2}', b' ' * (fc.MAX_BYTES+1), b'{"x":NaN}']:
            with self.assertRaises(fc.Refused):
                fc.decode(raw)

    @patch.object(fc.http.client, "HTTPSConnection")
    def test_fixed_get_no_redirect(self, factory):
        connection = factory.return_value
        response = connection.getresponse.return_value
        response.status = 302
        with self.assertRaises(fc.Refused):
            fc.ReadOnlyHTTPS(FAKE).get(0)
        factory.assert_called_once()
        self.assertEqual(factory.call_args.args, (fc.HOST,443))
        connection.request.assert_called_once()
        self.assertEqual(connection.request.call_args.args, ("GET",fc.PATH+"?after=0&limit=5"))
        connection.close.assert_called_once()

    @patch.object(fc.http.client, "HTTPSConnection")
    def test_success_and_bound(self, factory):
        response = factory.return_value.getresponse.return_value
        response.status = 200
        response.getheader.side_effect = lambda name, default=None: {
            "Content-Type":"application/json", "Content-Encoding":"identity"}.get(name, default)
        response.read.return_value = json.dumps(PAGE).encode()
        self.assertEqual(fc.ReadOnlyHTTPS(FAKE).get(0), PAGE)
        response.read.assert_called_once_with(fc.MAX_BYTES+1)

    @patch.object(fc.http.client, "HTTPSConnection")
    def test_error_no_raw_leak(self, factory):
        factory.return_value.request.side_effect = OSError(FAKE)
        with self.assertRaises(fc.Refused) as err:
            fc.ReadOnlyHTTPS(FAKE).get(0)
        self.assertNotIn(FAKE, str(err.exception))

    @patch.object(fc.getpass, "getpass")
    def test_default_no_prompt_or_network(self, prompt):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fc.main([]),1)
        prompt.assert_not_called()

    @patch.object(fc.getpass, "getpass")
    @patch.object(fc.sys.stdin, "isatty", return_value=False)
    def test_nonterminal_refuses(self, tty, prompt):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fc.main(["--live-read","--old-key-revoked"]),1)
        prompt.assert_not_called()

    @patch.dict(fc.os.environ, {"SSLKEYLOGFILE": "synthetic.log"})
    @patch.object(fc.http.client, "HTTPSConnection")
    def test_tls_keylogging_refused(self, factory):
        with self.assertRaises(fc.Refused):
            fc.ReadOnlyHTTPS(FAKE).get(0)
        factory.assert_not_called()

    def test_key_header_injection_refused(self):
        with self.assertRaises(fc.Refused):
            fc.ReadOnlyHTTPS(FAKE+"\r\nX: y")


if __name__ == "__main__":
    unittest.main()
