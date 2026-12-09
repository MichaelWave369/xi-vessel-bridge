import contextlib
import http.server
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "reference/python"))
from xi_first_crossing import Crossing, DIGEST, PAYLOAD, PATH, bounded_exchange
from xi_first_passage import Passage


class CrossingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise RuntimeError("OpenSSL required for synthetic TLS qualification")
        cls.work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.work.cleanup)
        cls.root = Path(cls.work.name)
        cls.cert, cls.key = cls.root / "cert.pem", cls.root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-subj", "/CN=127.0.0.1", "-addext",
                        "subjectAltName=IP:127.0.0.1", "-keyout", str(cls.key),
                        "-out", str(cls.cert)], check=True, capture_output=True)

    @contextlib.contextmanager
    def peer(self, status=200, raw=b'{"id":2,"already_posted":false}', delay=0):
        seen = []
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_): pass
            def do_POST(self):
                seen.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                             self.headers.get("Authorization")))
                time.sleep(delay)
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Location", "https://127.0.0.1:1/never")
                    self.end_headers()
                    self.wfile.write(raw)
                except OSError: pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try: yield server.server_port, seen
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def ledger(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        p = Crossing(Path(directory.name) / "crossing.sqlite")
        self.addCleanup(p.close)
        return p

    def test_gate_and_single_attempt(self):
        p = self.ledger()
        with self.peer() as (port, seen):
            with self.assertRaises(ValueError): p.attempt_https(DIGEST, port, self.cert)
            self.assertEqual(seen, [])
            p.approve(DIGEST, True)
            self.assertEqual(p.attempt_https(DIGEST, port, self.cert)["phase"], "accepted")
            with self.assertRaises(ValueError): p.attempt_https(DIGEST, port, self.cert)
            p.stop()
            self.assertTrue(p.report()["stopped"])
            self.assertEqual(seen, [(PATH, PAYLOAD, None)])

    def test_redirect_never_followed(self):
        with self.peer(302) as (port, seen):
            self.assertEqual(bounded_exchange(port, self.cert)[0], "uncertain")
            self.assertEqual(len(seen), 1)

    def test_bad_ca(self):
        with self.peer() as (port, seen):
            self.assertEqual(bounded_exchange(port, self.root / "missing.pem")[0], "uncertain")
            self.assertEqual(seen, [])

    def test_deadline(self):
        p = self.ledger()
        p.approve(DIGEST, True)
        with self.peer(delay=6) as (port, seen):
            start = time.monotonic()
            self.assertEqual(p.attempt_https(DIGEST, port, self.cert)["phase"], "uncertain")
            self.assertLess(time.monotonic() - start, 5)
            with self.assertRaises(ValueError): p.attempt_https(DIGEST, port, self.cert)
            self.assertEqual(len(seen), 1)

    def test_oversize(self):
        with self.peer(raw=b"x"*32769) as (port, seen):
            self.assertEqual(bounded_exchange(port, self.cert)[0], "uncertain")
            self.assertEqual(len(seen), 1)

    def test_old_ledger_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"old.sqlite"
            p = Passage(path)
            p.stop()
            p.close()
            before = path.read_bytes()
            with self.assertRaises(ValueError): Crossing(path)
            self.assertEqual(path.read_bytes(), before)

    def test_concurrent_restart_and_stop(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"crossing.sqlite"
            p = Crossing(path)
            p.approve(DIGEST, True)
            p.close()
            results = []
            with self.peer(delay=.2) as (port, seen):
                def attempt():
                    q = Crossing(path)
                    try:
                        results.append(q.attempt_https(DIGEST, port, self.cert)["phase"])
                    except ValueError:
                        results.append("refused")
                    finally:
                        q.close()
                threads = [threading.Thread(target=attempt) for _ in range(2)]
                for t in threads: t.start()
                for t in threads: t.join()
                self.assertCountEqual(results, ["accepted", "refused"])
                self.assertEqual(len(seen), 1)
                q = Crossing(path)
                q.stop()
                q.close()
                q = Crossing(path)
                try:
                    self.assertTrue(q.report()["stopped"])
                    with self.assertRaises(ValueError): q.attempt_https(DIGEST, port, self.cert)
                finally: q.close()
