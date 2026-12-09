"""Loopback-only HTTPS transport qualification; no live activation interface."""
import http.client
import json
import ssl
import subprocess
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from xi_first_passage import Passage, PAYLOAD, DIGEST, MAX_BODY, classify
from xi_first_presence import canonical, require

HOST = "127.0.0.1"
PATH = "/table-seat/phi/say"
TIMEOUT = 2
DEADLINE = 4


def exchange(port, ca):
    """Exactly one synthetic request; no proxies, DNS, redirects or credentials."""
    require(type(port) is int and 1 <= port <= 65535)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(ca))
    conn = http.client.HTTPSConnection(HOST, port, timeout=TIMEOUT, context=context)
    try:
        conn.request("POST", PATH, body=canonical(PAYLOAD).encode("utf-8"),
                     headers={"Content-Type": "application/json", "Connection": "close",
                              "Accept": "application/json", "Accept-Encoding": "identity"})
        with conn.getresponse() as response:
            lengths = response.headers.get_all("Content-Length") or []
            require(len(lengths) == 1 and lengths[0].isascii() and lengths[0].isdigit()
                    and len(lengths[0]) <= 8 and int(lengths[0]) <= MAX_BODY)
            require(not response.headers.get_all("Transfer-Encoding"))
            require(not response.headers.get_all("Content-Encoding"))
            require(response.headers.get_all("Content-Type") == ["application/json"])
            raw = response.read(int(lengths[0]))
            require(len(raw) == int(lengths[0]))
            return classify(response.status, raw)
    finally:
        conn.close()


def bounded_exchange(port, ca):
    try:
        result = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()),
                                 str(port), str(ca)], capture_output=True,
                                timeout=DEADLINE, check=True)
        outcome, mid, advisory = json.loads(result.stdout)
        require(outcome in {"accepted", "already_posted", "validation_refused",
                            "conflict", "observer_refused", "auth_refused", "uncertain"})
        require(type(advisory) is bool)
        return outcome, mid, advisory
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return "uncertain", None, False


class Crossing(Passage):
    """Use only newly created synthetic qualification stores, never historical ones."""
    application_id = 0x58494331

    def attempt_https(self, digest, port, ca):
        with self.tx():
            stopped, phase, issued, expires, *_ = self.inspect()
            require(not stopped and phase == "approved" and digest == DIGEST
                    and issued <= int(time.time()) < expires)
            self.db.execute("UPDATE state SET phase='reserved'")
            self.record("reserved")
        # Durable before dispatch. A crash leaves reserved/uncertain forever.
        with self.tx():
            stopped, phase, *_ = self.inspect()
            require(not stopped and phase == "reserved")
            # Serialize stop against launch; an in-flight attempt cannot be recalled.
            outcome, mid, advisory = bounded_exchange(port, ca)
            self.db.execute("UPDATE state SET phase=?,message_id=?,advisory=?",
                            (outcome, mid, int(advisory)))
            self.record(outcome, mid=mid, advisory=int(advisory))
            self.inspect()
        return self.report()


if __name__ == "__main__":
    # Isolated Python otherwise omits sibling imports; entry point is fixed fixture only.
    try:
        print(json.dumps(exchange(int(sys.argv[1]), Path(sys.argv[2]))))
    except Exception:
        print(json.dumps(("uncertain", None, False)))
