"""Synthetic readiness evidence only. No network, secrets, ledger or live activation."""
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from xi_first_presence import canonical, fingerprint, require
from xi_voice_governance import evaluate

# Public, intentionally reproducible fixture keys. NEVER production pins.
SCHEMA = "PhiXi.FirstHandshake.Synthetic.v1"
NOW = 1700000000
PEER = "fixture-xi-peer"
SEAT = "fixture-phi"
AUTHOR = "fixture-phi-author"
NONCE = "fixture-challenge-001"
REQUEST = {"text":"Invented handshake qualification.", "request_id":"fixture-say-001", "reply_to":1}
TARGET = {"id":1,"author_id":"fixture-other-author","body":"Invented question."}
CONTRACT = {"method":"POST","path":"/say","request_fields":["text","request_id","reply_to"],
            "receipt_schema":"fixture-only-v1","same_id_same_payload":"same_receipt",
            "same_id_changed_payload":"reject","lookup":"fixture-only"}
LIVE_GATES = ("authenticated_stable_seat_author", "independent_peer_trust_anchor",
              "official_say_response_and_error_schema", "verified_server_idempotency_scope_and_retention",
              "verified_delivery_lookup_and_binding", "reviewed_bounded_transport_and_exclusive_dispatch",
              "separate_expiring_exact_human_authorization")
PIN = Ed25519PrivateKey.from_private_bytes(bytes([73])*32).public_key()


def signed(kind, payload, key=None):
    key = key if key is not None else Ed25519PrivateKey.from_private_bytes(bytes([73])*32)
    doc = {"schema":SCHEMA,"kind":kind,"payload":payload}
    return {**doc,"signature":key.sign(canonical(doc).encode()).hex()}


def verify(envelope, kind, expected):
    require(type(envelope) is dict and set(envelope)=={"schema","kind","payload","signature"})
    require(envelope["schema"]==SCHEMA and envelope["kind"]==kind)
    require(canonical(envelope["payload"])==canonical(expected))
    sig=envelope["signature"]
    require(type(sig) is str and len(sig)==128)
    try:
        PIN.verify(bytes.fromhex(sig),canonical({k:v for k,v in envelope.items() if k!="signature"}).encode())
    except (ValueError,InvalidSignature):
        raise ValueError("Synthetic signature refused") from None


def identity(nonce=NONCE, issued=NOW):
    return {"peer":PEER,"seat":SEAT,"author_id":AUTHOR,"nonce":nonce,
            "issued":issued,"expires":issued+60,"contract_digest":fingerprint(CONTRACT)}


def receipt():
    return {"seat":SEAT,"author_id":AUTHOR,"request_id":REQUEST["request_id"],
            "request_digest":fingerprint(REQUEST),"target_digest":fingerprint(TARGET),
            "message_id":2,"status":"fixture-accepted"}


class FixturePeer:
    def __init__(self):
        self.accepted={}
        self.effects=0

    def simulate(self, request):
        require(type(request) is dict and set(request)==set(REQUEST))
        require(canonical(request)==canonical(REQUEST))
        key=request["request_id"]
        if key not in self.accepted:
            self.effects+=1
            self.accepted[key]=signed("receipt",receipt())
        return self.lookup(key)

    def lookup(self, key):
        require(key in self.accepted)
        # Return independent copy: caller mutation cannot mutate stored receipt.
        return json.loads(canonical(self.accepted[key]))


def qualify(identity_envelope, acceptance, replay, lookup, *, now=NOW,
            nonce=NONCE, conflict_refused=False, effect_count=0):
    p=identity_envelope.get("payload") if type(identity_envelope) is dict else None
    require(type(p) is dict and type(now) is int and type(p.get("issued")) is int)
    require(type(nonce) is str and nonce==NONCE and p["issued"]<=now<=p["issued"]+60)
    verify(identity_envelope,"identity",identity(nonce,p["issued"]))
    for item in (acceptance,replay,lookup):
        verify(item,"receipt",receipt())
    require(canonical(acceptance)==canonical(replay)==canonical(lookup))
    require(conflict_refused is True and type(effect_count) is int and effect_count==1)
    decision=evaluate(action="simulate",classification="SYNTHETIC_ONLY",active=True,
                      binding_valid=True,history_valid=True,human_approved=True,duplicate_clear=True)
    require(decision.permitted and not decision.posting_authority)
    return {"schema":"PhiXi.FirstHandshake.Qualification.v1",
            "classification":"SYNTHETIC_ONLY","fixture_identity_verified":True,
            "fixture_receipt_binding_verified":True,"fixture_replay_verified":True,
            "fixture_conflict_refused":True,"fixture_lookup_verified":True,
            "simulated_effects":effect_count,"live_identity_verified":False,
            "live_transport_ready":False,"posting_authority":False,"transmitted":False,
            "outstanding_live_gates":list(LIVE_GATES)}


def run_fixture():
    peer=FixturePeer()
    acceptance=peer.simulate(REQUEST)
    replay=peer.simulate(REQUEST)
    try:
        peer.simulate({**REQUEST,"text":"changed"})
    except ValueError:
        conflict=True
    else:
        conflict=False
    return qualify(signed("identity",identity()),acceptance,replay,
                   peer.lookup(REQUEST["request_id"]),conflict_refused=conflict,
                   effect_count=peer.effects)


if __name__=="__main__":
    print(json.dumps(run_fixture(),indent=2))
