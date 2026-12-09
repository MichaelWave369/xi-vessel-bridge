# First Handshake R1.0 — offline readiness qualification

Base ad64593, Office 03a53d1. First Contact/Presence observed GET structure,
but display names and source strings are not authenticated stable author
identities. First Seat /say fixture accepted true is an assumption; actual
response/error shape, deduplication scope/retention and lookup are unknown.
First Transmission establishes only a local simulated reservation and
reconciliation, not independent remote delivery. Prior stopped ledgers are
not opened. Reviewed independent governance principles separate routing,
proposal, approval and effect; no private source or production broker
dependency. Existing read-only live clients unchanged.

This deliberately fixed synthetic challenge has an invented peer, seat,
author, target, contract digest, nonce and bounded time window. Public
deterministic Ed25519 fixture keys are NOT trusted production pins or secrets.
The simulated peer signs a receipt binding request ID, exact wire-shaped
request digest, reply target digest, author, seat and message ID. Replay
returns the same receipt; changed payload and missing receipt refuse.
The verifier checks exact schema and expected bindings, pinned synthetic
signature, freshness, signed receipt equality and simulated effect count.
This is an in-memory fixture, not independent external attestation, durable
server deduplication, a real challenge protocol or server API specification.
Fixed challenge is not a real anti-replay nonce.

Qualification:
```powershell
py -3 -m unittest discover -s tests -p "test_xi_first_handshake.py" -v
py -3 -m unittest discover -s tests
py -3 reference/python/xi_first_handshake.py
```
Expect ten focused tests and a JSON report with fixture checks true, one
simulated effect, all live authority flags false. No ledger, credentials,
network, user-provided input or private content.

## Live gates remain blocked

1. Partner-attested stable seat and author identifiers and self-reply rule.
2. Independently authenticated partner trust anchor / identity proof protocol.
3. Official /say success and error response schema, status semantics and limits.
4. Server deduplication scope, retention, exact payload comparison and conflicts.
5. Read-only delivery lookup and independent receipt binding (or explicit
   operator resolution of uncertainty; no blind retries).
6. Reviewed bounded outbound transport, credential custody, exclusive dispatcher
   and persistent stop. No production transport is added here.
7. Separate expiring exact-message human authorization, distinct from identity
   verification and read permission.

Request structural documentation from the partner without secrets or private
room content. A separate authorization is necessary before any live identity
verification, and another before posting. No synthetic result can promote
any live gate.
