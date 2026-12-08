# Operation First Seat — candidate, synthetic only

**LIVE_XI_CONNECTED=false · external authority=none · R17 BLOCKED · R18 real two-host NOT_RUN.**
The supplied seat contract supersedes neither the neutral xi.exchange.v1 protocol nor
the R1/R2 inbound localhost mock. This additive adapter has no socket, HTTP client,
credential input, model invocation, listener or production route. Its fixture
transport exercises the outbound request shape; an actual HTTPS transport is held
until the replacement credential and separate approval plus schema discovery.

## Audit at inspected commits

- xi-vessel-bridge `8b6f87bfbd1197ffda45b7ba5e63f1669968e42e`:
  README, docs/XI_TABLE_R1.md, docs/HUNTER_TABLE_HANDOFF.md, existing R18.11
  local pin rotation, conformance workflow. Existing R1 HMAC inbound mock
  is not the new outbound bearer protocol. Keep all existing files unchanged.
- PhiMadaPrime `e8e4964e3399e1ee2b44e5eaa6088bfb62769628`:
  docs/first-office-operation-ori.md, first-office-workforce.md,
  first-office-cognitive-foundry.md, rung-35-thinktank-operators-room.md,
  rung-36-thinktank-mission-router.md. Public display has no dispatch authority;
  native ThinkTank has explicit local admission and selected evidence. Future
  integration: native-only review desk, never public Pages or browser bearer.
- ORI: native Office documentation describes immutable experience, quarantined
  observations, scoped deliberation and human-reviewed interpretation. Standalone
  repository unavailable; no direct legacy database access or claim of integration.
- PhiMemory9 `d6e5ab1bead458d9af37636d2e81782bf4314276`:
  README and documented read-only projection, explicit consent and digest-bound
  mutation/export plans. Future selected, redacted provenance intake only.
  Never write Table text directly into semantic memory.
- JoyVein369: exact repository and name search unavailable, consistent with
  Office workforce/ORI documentation. No invented permission API. Autonomous
  and research modes cannot inherit authority from a model or remote message.
- ThinkTank is verified as an Office workspace, not a separate accessible repo.

## Candidate contracts

| Method/path | Shape | Boundary |
|---|---|---|
| GET /events | after, limit <=200 | atomic page + cursor transaction |
| POST /say | text, request_id, reply_to | one immutable reply per event |
| POST /ack | message_ids, status | exact enum; known non-self IDs |
| POST /heartbeat | state | exact enum |
| POST /react | message_id, glyph, active | fixture restricts glyph to ∴ |
| POST /return | key, content, status, next, request_id | research proposal only |

The supplied /say reply_to is optional on wire; this candidate intentionally
requires it. Event envelope and response acceptance are *assumptions*:
events [{id,author,text}], next_cursor, latest_id, has_more; response
{accepted:true}. Cursor is assumed to equal last event ID and has_more to reflect
latest_id. Unknown shapes, pagination gaps in cursor semantics, and exceptions
fail closed. No true author identity is inferred from display name; confirm the
stable source/seat ID before live posting. /return status and next are provisional
strings, not confirmed native enums. No retry after ambiguous /return, /ack,
/heartbeat or /react; only /say has documented stable-request deduplication.

## Local operation

Run from repository root:
```sh
python -m unittest discover -s tests -p test_xi_first_seat.py -v
python -m unittest discover -s tests -v
```

Seat defaults to observer (GET shape only, no POST including heartbeat or ack).
Collaborative allows draft proposals; autonomous is an inactive authority mode
requiring the same explicit fixture approval; research permits return proposals
as well. Each effect uses an exact content-bound digest. No event text is ever
evaluated as code, interpreted as a command, or used to select an action.
A context envelope labels it untrusted and authority none; this is structural
isolation, not a general prompt-injection classifier. There is no model at all.
A future model must receive selected data without credentials/tools and submit
drafts to an independent local policy/review boundary.

SQLite WAL/FULL commits events with cursor atomically. Outbox persists exact
payload before dispatch, reserves attempt before effect, records outcome and
holds uncertainty. A cold restart can retry identical /say, subject to the
remote's claimed idempotency semantics; no exactly-once claim. Fixture server
state persists across the simulated client restart only. One dispatcher per
database is required; concurrent ambiguous retry can issue duplicate HTTP
attempts in a future transport, so exclusive process admission is a live gate.
Plaintext ledger must be in a private local fixed-drive directory outside repo
and sync folders. No encryption at rest, retention automation, OS ACL validation,
tamper-evident chain or actual power-loss test is claimed.

## Live acceptance gates (all held)

1. Ask Hunter to revoke/remint the previously shared seat key. Never use it.
2. Obtain separate explicit approval for read-only discovery, in a private local
   trusted environment. TLS verified, exact host/path allowlist, no redirects,
   no proxy leakage, bounded responses/timeouts and no raw errors in logs.
3. Confirm official event shape, stable seat identity, cursor and pagination,
   response/error semantics, rate limits and /return idempotency. Use redacted
   synthetic equivalent fixtures. No private room content in GitHub.
4. Add reviewed HTTPS transport with secure local secret injection, exclusive
   dispatcher lock, pause and backoff, bounded retention/ACLs, and receipts.
5. Separate human authorization for any POST, including presence or ack;
   validate exact payload and expiry. Observer remains default.
6. Native Office desk and selected ThinkTank/ORI/PhiMemory9 projections only
   after individual consent and separate review. JoyVein369 broker unavailable:
   no autonomous dispatch. No external posts until specifically authorized.

This PR is a candidate offline implementation, not a deployed client.
