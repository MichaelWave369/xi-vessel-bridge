# Operation First Presence — observed schema, offline qualification

Base: 219afe7c85ba8caddf95e4dfad375fb47d8195cc (merged First Contact #38).

The operator supplied a sanitized PhiXi.FirstContact.Structure.v1 report from
WaveLab. It showed messages (not events), body (not text), id, author, created,
source, reply_to, reactions, and return_context with carry cards and return_path.
The reported cursor advanced, next was less than latest, and has_more was true.
This is operator-supplied structural evidence, not independently captured traffic.
No private values or actual response are included here.

## Implementation and boundaries

- Preserve the legacy synthetic First Seat adapter; add a separate Observer
  with the observed envelope. First Contact counts messages, with legacy events
  fallback, and checks possible display fields from the selected array.
- SQLite WAL / synchronous FULL: cursor, message rows, carry versions and
  observation provenance commit in one transaction. Failed or stale pages
  roll back entirely. Message IDs and content digests bind immutable messages;
  changed carry content with the same record_id produces a new version, never
  overwrites an earlier version. Per-page observation records bind message IDs,
  canonical page digest, original context and explicit untrusted provenance.
- The return_path values are stored as inert metadata, never resolved or executed.
  No model, shell, memory importer, POST, credential prompt or network transport
  is available through Observer. Only the exact synthetic reader class is admitted.
- Runtime: one to twenty polls per invocation, 5–60 seconds between polls,
  up to 200 messages and 200 cards, 512 KiB canonical page cap, 1,000 committed
  observations per database. Stop on invalid page, error or pause marker;
  check marker before fetch and again inside the transaction. A marker arriving
  after the last check can race with commit; this is not an OS-enforced stop.
  An exhausted fixture is an error rather than silently inventing pages.
- Local database contains message and card content in plaintext. Use only
  synthetic data here. Real custody needs explicit consent, private fixed-drive
  storage, ACL/retention review and a separate qualified transport. SQLite
  durability is not independent power-loss certification or tamperproof storage.

## Assumptions that remain held

The structural report did not establish actual seat literals, nonempty
reactions/unavailable item types, stable author identity, timestamp units or
cursor edge semantics. Candidate requires synthetic seat "Phi", exact field
sets, strictly increasing integer message IDs, next equal to last message ID
(or prior cursor on empty page), and has_more equivalent to next < latest.
It refuses nonempty reactions/unavailable until their schema is confirmed.
A nullable or integer reply_to is a provisional extension. Carry revisions are
content-addressed; no semantic meaning is assigned to status or record IDs.
No identity is promoted, no automatic memory admission, no posting. The
persistent observer is fixture-qualified, not yet wired to live GET: separate
authorization and verified edge/identity semantics are required for deployment.

## Qualification

Run:
```sh
python -m unittest discover -s tests -p test_xi_first_presence.py -v
python -m unittest discover -s tests -q
```

All fixtures are invented from the field structure, not actual room content.
Tests cover discovery count, restart, carry revision history, malformed page
refusal, SQL failure rollback, pause, polling limits, inert paths, cursor/type
refusal, unknown reaction shapes, idle polling and transport rejection.
