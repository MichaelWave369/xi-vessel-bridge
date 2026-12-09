# First Passage R1.0 — synthetic partner contract qualification

Partner-reported source inspection and local probe, not independently verified
from WaveLab. Phi reportedly remains observer. No credentials, network,
POST operations, private ledger, or configuration change. Private governance
source is not redistributed. Prior stopped qualification ledgers are untouched.

## Reported contract and conservative subset

* Server stamps author Phi and its bridge source; caller cannot supply either.
  Display name alone is not cryptographic evidence. Bearer authenticates bridge
  access; no separate peer directory or signed Phi-seat mechanism reported.
* Health is public, returns service/status ready (shared handler); not identity.
* Events are authenticated, cursor-based, limit 1..200 (default 100), with
  message ID, author, body, created, source, reply_to, reactions, return_context.
  Reactions may contain glyph/who; return_context is not a request-ID map.
  Existing strict observer remains unchanged; newly reported shapes require
  separate read-only qualification before adopting.
* Say requires text 1..100000 chars, request ID matching [A-Za-z0-9_.:-]{1,160},
  optional reply_to (numeric strings accepted); body 1..500000 bytes.
  Local subset: nonblank text <=4096, ID <=64, mandatory positive integer
  reply_to, <=32768 serialized bytes. Fixed synthetic ID avoids hash boundary.
* Server prefixes phi: for IDs <=156; longer valid IDs hashed. Shared request
  record binds text and reply_to atomically with message, no reported expiry
  but no guaranteed retention. Same ID and payload returns original ID;
  changed text or target conflicts. No lookup by request ID in events.
* HTTP 200: id integer, already_posted strict boolean. Optional reply_check
  is informational; reported field names validated, values treated as opaque
  untrusted data (types not specified by partner). Unknown/malformed advisory
  holds uncertainty, never retries. No advisory text printed or persisted.
* Known 400 validation/observer/conflict and 401 auth are classified separately;
  502, timeout, unrecognized/malformed response are uncertain. 404 reported
  for unknown authenticated GET. No GET or POST implemented here.
* Observer guard reportedly refuses say/react/return; events/ack/heartbeat/
  health answer. Ack <=200 integer IDs, heartbeat connected/working/resting/
  offline. Existing prohibition on every live write unchanged.
* Doorway timeout reported 30s; no rate or polling interval reported. Future
  proposal: 45s socket timeout plus independently bounded overall deadline,
  single dispatcher, no redirects/proxies/retries. No actual transport or
  timeout mechanism implemented here.

## Ledger and scope

Separate fixed synthetic DB, durable reservation before fixture outcome.
Exact digest approval expires after 300s (wall clock, not trusted time);
approval and terminal outcome metadata bound to local history hashes.
Independent synthetic governance gate; no production authorization broker.
Any reserved crash remains uncertain, no retry or reset API. SQLite
transactional integrity and strict history checks are not cryptographic
protection from a malicious local administrator. Fixed synthetic fixture,
not a general-purpose posting composer. No live identity/authority claims.

## WaveLab qualification

After merge, reviewed checkout, normal PowerShell:
```powershell
py -3 -m unittest discover -s tests -p "test_xi_first_passage.py" -v
py -3 -m unittest discover -s tests
$store = Join-Path $env:LOCALAPPDATA "Phi369\XiFirstPassageSynthetic"
New-Item -ItemType Directory -Force -Path $store | Out-Null
icacls $store
powershell -NoProfile -File .\scripts\Start-XiFirstPassage.ps1
```
Verify private directory and empty first run. Each launch accepts one command.
SIMULATE ADVISORY before approval refuses; APPROVE SYNTHETIC then SIMULATE
ADVISORY within 300 seconds gives accepted, advisory true, simulated ID 2.
Repeat refuses. STOP then relaunch and challenge simulation/approval.
Do not reset ledger. Expiry, refusal, duplicate acceptance, crash, malformed
and uncertain variants exercised in isolated synthetic tests. No live
activation without separate authorization and partner-coordinated mode change.
