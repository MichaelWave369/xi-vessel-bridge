# First Crossing R1.0 — synthetic HTTPS candidate

First Passage Qualification 001 was reported passed on WaveLab; preserve its stopped ledger.
This slice uses a distinct SQLite application ID and newly generated temporary
test stores. No historical ledger migration, credential access, live endpoint,
or authorization to post. Office remains a preview and does not launch transport.

The fixed invented request travels only to IPv4 loopback (no DNS or proxy),
using a generated TLS certificate and explicit trust file, hostname/IP checks,
TLS 1.2 minimum, fixed path, no redirects, no retries, bounded body and
strict response classification. The worker has a two-second socket timeout
and four-second parent subprocess deadline (process creation itself is not
covered). The partner's reported 30-second gateway requires a different
reviewed deadline before live use. No bearer header is supported.

Approval and durable single-use reservation are reused from First Passage.
The SQLite write transaction serializes dispatch against emergency stop;
stop cannot recall bytes already sent and may wait for the bounded attempt.
A crash after reservation leaves uncertainty; there is no resume API.
There is no production launcher or live mode. The worker's internal
loopback-only test entry point is not a production authorization boundary.
A local hostile process or filesystem administrator is outside this synthetic
trust model. No claim of live identity or server retention is made.

## Qualification

CI runs the existing cross-platform regression suite, including the loopback
tests. On WaveLab, optional double-click `scripts/Qualify-XiFirstCrossing.cmd`
from a reviewed checkout with Python and OpenSSL on PATH. It runs all focused
checks in disposable stores, with no manual approvals or SQL commands.
Do not delete or reset historical ledgers. The fixed fixture is not a live
message candidate. Separate authorization and partner coordination required
before any live implementation activation.
