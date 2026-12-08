# Operation Living Seat — qualification candidate

Base: merged First Presence #39. No live request, credential entry or room content
was used during development. The prior discovery's structural report is the only
contract evidence. All POST endpoints and model/memory integrations remain disabled.

## WaveLab operator procedure (only after separate authorization)

Use a reviewed checkout on Windows with Python 3 and an interactive console.
Verify the replacement credential was issued after revocation. Confirm the
current user owns the local profile directory, has restricted NTFS ACLs, and
that the directory is not synchronized, shared, backed up remotely or redirected.
Local database and WAL contain private plaintext; do not attach or publish them.
The flags are operator attestations, not cryptographic authorization.

From the repository root, after explicit authorization:
```powershell
powershell -NoProfile -File .\scripts\Start-XiLivingSeat.ps1 -AuthorizeLiveRead -OldKeyRevoked -AuthorizeLocalRetention
```
Enter the replacement credential only at the masked local prompt. No key in
arguments, environment, files or logs. Do not use a transcript/debugger.
The worker uses the existing fixed-host TLS discovery transport (GET only,
limit 5, timeout 10s, no proxy/redirect/retry); max 20 polls, at least 5 seconds
between completed requests. The supervisor starts a 300-second monotonic budget
after credential entry, terminates its own worker if the deadline or pause is
observed, and waits for process exit. OS scheduling/process-start/kill latency
is not a real-time guarantee. SQLite transactions recover on restart.

Pause/emergency stop from a second local PowerShell console:
```powershell
New-Item -ItemType File -Force "$env:LOCALAPPDATA\Phi369\XiLivingSeat\PAUSED"
```
Ctrl+C also stops the supervisor, which terminates its worker in finally.
A request or commit already in progress may finish before the stop is observed.
Remove the marker only after reviewing the cause and separately authorizing
another bounded run; the cursor resumes from the committed database. The
Windows byte-range lock prevents simultaneous launcher sessions for this profile.
Never delete the database to bypass schema or provenance refusal.

## Qualification evidence

The report prints only a fixed schema name, completed poll count and stop reason,
with posting authority and stable author identity explicitly false. Errors
print a generic refusal; the report intentionally excludes raw schema keys,
values, IDs, hashes, timestamps and private context. Review before sharing.
A supervisor-forced termination may produce only a generic stop notice; inspect
local SQLite recovery before another run. The strict First Presence schema is
provisional: literal Phi seat, empty reaction/unavailable arrays, ordered IDs,
and cursor relation assumptions may differ on actual pages; refuse rather than
advance. No self-author identity is established and no reply is possible.

Synthetic tests cover restart, duplicate refusal, carry separation, malformed
schema, transport failure, pause before/during fetch, deadline admission,
provenance isolation, inert injection and authorization before prompting.
Windows ACLs, launcher behavior, worker termination timing and actual endpoint
schema must still be qualified locally. No live authorization is implied by CI,
this PR, merging, or this document.
