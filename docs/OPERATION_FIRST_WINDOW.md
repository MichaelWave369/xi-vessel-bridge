# Grand Roundtable R1.1 — First Window

Base: merged R1.0 (00f5111). The existing Observer and transport are unchanged.
The companion is a separate native Tk desktop process, not a webview or an Office
IPC command. It has no network client, credential reader, POST, memory or inference
interface. The PhiMadaPrime desk provides only launch instructions; it receives no
private content. There is no export control. This is process separation, not an OS
sandbox: screenshots, privileged inspection, OS paging and manual transcription
are outside its guarantees.

## Synthetic qualification (no key)
From the reviewed bridge checkout in PowerShell:
```powershell
py -3 -m unittest discover -s tests -p "test_xi_first_window.py" -v
powershell -NoProfile -File .\scripts\Start-XiFirstWindow.ps1 -Qualification
powershell -NoProfile -File .\scripts\Start-XiFirstWindow.ps1
```
Requires Python 3 with sqlite3.deserialize and Tk (standard Windows python.org
installation). Verify two synthetic messages, one carry version, one observation,
separate tabs, navigation and close. The injected instruction is displayed as plain
escaped JSON; do not follow it. The qualification receipt contains counts and
booleans only. No receipt is emitted for actual ledger contents.

## Future local access — NOT AUTHORIZED by R1.1 development
Only after separate explicit local authorization, stop every Observer process,
verify the existing directory ACL is restricted to the current user and SYSTEM,
and ensure no WAL/SHM/journal sidecars exist. Do not delete sidecars or checkpoint
manually to bypass refusal. Do not run the observer concurrently. Then use
`Start-XiFirstWindow.ps1 -AuthorizeLocalLedger -ObserverStopped` locally.
The only admitted actual location is the existing LOCALAPPDATA/Phi369/XiLivingSeat/
observer.sqlite. Do not share screenshots, records, paths, digests or credentials.

The reader requires a cold checkpointed image <=64 MiB, rejects reparse points
and sidecars, reads twice and compares bytes and metadata, then deserializes
into memory with query_only and trusted_schema disabled. No SQLite connection
touches the source. The snapshot validates physical integrity, table/column
layout, payload fingerprints, observation provenance, ordered cursor chain and
cross-ledger coverage. The original page digest is not independently reconstructable
because latest_id and has_more were not persisted; only digest shape is checked.
Author identity remains unverified. Concurrent writers are unsupported; the
stopped-observer switch is an operator attestation, not an OS lock.

## R1.2 — WAL recovery (explicit opt-in)

The original cold-reader mode remains unchanged. Recovery reads the database,
WAL and SHM twice, checking size, identity, timestamps and byte equality. It
validates SQLite WAL version, page size, frame salts and rolling checksums;
replays committed transactions only into memory; ignores a valid uncommitted
tail; and applies the existing ledger integrity/provenance checks. SHM is never
used as authoritative data. No source file is opened by SQLite, copied to disk,
checkpointed or deleted. Each source file and reconstructed database is bounded
to 64 MiB. Torn frames, stale salts, missing SHM and checksum errors refuse;
this is intentionally not a general-purpose SQLite forensic recovery utility.
Checksums are corruption checks, not cryptographic source authentication.
Double reads cannot prove writer exclusion: the Observer must remain stopped.

Synthetic qualification, from the reviewed merged checkout:
```powershell
py -3 -m unittest discover -s tests -p "test_xi_wal_snapshot.py" -v
powershell -NoProfile -File .\scripts\Start-XiFirstWindow.ps1 -Qualification -RecoverWal
powershell -NoProfile -File .\scripts\Start-XiFirstWindow.ps1 -RecoverWal
```
Expect nine tests, two messages, one carry version, one observation, and
wal_recovery true. No actual ledger access is authorized by development.

For a separately authorized actual viewing session, verify restricted ACLs on
all three files and their directory, ensure no Observer or other SQLite
connection is running, and record SHA256 and lengths of all three originals
locally before and after. Never print hashes or private content. Use
`Start-XiFirstWindow.ps1 -AuthorizeLocalLedger -ObserverStopped -RecoverWal`.
Expected prior counts are operator-side checks, not hardcoded admission rules.
If refusal occurs, stop; do not checkpoint or delete sidecars. Page digest
reconstruction and stable author identity remain unresolved.
