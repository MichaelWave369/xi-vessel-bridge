# Operation First Voice R1.0

Base: dce3056 (merged WAL recovery). First Seat transport simulator and First
Sight reader are unchanged. First Voice is a separate native Tk companion,
using only the two compiled synthetic Grand Roundtable messages. It never
opens the actual Observer ledger or imports the live transport. No POST,
network, credentials, inference, memory promotion or export implementation.

JoyVein369 exact repository clone and README fetch failed; installed repository
name search returned no matches. Existing Office documentation likewise reports
no accessible broker. The local policy is explicitly
LOCAL_SYNTHETIC_ONLY_JOYVEIN_UNAVAILABLE, not a JoyVein grant. Real author
identity remains unverified; fixture IDs are not live identities.

Drafts are immutable; edits require a new draft. Exact payload and fixture
fingerprint are bound to a digest. Human approval/rejection is recorded
transactionally with the digest. Simulate is separate, requires approval, and
writes one receipt per fixture reply under a unique constraint. Repeated exact
simulation returns the same receipt; competing drafts refuse. Persistent stop
is terminal. The separate SQLite database records draft, decision and receipt
history. It is not a cryptographic audit log against a malicious local user.

## Windows synthetic qualification

Use reviewed checkout and normal PowerShell. No key needed.
```powershell
py -3 -m unittest discover -s tests -p "test_xi_first_voice.py" -v
powershell -NoProfile -File .\scripts\Start-XiFirstVoice.ps1
```
Expect ten tests. Enter ONLY invented synthetic text, select fixture ID 1,
create draft, inspect exact payload, try Simulate before approval (refusal),
approve, simulate, repeat (same receipt), restart to confirm persistence.
Select fixture ID 2, create and reject a second draft; simulation refuses.
Emergency stop persists across restart; use it last. Do not manually remove
the stop or edit the database.

The companion uses LOCALAPPDATA/Phi369/XiFirstVoiceSynthetic/voice-synthetic.sqlite
only; the existing Observer directory is never selected. Verify this directory
is private before using it; the synthetic data is not secret, and no actual
room data should be typed or pasted. No new OS sandbox or ACL changes. No
actual ledger or real posting activation exists in this release.
