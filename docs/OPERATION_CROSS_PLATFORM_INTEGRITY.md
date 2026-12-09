# Cross-platform Integrity R1.0

WaveLab Python 3.14: First Transmission focused tests 10/10; full suite
449 run, 63 errors, one failure and one skip. Qualification held.

Repairs: explicitly close SQLite connections after their transaction scopes
in R16, two-house, fault count and Roundtable fixture readers; close loopback
HTTP error responses; use UTF-8 for test text reads; use binary descriptor
mode for raw Ed25519 seed reads/writes; preserve hashed capsule bytes via
path-specific Git attributes. The private-key fixture includes CR/LF and
Ctrl-Z bytes deterministically. Existing security assertions and test counts
remain intact. No live Xi network, credentials or actual Observer ledger used.
Existing simulated loopback tests are unchanged in authority.

Local Linux: 449/449 passed. Windows remains unverified until CI and WaveLab
rerun. CI matrix adds Windows/Linux Python 3.12/3.14 full suite.

On WaveLab use a fresh checkout in a new directory after merging to avoid
retaining prior checkout's CRLF capsule. Do not change global Git settings
or edit any ledger. Install existing test dependencies if needed, then run
the full suite. A platform-specific skip is acceptable only if explicitly
accounted for; any errors/failures hold qualification.
