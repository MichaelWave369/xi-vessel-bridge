# Operation First Transmission R1.0

Offline candidate only. The qualified First Voice ledger remains stopped and
untouched. This is NOT a live adapter, real identity verification, production
authorization, or evidence of delivery. Independent synthetic approval gate
reused from First Voice; private governance architecture reviewed for separation
of routing and authority, no private source redistributed.

Fixed invented seat, target and message; canonical digest binds the complete
fixture. Human approval must match the digest. Durable reservation commits before
a single simulated peer effect. An interrupted attempt remains uncertain;
reconciliation checks the exact local simulated peer digest without repeating
the effect. Missing receipt remains uncertain indefinitely. Duplicate attempts
refuse. Persistent stop blocks approval, attempt and reconciliation. SQLite
schema, history and integrity checked; this is not a tamper-proof or signed
ledger. The simulated peer shares the local database; no independent remote
witness or real transport semantics are claimed.

## WaveLab qualification (synthetic only)
Use a reviewed merged checkout; no administrator or credentials required.
Run:
```powershell
py -3 -m unittest discover -s tests -p "test_xi_first_transmission.py" -v
py -3 -m unittest discover -s tests
$store = Join-Path $env:LOCALAPPDATA "Phi369\XiFirstTransmissionSynthetic"
New-Item -ItemType Directory -Force -Path $store | Out-Null
icacls $store
```
Verify private custody before launching:
```powershell
powershell -NoProfile -File .\scripts\Start-XiFirstTransmission.ps1
```
Each launcher invocation accepts one command and exits. First SIMULATE must
refuse; then APPROVE SYNTHETIC; then SIMULATE (uncertain, one simulated receipt);
repeat SIMULATE (refused); RECONCILE (confirmed); repeat RECONCILE (same report);
STOP (terminal); simulate/reconcile after restart must refuse. EXIT reports only.
Do not reset or delete ledger. No private content or credentials may be entered.
No live identity, posting authorization, endpoint verification or actual
transmission is available. A separate review and authorization are required
before implementing/activating any real transport.
