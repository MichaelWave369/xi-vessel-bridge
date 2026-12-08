# First Voice R1.1 — independent synthetic governance

A private architecture review informed the separation of data routing,
human approval and execution authority. No private source is redistributed,
no private dependency is imported, and no production authorization broker
is integrated. The new local policy admits only an exact synthetic simulation
with active session, valid binding, consistent decision history, recorded
approval and duplicate clearance. Unknown/non-boolean inputs deny. All
results explicitly deny posting authority. The checks execute inside the
existing SQLite transaction; the decision history must match the exact
state progression before approval or simulation. Existing R1.0 digest domain
and database schema remain unchanged; historical approvals remain rehearsal
approvals only. Governance decision metadata is recomputed on each simulation,
not an authenticated third-party receipt.

Run the two synthetic suites and the full regression suite:
```powershell
py -3 -m unittest discover -s tests -p "test_xi*voice*.py" -v
py -3 -m unittest discover -s tests
powershell -NoProfile -File .\scripts\Start-XiFirstVoice.ps1
```
Follow R1.0 local qualification, checking governance_decision SIMULATION_ONLY
and posting_authority false; repeat simulation and restart. Native Windows
qualification remains outstanding. No credentials, real room text or live
ledger may be used. No network, inference, hardware control or export.
