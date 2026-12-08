# Grand Roundtable R1.0 synthetic fixture contract

Based on merged Living Seat #40 (4e6b151). Run
`python reference/python/xi_roundtable_fixture.py` to regenerate the deterministic
contract from a synthetic Observer, temporary SQLite database and independent
query-only reopen. No actual room database, credential, transport or operator
input is accepted. Return routes remain inert. Schema is
PhiXi.GrandRoundtable.Synthetic.v1; all posting, inference and memory promotion
authority is false. The fixture includes a deliberately hostile synthetic
message to qualify plain-text display and denied routing.

The companion PhiMadaPrime draft pins the exact fixture bytes. No private
qualification counts or data are published. 408/408 Python regressions passed,
including the existing 405 and three new synthetic replay/provenance tests.
