# Operation First Contact — read-only discovery candidate

Base: `94fca2d799e6e360b990539e40cd5366e100ca32` (merged First Seat #37).
Replacement credential custody is operator-owned; user reports original revoked.
No real endpoint, secret, room content, model, or live permission was tested.

## WaveLab Windows runbook

After independent review and explicit authorization, in an ordinary interactive
PowerShell console in a reviewed checkout of this revision, run:

```powershell
py -3 reference/python/xi_first_contact.py --live-read --old-key-revoked
```

Enter only the replacement key in the masked prompt. Do not use a command
argument, environment variable, transcript, screenshot, IDE console, remote
execution service, or chat for the key. The CLI refuses noninteractive input and
unmasked getpass fallback. Neither flag by itself is sufficient. If Python is
unavailable, stop rather than automatically installing anything. Default one
GET with limit 5, after 0. The operator may select up to three pages with
`--pages 3`, or an explicitly selected nonnegative cursor with `--after`.
Pages stop on unknown cursor schema, no more, no advance, or inconsistent
latest/next ordering. There is no automatic retry. No POST implementation.

The result shows field names/types, page event count, cursor comparisons and
possible Phi display-name fields, not actual message text, numeric IDs, cursor
values, credentials or other scalar content. Arbitrary JSON keys can themselves
contain private data, even if they look like ordinary identifiers. Review locally
before sharing; redact any dynamic/private field names. Do not redirect raw
responses or use developer debugging/tracing. No raw response is stored by
this client. Raw JSON exists transiently in process memory; Python cannot
guarantee zeroization or protect against OS-level inspection, crash dumps,
or a compromised host. No raw response is shipped in the repository.

A successful GET does not establish stable author identity, independent
partner identity or POST authority. Ask the partner to confirm the stable
author/seat field, pagination semantics and whether the observed Phi display
field is reserved/authenticated. No self-reply gate is promoted by heuristics.

## Transport and limits

Direct standard-library HTTPS connection to fixed room.xi-field.com:443,
fixed /table-seat/phi/events route with numeric query parameters only. TLS
certificate and hostname validation use the platform's default trust store,
TLS 1.2 minimum; no custom CA or certificate pinning is claimed. Refuses TLS session-key logging. No proxy
configuration is consumed, no redirect followed, no POST, no retries.
Only HTTP 200 JSON with identity encoding, bounded 512 KiB body, duplicate JSON
key rejection, finite JSON constants, bounded shape depth and object width.
Socket timeout 10 seconds is not a total wall-clock deadline; DNS and slow
streaming can extend the run. No egress firewall or OS-level process isolation
is implied. Generic failures omit response bodies and exception details.

## Synthetic qualification

```sh
python -m unittest discover -s tests -p test_xi_first_contact.py -v
python -m unittest discover -s tests -q
```

The HTTPS connection is mocked in the new tests. This verifies request
construction, response policy and reporting, not actual TLS connectivity,
Windows getpass behavior or server compatibility. Live discovery is a separate
local operator action. Existing First Seat adapter and all prior gates unchanged.
