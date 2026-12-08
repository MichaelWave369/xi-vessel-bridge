# Synthetic-only companion; no actual ledger or transport.
$ErrorActionPreference = 'Stop'
& py -3 -E -s (Join-Path $PSScriptRoot '..\reference\python\xi_first_voice.py')
exit $LASTEXITCODE
