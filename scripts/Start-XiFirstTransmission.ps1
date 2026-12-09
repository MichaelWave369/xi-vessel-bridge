# Synthetic-only rehearsal; no live transport.
$ErrorActionPreference = 'Stop'
& py -3 -E -s (Join-Path $PSScriptRoot '..\reference\python\xi_first_transmission.py')
exit $LASTEXITCODE
