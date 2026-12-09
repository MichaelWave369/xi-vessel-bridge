# Synthetic-only companion. No network or credentials.
$ErrorActionPreference = 'Stop'
& py -3 -E -s (Join-Path $PSScriptRoot '..\reference\python\xi_first_passage.py')
exit $LASTEXITCODE
