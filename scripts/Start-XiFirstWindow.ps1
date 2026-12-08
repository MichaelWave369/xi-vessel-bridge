# Separate desktop process; no credential or endpoint access.
param([switch]$AuthorizeLocalLedger, [switch]$ObserverStopped, [switch]$Qualification, [switch]$RecoverWal)
$ErrorActionPreference = 'Stop'
if ($AuthorizeLocalLedger -ne $ObserverStopped) { throw 'Separate local ledger authorization and stopped observer required.' }
if ($AuthorizeLocalLedger -and $Qualification) { throw 'Qualification is synthetic only.' }
$runner = Join-Path $PSScriptRoot '..\reference\python\xi_first_window.py'
$flags = @()
if ($AuthorizeLocalLedger) { $flags += '--authorize-local-ledger'; $flags += '--observer-stopped' }
if ($Qualification) { $flags += '--qualification' }
if ($RecoverWal) { $flags += "--recover-wal" }
& py -3 -E -s $runner @flags
exit $LASTEXITCODE
