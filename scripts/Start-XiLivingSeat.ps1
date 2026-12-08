# No credentials in arguments or environment. Explicit local authorization required.
param([switch]$AuthorizeLiveRead, [switch]$OldKeyRevoked, [switch]$AuthorizeLocalRetention)
$ErrorActionPreference = 'Stop'
if (-not ($AuthorizeLiveRead -and $OldKeyRevoked -and $AuthorizeLocalRetention)) {
    throw 'Separate live read and local retention authorization required.'
}
$runner = Join-Path $PSScriptRoot '..\reference\python\xi_living_seat.py'
& py -3 $runner --live-read --old-key-revoked --authorize-local-retention
exit $LASTEXITCODE
