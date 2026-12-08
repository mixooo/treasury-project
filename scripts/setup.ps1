# Fresh setup for the Treasury Project (PowerShell, from D:\TreasuryProject).
# Deletes all old keys/shares/state, then creates everything from scratch.
# Usage:  .\scripts\setup.ps1 [-T 3] [-N 5]
param([int]$T = 3, [int]$N = 5)

$ErrorActionPreference = "Stop"
$py = ".\.venv\Scripts\python.exe"

Write-Host "== Fresh start: removing runtime/ ==" -ForegroundColor Cyan
if (Test-Path runtime) { Remove-Item runtime -Recurse -Force }

Write-Host "== Founder key ==" -ForegroundColor Cyan
& $py -m treasury.founder init

Write-Host "== Server and member key pairs ==" -ForegroundColor Cyan
& $py -m treasury.server keygen
for ($i = 1; $i -le $N; $i++) { & $py -m treasury.member keygen --name "M$i" }

Write-Host "== Certificates (signed by the founder) ==" -ForegroundColor Cyan
& $py -m treasury.founder certify --n $N

Write-Host "== Shares, commitments and the encrypted vault (t=$T, n=$N) ==" -ForegroundColor Cyan
& $py -m treasury.founder deal --t $T --n $N --vault vault_treasure.txt

Write-Host "== Setup complete. Start the server with: ==" -ForegroundColor Green
Write-Host "   $py -m treasury.server run"
