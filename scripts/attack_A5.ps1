# A5 (mandatory): cheating member, missing decryption proof.
# Weak: M3 sends d_3 * g; the vault does not open and nobody can tell who cheated.
# Secure: M3's proof fails, the server rejects it, and the vault opens with M4.
$ErrorActionPreference = "Stop"
$py = ".\.venv\Scripts\python.exe"

function Start-Bg($arglist, $out) {
    Start-Process $py -ArgumentList $arglist -WorkingDirectory (Get-Location) `
        -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError "$out.err"
}

& .\scripts\setup.ps1 | Out-Null

Write-Host "`n===== A5 WEAK: --weak no-proof =====" -ForegroundColor Yellow
$srv = Start-Bg @('-m','treasury.server','run','--weak','no-proof') 'runtime\A5w_server.txt'
Start-Sleep 2
foreach ($m in 'M1','M3','M5') { & $py -m treasury.member register --name $m | Out-Null }
& $py -m treasury.member open-vault --name M1 | Out-Null
& $py -m treasury.member decrypt --name M1 --job 1 --weak no-proof | Out-Null
& $py -m treasury.member decrypt --name M3 --job 1 --weak no-proof --cheat | Out-Null
& $py -m treasury.member decrypt --name M5 --job 1 --weak no-proof | Out-Null
Stop-Process -Id $srv.Id -Force
Write-Host "Server log (vault did not open, cheater unknown):" -ForegroundColor Cyan
Get-Content runtime\logs\server.log | Select-String 'no-proof|DID NOT OPEN' | Select-Object -Last 4

Write-Host "`n===== A5 SECURE (no flag): M3's proof rejected, open with M4 =====" -ForegroundColor Green
& .\scripts\setup.ps1 | Out-Null
$srv = Start-Bg @('-m','treasury.server','run') 'runtime\A5s_server.txt'
Start-Sleep 2
foreach ($m in 'M1','M3','M4','M5') { & $py -m treasury.member register --name $m | Out-Null }
& $py -m treasury.member open-vault --name M1 | Out-Null
& $py -m treasury.member decrypt --name M1 --job 1 | Out-Null
& $py -m treasury.member decrypt --name M3 --job 1 --cheat | Out-Null
& $py -m treasury.member decrypt --name M5 --job 1 | Out-Null
& $py -m treasury.member decrypt --name M4 --job 1 | Out-Null
Stop-Process -Id $srv.Id -Force
Write-Host "Server log (M3 rejected, vault opens with M1, M4, M5):" -ForegroundColor Cyan
Get-Content runtime\logs\server.log | Select-String 'proof FAILED|VAULT OPENED' | Select-Object -Last 2
