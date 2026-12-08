# A1 (mandatory): unsigned handshake, man in the middle.
# Weak: Mallory on port 6000 reads M1's login and requests in clear.
# Secure: M1 rejects the handshake (server signature missing).
$ErrorActionPreference = "Stop"
$py = ".\.venv\Scripts\python.exe"

function Start-Bg($arglist, $out) {
    Start-Process $py -ArgumentList $arglist -WorkingDirectory (Get-Location) `
        -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError "$out.err"
}

& .\scripts\setup.ps1 | Out-Null

Write-Host "`n===== A1 WEAK: --weak unsigned-handshake =====" -ForegroundColor Yellow
$srv = Start-Bg @('-m','treasury.server','run','--weak','unsigned-handshake') 'runtime\A1w_server.txt'
Start-Sleep 2
& $py -m treasury.member register --name M1 --weak unsigned-handshake | Out-Null
$mal = Start-Bg @('-m','treasury.mallory','A1') 'runtime\A1w_mallory.txt'
Start-Sleep 2
& $py -m treasury.member spend --name M1 --amount 50 --reason pizza --mode noninteractive --port 6000 --weak unsigned-handshake | Out-Null
Start-Sleep 1
Stop-Process -Id $mal.Id -Force; Stop-Process -Id $srv.Id -Force
Write-Host "Mallory's log (she read everything):" -ForegroundColor Cyan
Get-Content runtime\logs\mallory.log | Select-String 'A1:'
Write-Host "But the signed request still landed unchanged:" -ForegroundColor Cyan
Get-Content runtime\logs\server.log | Select-String 'added to ledger' | Select-Object -Last 1

Write-Host "`n===== A1 SECURE (no flag): M1 rejects Mallory =====" -ForegroundColor Green
$srv = Start-Bg @('-m','treasury.server','run') 'runtime\A1s_server.txt'
Start-Sleep 2
$mal = Start-Bg @('-m','treasury.mallory','A1') 'runtime\A1s_mallory.txt'
Start-Sleep 2
try { & $py -m treasury.member spend --name M1 --amount 50 --reason pizza --mode noninteractive --port 6000 | Out-Null } catch {}
Start-Sleep 1
Stop-Process -Id $mal.Id -Force; Stop-Process -Id $srv.Id -Force
Write-Host "M1's log (the check that stops her):" -ForegroundColor Cyan
Get-Content runtime\logs\M1.log | Select-String 'signature on|STOPPED' | Select-Object -Last 2
