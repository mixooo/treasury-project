# A4 (bonus): replayed login.
# Weak: Mallory replays a recorded no-nonce login; the server accepts it while M1 is not running.
# Secure: with N in the hash the server rejects the replay.
$ErrorActionPreference = "Stop"
$py = ".\.venv\Scripts\python.exe"

function Start-Bg($arglist, $out) {
    Start-Process $py -ArgumentList $arglist -WorkingDirectory (Get-Location) `
        -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -RedirectStandardError "$out.err"
}

& .\scripts\setup.ps1 | Out-Null

Write-Host "`n===== A4 WEAK: record a no-nonce login, then replay it =====" -ForegroundColor Yellow
# Server runs with unsigned-handshake (so Mallory can relay/record and later connect) and no-nonce.
$srv = Start-Bg @('-m','treasury.server','run','--weak','unsigned-handshake','--weak','no-nonce') 'runtime\A4w_server.txt'
Start-Sleep 2
& $py -m treasury.member register --name M1 --weak unsigned-handshake | Out-Null
$mal = Start-Bg @('-m','treasury.mallory','A1') 'runtime\A4w_mallory.txt'
Start-Sleep 2
& $py -m treasury.member login --name M1 --mode noninteractive --port 6000 --weak unsigned-handshake --weak no-nonce | Out-Null
Start-Sleep 1
Stop-Process -Id $mal.Id -Force
Write-Host "Mallory replays as M1 (M1 is not running):" -ForegroundColor Cyan
& $py -m treasury.mallory A4 --as M1
Stop-Process -Id $srv.Id -Force

Write-Host "`n===== A4 SECURE: N is in the hash =====" -ForegroundColor Green
# Unsigned handshake still allowed, to isolate the nonce fix: the replay gets past
# the handshake but fails because the fresh N goes into the login hash.
$srv = Start-Bg @('-m','treasury.server','run','--weak','unsigned-handshake') 'runtime\A4s_server.txt'
Start-Sleep 2
& $py -m treasury.mallory A4 --as M1
Stop-Process -Id $srv.Id -Force
Write-Host "Server log (replay rejected):" -ForegroundColor Cyan
Get-Content runtime\logs\server.log | Select-String 'login M1' | Select-Object -Last 1
