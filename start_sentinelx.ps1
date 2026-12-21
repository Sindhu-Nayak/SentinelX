# SentinelX One-Click Launcher (Windows 11 PowerShell, Offline-Ready)
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$PythonExe = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    throw "Python virtual environment not found at $PythonExe"
}

$Port = 8000
$Url = "http://127.0.0.1:$Port"

Write-Host ""
Write-Host "=====================================================" -ForegroundColor Cyan
Write-Host "  SENTINELX // TACTICAL SOC COMMAND CENTER (OFFLINE)" -ForegroundColor Cyan
Write-Host "=====================================================" -ForegroundColor Cyan
Write-Host "  URL:  $Url" -ForegroundColor Green
Write-Host "  Stop: Press Ctrl+C in this window" -ForegroundColor DarkGray
Write-Host ""

# Open default browser automatically after server starts listening
Start-Job -ScriptBlock {
    param($TargetUrl)
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $r = Invoke-WebRequest -Uri "$TargetUrl/api/health" -UseBasicParsing -TimeoutSec 2
            if ($r.StatusCode -eq 200) {
                Start-Process $TargetUrl
                return
            }
        } catch {
            Start-Sleep -Milliseconds 400
        }
    }
} -ArgumentList $Url | Out-Null

& $PythonExe -m uvicorn backend.app.main:app --host 127.0.0.1 --port $Port
