param(
    [string]$LabUrl = "https://labs-ggbp1.ghostgate.boo/lab"
)

$ErrorActionPreference = "Stop"
$edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if (-not (Test-Path -LiteralPath $edge)) {
    $edge = "C:\Program Files\Microsoft\Edge\Application\msedge.exe"
}
if (-not (Test-Path -LiteralPath $edge)) {
    throw "no Edge binary found"
}

$port = Get-Random -Minimum 23000 -Maximum 43000
$profile = Join-Path $env:TEMP "edge-gg-ggbp1-$PID"
$node = (Get-Command node).Source
$edgeProcess = $null

try {
    Write-Host "== launching headless Edge on CDP :$port (operator browser untouched) =="
    $edgeProcess = Start-Process -FilePath $edge -PassThru -ArgumentList @(
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--no-first-run",
        "--no-default-browser-check",
        "--remote-debugging-port=$port",
        "--user-data-dir=$profile",
        "about:blank"
    )
    for ($i = 0; $i -lt 80; $i++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$port/json/version" -TimeoutSec 2 | Out-Null
            break
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    if ($i -ge 80) { throw "CDP did not become ready" }

    & $node (Join-Path $PSScriptRoot "cdp-ggbp1-check.mjs") $port $LabUrl
    if ($LASTEXITCODE -ne 0) { throw "GGBP-1 browser regression failed with exit code $LASTEXITCODE" }
} finally {
    if ($edgeProcess -and -not $edgeProcess.HasExited) {
        & taskkill.exe /PID $edgeProcess.Id /T /F 2>$null | Out-Null
    }
    Start-Sleep -Milliseconds 300
    Remove-Item -LiteralPath $profile -Recurse -Force -ErrorAction SilentlyContinue
}
