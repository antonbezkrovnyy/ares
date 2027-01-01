# Windows PowerShell or PowerShell 7; Docker Desktop must be running.
$ErrorActionPreference = 'Stop'
function New-Hex {
    $bytes = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [System.BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}
$project = 'ares-smoke-' + (New-Hex)
$env:ARES_SMOKE_PG_PASSWORD = New-Hex
$env:ARES_SMOKE_TEMPORAL_PASSWORD = New-Hex
$env:ARES_SMOKE_NATS_PASSWORD = New-Hex
function Invoke-Compose {
    & docker compose --project-name $project @args
    if ($LASTEXITCODE -ne 0) { throw "Compose failed (exit $LASTEXITCODE); project: $project" }
}
Push-Location (Join-Path $PSScriptRoot '..')
try {
    & docker compose version
    if ($LASTEXITCODE -ne 0) { throw 'Docker Desktop with Compose v2 is required.' }
    Write-Host "Disposable Compose project: $project"
    Invoke-Compose build app
    Invoke-Compose up --pull missing --detach --wait --wait-timeout 180 postgres nats temporal-db
    Invoke-Compose run --rm --no-deps temporal-schema
    Invoke-Compose up --pull missing --detach --wait --wait-timeout 420 temporal
    Invoke-Compose run --rm --no-deps temporal-namespace
    Invoke-Compose run --rm --no-deps app
} finally {
    try {
        Invoke-Compose down -v --remove-orphans
    } finally {
        Remove-Item Env:ARES_SMOKE_PG_PASSWORD, Env:ARES_SMOKE_TEMPORAL_PASSWORD, Env:ARES_SMOKE_NATS_PASSWORD -ErrorAction SilentlyContinue
        Pop-Location
    }
}
