# Windows PowerShell or PowerShell 7; Docker Desktop, Linux containers.
# No API keys, services or model calls. The container has no network.
param([string]$OutputDirectory = "")
$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
$cid = $null
try {
    if (-not $OutputDirectory) { $OutputDirectory = 'artifacts/f07-' + [Guid]::NewGuid().ToString('N') }
    if (Test-Path -LiteralPath $OutputDirectory) { throw 'Output directory must not already exist.' }
    if ([System.IO.Path]::IsPathRooted($OutputDirectory)) {
        $destination = [System.IO.Path]::GetFullPath($OutputDirectory)
    } else {
        $destination = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $OutputDirectory))
    }
    $image = 'ares-f07-pilot:local'
    & docker build -t $image .
    if ($LASTEXITCODE -ne 0) { throw 'Docker image build failed.' }
    $cid = & docker create --network none $image python -m ares_core.f07_pilot --vectors schemas/f01/fixtures/contract-vectors.json --output-dir /tmp/f07-result
    if ($LASTEXITCODE -ne 0 -or -not $cid) { throw 'Docker container creation failed.' }
    & docker start -a $cid
    if ($LASTEXITCODE -ne 0) { throw 'F07 scenario failed.' }
    $code = & docker inspect --format '{{.State.ExitCode}}' $cid
    if ($LASTEXITCODE -ne 0 -or $code -ne '0') { throw 'F07 scenario failed.' }
    $parent = [System.IO.Path]::GetDirectoryName($destination)
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    & docker cp "${cid}:/tmp/f07-result" $destination
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path (Join-Path $destination 'report.json'))) { throw 'Could not copy F07 artifacts.' }
    Write-Host "F07 artifacts: $destination"
} finally {
    try {
        if ($cid) {
            & docker rm -f $cid | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Container cleanup failed: $cid" }
        }
    } finally {
        Pop-Location
    }
}
