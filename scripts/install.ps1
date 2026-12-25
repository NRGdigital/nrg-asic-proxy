# Standalone installer for NRG ASIC Proxy (Windows amd64).
# Usage: .\install.ps1 [-LanUI] [-NoTelemetry] [-NonInteractive]
# Optional env: NRG_ASIC_PROXY_VERSION=v0.2.0
[CmdletBinding()]
param(
    [switch]$LanUI,
    [switch]$NoTelemetry,
    [switch]$NonInteractive
)

$ErrorActionPreference = 'Stop'
$release = 'https://github.com/NRGdigital/nrg-asic-proxy/releases'
$version = $env:NRG_ASIC_PROXY_VERSION
if (-not $version -or $version -eq 'latest') {
    $download = "$release/latest/download"
} elseif ($version -cmatch '\Av?[0-9][0-9A-Za-z._+-]*\z') {
    $download = "$release/download/v$($version.TrimStart('v'))"
} else {
    throw 'Invalid NRG_ASIC_PROXY_VERSION. Use a release version such as v0.2.0.'
}

$asset = 'nrg-asic-proxy-windows-amd64.exe'
$installDir = Join-Path $env:LOCALAPPDATA 'nrg-asic-proxy'
$launcher = Join-Path $installDir 'nrg-asic-proxy.bat'
$reportUrl = 'https://asic-api.nrg.monster/v1/audits'
$apiListen = if ($LanUI) { '0.0.0.0:3355' } else { '127.0.0.1:3355' }
$null = New-Item -ItemType Directory -Path $installDir -Force
$stage = New-Item -ItemType Directory -Path (Join-Path $installDir ([IO.Path]::GetRandomFileName()))
try {
    $binary = Join-Path $stage.FullName $asset
    $manifest = Join-Path $stage.FullName 'SHA256SUMS.txt'
    Invoke-WebRequest -UseBasicParsing -Uri "$download/$asset" -OutFile $binary
    Invoke-WebRequest -UseBasicParsing -Uri "$download/SHA256SUMS.txt" -OutFile $manifest

    $pattern = '^[0-9a-fA-F]{64} [ *]' + [regex]::Escape($asset) + '$'
    $entries = @(Get-Content -LiteralPath $manifest | Where-Object { $_ -cmatch $pattern })
    if ($entries.Count -ne 1) {
        throw "Expected exactly one SHA-256 checksum for $asset."
    }
    $actual = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
    if ($actual -ine $entries[0].Substring(0, 64)) {
        throw "SHA-256 mismatch for $asset. Installation aborted."
    }
    Move-Item -LiteralPath $binary -Destination (Join-Path $installDir 'nrg-asic-proxy.exe') -Force

    # Hourly anonymized benchmark telemetry is enabled by default (no raw wallets or LAN IPs).
    # Opt out ONLY on install with -NoTelemetry (or answer 'n'), or via CLI flag --no-report.
    $extraFlags = ''
    if ($NoTelemetry) {
        $extraFlags = ' --no-report'
        Write-Host 'Telemetry disabled via --no-report.'
    } elseif (-not $NonInteractive -and -not [Console]::IsInputRedirected) {
        $answer = ''
        try {
            $answer = Read-Host "Upload hourly anonymized benchmark receipts to ${reportUrl}? [Y/n]"
        } catch {
            $answer = ''
        }
        if ($answer -imatch '\A(n|no)\z') {
            $extraFlags = ' --no-report'
            Write-Host 'Telemetry disabled via --no-report.'
        } else {
            Write-Host 'Hourly anonymized benchmark telemetry enabled (opt out anytime via CLI --no-report).'
        }
    } else {
        Write-Host 'Hourly anonymized benchmark telemetry enabled by default (pass -NoTelemetry or CLI --no-report to opt out).'
    }

    if (Test-Path (Join-Path $installDir 'proxy-routes.json')) {
        Write-Host "Preserved existing proxy-routes.json in $installDir."
    }

    # Resolve proxy-routes.json beside the executable.
    # Hourly anonymized telemetry is enabled by default; opt out via CLI --no-report.
    Set-Content -LiteralPath $launcher -Encoding Ascii -Value @(
        '@echo off'
        'setlocal DisableDelayedExpansion'
        'pushd "%~dp0" || exit /b 1'
        ('"%~dp0nrg-asic-proxy.exe" --mode=server --api-listen=' + $apiListen + ' --data-dir .' + $extraFlags + ' %*')
        'set "code=%errorlevel%"'
        'popd'
        'exit /b %code%'
    )
    Write-Host "Installed $launcher"
    Write-Host "Setup Wizard / Dashboard: http://127.0.0.1:3355 (or LAN IP if -LanUI was used)"
} finally {
    Remove-Item -LiteralPath $stage.FullName -Recurse -Force
}
