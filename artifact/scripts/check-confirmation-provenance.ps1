param(
    [string]$PythonExecutable = "",
    [string]$NodeExecutable = "",
    [string]$PackageRoot = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ($PythonExecutable -eq "") {
    $PythonExecutable = Join-Path $env:USERPROFILE ".cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
}
if ($NodeExecutable -eq "") {
    $NodeExecutable = Join-Path $env:USERPROFILE ".cache\codex-runtimes\codex-primary-runtime\dependencies\node\bin\node.exe"
}
if ($PackageRoot -eq "") {
    $PackageRoot = Join-Path $repoRoot "tmp\openclaw-package\package"
}

foreach ($required in @($PythonExecutable, $NodeExecutable, (Join-Path $PackageRoot "package.json"))) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "Missing confirmation-provenance dependency: $required"
    }
}

$raceHarness = Join-Path $repoRoot "integration\openclaw_broker_races.mjs"
$raceResult = Join-Path $repoRoot "formal\results\openclaw-broker-races-2026-08-11.json"

Push-Location $repoRoot
try {
    & $PythonExecutable -m unittest tests.test_confirmation_provenance -v
    if ($LASTEXITCODE -ne 0) {
        throw "Confirmation-provenance Python tests failed."
    }
    & $NodeExecutable $raceHarness --package-root $PackageRoot |
        Set-Content -LiteralPath $raceResult -Encoding utf8
    if ($LASTEXITCODE -ne 0) {
        throw "Published OpenClaw broker race harness failed."
    }
    if (-not (Test-Path -LiteralPath $raceResult) -or
        (Get-Item -LiteralPath $raceResult).Length -eq 0) {
        throw "Published OpenClaw broker race harness produced no record."
    }
    $raceRecord = Get-Content -Raw -Encoding utf8 -LiteralPath $raceResult |
        ConvertFrom-Json
    if ($raceRecord.schema -ne "scopelatch.openclaw-broker-races.v1" -or
        $raceRecord.scenarios.Count -ne 7 -or
        -not $raceRecord.assertions.terminalWinnerPerRequest -or
        -not $raceRecord.assertions.timeoutAbortAndStopAreNonReviving) {
        throw "Published OpenClaw broker race record failed validation."
    }
} finally {
    Pop-Location
}

Write-Host "Confirmation provenance check passed."
Write-Host "Race result: $raceResult"
