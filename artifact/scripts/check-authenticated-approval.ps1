param(
    [string]$PythonExecutable = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ($PythonExecutable -eq "") {
    $PythonExecutable = Join-Path $env:USERPROFILE ".cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
}
if (-not (Test-Path -LiteralPath $PythonExecutable)) {
    throw "Missing Python runtime: $PythonExecutable"
}

Push-Location $repoRoot
try {
    & $PythonExecutable -m unittest tests.test_authenticated_approval -v
    if ($LASTEXITCODE -ne 0) {
        throw "Authenticated-approval Python tests failed."
    }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File `
        (Join-Path $repoRoot "scripts\run-lean.ps1")
    if ($LASTEXITCODE -ne 0) {
        throw "Authenticated-envelope Lean check failed."
    }
} finally {
    Pop-Location
}

Write-Host "Authenticated approval check passed."
