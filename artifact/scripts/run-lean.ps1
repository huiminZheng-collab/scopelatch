param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$projectDir = Join-Path $repoRoot "formal\lean"
$bundledLake = Join-Path $repoRoot ".tools\lean-4.32.2-windows\bin\lake.exe"

if (Test-Path -LiteralPath $bundledLake) {
    $lake = $bundledLake
} else {
    $lakeCommand = Get-Command lake -ErrorAction SilentlyContinue
    if ($null -eq $lakeCommand) {
        throw "Lean 4.32.2 is required. Install it with elan or place the official Windows toolchain under .tools\lean-4.32.2-windows."
    }
    $lake = $lakeCommand.Source
}

Push-Location $projectDir
try {
    $proofSources = Get-ChildItem -LiteralPath $projectDir -Filter "*.lean" -Recurse
    $placeholders = $proofSources | Select-String -Pattern "\b(sorry|admit)\b" -CaseSensitive
    if ($null -ne $placeholders) {
        throw "Lean proof sources contain a sorry/admit placeholder."
    }

    & $lake build
    if ($LASTEXITCODE -ne 0) {
        throw "Lean proof check failed with exit code $LASTEXITCODE."
    }

    & $lake env lean "VeriGate\Audit.lean"
    if ($LASTEXITCODE -ne 0) {
        throw "Lean axiom audit failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}
