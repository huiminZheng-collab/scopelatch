param(
    [ValidateSet("fixed", "naive", "budget", "budget-unsafe", "confirmation", "confirmation-unsafe")]
    [string]$Model = "fixed"
)

$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$jar = Join-Path $repo ".tools\tla\tla2tools-1.7.4.jar"
$expectedSha1 = "BEE4A54F3EE3D4AFC347C3240EC2D9E93B075104"

if (-not (Test-Path -LiteralPath $jar)) {
    throw "Missing $jar. Download tla2tools.jar from the official TLA+ v1.7.4 release and place it there."
}

$actualSha1 = (Get-FileHash -Algorithm SHA1 -LiteralPath $jar).Hash
if ($actualSha1 -ne $expectedSha1) {
    throw "Unexpected tla2tools.jar SHA-1: $actualSha1"
}

$javaCandidates = @()
$pathJava = Get-Command java -ErrorAction SilentlyContinue
if ($pathJava) { $javaCandidates += $pathJava.Source }
if ($env:JAVA_HOME) { $javaCandidates += (Join-Path $env:JAVA_HOME "bin\java.exe") }

$jetBrainsRoot = "C:\Program Files\JetBrains"
if (Test-Path -LiteralPath $jetBrainsRoot) {
    $javaCandidates += Get-ChildItem -LiteralPath $jetBrainsRoot -Directory `
        -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        ForEach-Object { Join-Path $_.FullName "jbr\bin\java.exe" }
}

$java = $javaCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $java) {
    throw "No Java 11+ runtime found on PATH, under JAVA_HOME, or in JetBrains installations."
}

$models = @{
    fixed = @{ Spec = "ApprovalLifecycle.tla"; Config = "ApprovalLifecycle.cfg" }
    naive = @{ Spec = "NaiveApproval.tla"; Config = "NaiveApproval.cfg" }
    budget = @{ Spec = "BudgetedLifecycle.tla"; Config = "BudgetedLifecycle.cfg" }
    "budget-unsafe" = @{
        Spec = "BudgetedLifecycle.tla"
        Config = "BudgetedLifecycleUnsafeRetry.cfg"
    }
    confirmation = @{
        Spec = "ConfirmationIssuance.tla"
        Config = "ConfirmationIssuance.cfg"
    }
    "confirmation-unsafe" = @{
        Spec = "ConfirmationIssuance.tla"
        Config = "ConfirmationIssuanceUnsafe.cfg"
    }
}
$selected = $models[$Model]

Write-Output "Java: $java"
Write-Output "TLC JAR: $jar"
Write-Output "TLC SHA-1: $actualSha1"

$tlcExitCode = 1
Push-Location (Join-Path $repo "formal")
try {
    & $java -XX:+UseParallelGC -cp $jar tlc2.TLC -workers 1 -cleanup `
        -config $selected.Config $selected.Spec
    $tlcExitCode = $LASTEXITCODE
}
finally {
    Pop-Location
}

exit $tlcExitCode
