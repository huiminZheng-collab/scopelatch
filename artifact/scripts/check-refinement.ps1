param(
    [string]$PythonExecutable = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$projectDir = Join-Path $repoRoot "formal\lean"
$bundledLake = Join-Path $repoRoot ".tools\lean-4.32.2-windows\bin\lake.exe"
$outputDir = Join-Path $repoRoot "tmp\refinement"
$leanTrace = Join-Path $outputDir "PythonTrace.lean"
$jsonTrace = Join-Path $outputDir "python-trace.json"
$leanKernel = Join-Path $outputDir "KernelRefinement.lean"
$jsonKernel = Join-Path $outputDir "kernel-refinement.json"
$jsonMethods = Join-Path $outputDir "method-refinement.json"

if ($PythonExecutable -eq "") {
    $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
    if ($null -ne $pythonCommand) {
        $PythonExecutable = $pythonCommand.Source
    } else {
        $runtimePython = Join-Path $env:USERPROFILE ".cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
        if (Test-Path -LiteralPath $runtimePython) {
            $PythonExecutable = $runtimePython
        } else {
            throw "Python 3 is required. Pass its path with -PythonExecutable."
        }
    }
}

if (Test-Path -LiteralPath $bundledLake) {
    $lake = $bundledLake
} else {
    $lakeCommand = Get-Command lake -ErrorAction SilentlyContinue
    if ($null -eq $lakeCommand) {
        throw "Lean 4.32.2 is required. Run scripts\run-lean.ps1 for setup guidance."
    }
    $lake = $lakeCommand.Source
}

New-Item -ItemType Directory -Force -Path $outputDir | Out-Null

Push-Location $repoRoot
try {
    & $PythonExecutable -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) {
        throw "Python regression tests failed with exit code $LASTEXITCODE."
    }

    & $PythonExecutable -m prototype.trace_certificate `
        --lean-output $leanTrace `
        --json-output $jsonTrace
    if ($LASTEXITCODE -ne 0) {
        throw "Trace certificate generation failed with exit code $LASTEXITCODE."
    }

    & $PythonExecutable -m prototype.kernel_certificate `
        --permit-count 2 `
        --lean-output $leanKernel `
        --json-output $jsonKernel
    if ($LASTEXITCODE -ne 0) {
        throw "Kernel certificate generation failed with exit code $LASTEXITCODE."
    }

    & $PythonExecutable -m prototype.method_refinement `
        --permit-count 2 `
        --json-output $jsonMethods
    if ($LASTEXITCODE -ne 0) {
        throw "Method refinement check failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

Push-Location $projectDir
try {
    & $lake build
    if ($LASTEXITCODE -ne 0) {
        throw "Lean project build failed with exit code $LASTEXITCODE."
    }

    & $lake env lean $leanTrace
    if ($LASTEXITCODE -ne 0) {
        throw "Python trace was rejected by Lean with exit code $LASTEXITCODE."
    }

    & $lake env lean $leanKernel
    if ($LASTEXITCODE -ne 0) {
        throw "Python kernel was rejected by Lean with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

Write-Host "Refinement check passed."
Write-Host "Trace JSON: $jsonTrace"
Write-Host "Lean certificate: $leanTrace"
Write-Host "Kernel statistics: $jsonKernel"
Write-Host "Kernel certificate: $leanKernel"
Write-Host "Method statistics: $jsonMethods"
