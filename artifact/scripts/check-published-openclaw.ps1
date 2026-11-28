param(
    [string]$PythonExecutable = "",
    [string]$PackageRoot = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$version = "2026.7.1-2"
$tarballHash = "5BB525F36F471A41239615D321C441778C7E1C007018ED6D84B795BE77803276"
$approvalHash = "02E0B2199AD0CCDEA06F7A7516642CA9B6265E8D05A2859816CD3497ADB2C7C1"
$hookHash = "C066170E97A2355603F0BDD3079A687BF835632856A741FA9A92683D7D4B2750"
$scratch = Join-Path $repoRoot "tmp\openclaw-package"
$cache = Join-Path $repoRoot "tmp\npm-cache"
$tarball = Join-Path $scratch "openclaw-$version.tgz"
$result = Join-Path $repoRoot "formal\results\published-openclaw-benchmark-2026-08-10.json"

if ($PythonExecutable -eq "") {
    $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
    if ($null -ne $pythonCommand) {
        $PythonExecutable = $pythonCommand.Source
    } else {
        $runtimePython = Join-Path $env:USERPROFILE ".cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
        if (-not (Test-Path -LiteralPath $runtimePython)) {
            throw "Python 3 is required. Pass its path with -PythonExecutable."
        }
        $PythonExecutable = $runtimePython
    }
}

if ($PackageRoot -eq "") {
    New-Item -ItemType Directory -Force -Path $scratch, $cache | Out-Null
    if (-not (Test-Path -LiteralPath $tarball)) {
        $npm = (Get-Command npm.cmd -ErrorAction Stop).Source
        & $npm pack "openclaw@$version" `
            --pack-destination $scratch `
            --cache $cache `
            --ignore-scripts
        if ($LASTEXITCODE -ne 0) {
            throw "npm pack failed with exit code $LASTEXITCODE."
        }
    }
    $actualTarballHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $tarball).Hash
    if ($actualTarballHash -ne $tarballHash) {
        throw "OpenClaw tarball hash mismatch."
    }
    $PackageRoot = Join-Path $scratch "package"
    if (-not (Test-Path -LiteralPath (Join-Path $PackageRoot "package.json"))) {
        & tar -xf $tarball -C $scratch
        if ($LASTEXITCODE -ne 0) {
            throw "OpenClaw tarball extraction failed with exit code $LASTEXITCODE."
        }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $PackageRoot "node_modules\json5"))) {
        $npm = (Get-Command npm.cmd -ErrorAction Stop).Source
        Push-Location $PackageRoot
        try {
            & $npm install `
                --ignore-scripts `
                --omit=dev `
                --omit=optional `
                --no-audit `
                --no-fund `
                --cache $cache
            if ($LASTEXITCODE -ne 0) {
                throw "Production dependency install failed with exit code $LASTEXITCODE."
            }
        } finally {
            Pop-Location
        }
    }
}

$PackageRoot = (Resolve-Path -LiteralPath $PackageRoot).Path
$metadata = Get-Content -Raw -Encoding utf8 (Join-Path $PackageRoot "package.json") | ConvertFrom-Json
if ($metadata.name -ne "openclaw" -or $metadata.version -ne $version) {
    throw "Pinned OpenClaw package metadata mismatch."
}
$approvalFile = Join-Path $PackageRoot "dist\agent-tools.before-tool-call-C95DXQXZ.js"
$hookFile = Join-Path $PackageRoot "dist\hook-runner-global-BmIrGlLG.js"
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $approvalFile).Hash -ne $approvalHash) {
    throw "Published approval module hash mismatch."
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $hookFile).Hash -ne $hookHash) {
    throw "Published hook runner hash mismatch."
}

Push-Location $repoRoot
try {
    & $PythonExecutable -m unittest tests.test_published_openclaw -v
    if ($LASTEXITCODE -ne 0) {
        throw "Published bridge unit tests failed with exit code $LASTEXITCODE."
    }
    & $PythonExecutable -m prototype.published_openclaw_benchmark `
        --package-root $PackageRoot `
        --task-count 100 `
        --timeout-every 10 `
        --json-output $result
    if ($LASTEXITCODE -ne 0) {
        throw "Published OpenClaw benchmark failed with exit code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

Write-Host "Published OpenClaw integration check passed."
Write-Host "Package: openclaw@$version"
Write-Host "Result: $result"
