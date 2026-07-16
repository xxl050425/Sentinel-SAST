$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$basePython = $env:SENTINEL_PYTHON
$baseArgs = @()
if (-not $basePython) {
    $command = Get-Command python -ErrorAction SilentlyContinue
    if ($command) {
        $basePython = $command.Source
    } else {
        $command = Get-Command py -ErrorAction SilentlyContinue
        if (-not $command) {
            throw "Python was not found. Install Python 3.9 or newer first."
        }
        $basePython = $command.Source
        $baseArgs = @("-3")
    }
}

& $basePython @baseArgs -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)"
if ($LASTEXITCODE -ne 0) {
    throw "Sentinel SAST requires Python 3.9 or newer."
}

$venvDir = if ($env:SENTINEL_VENV) { $env:SENTINEL_VENV } else { Join-Path $PSScriptRoot ".venv" }
$python = Join-Path $venvDir "Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    Write-Host "First run: creating a Python virtual environment..." -ForegroundColor Cyan
    & $basePython @baseArgs -m venv $venvDir
    if ($LASTEXITCODE -ne 0) { throw "Unable to create the Python virtual environment." }
}

& $python -c "import flask, py7zr" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "First run: installing application dependencies..." -ForegroundColor Cyan
    & $python -m pip install --disable-pip-version-check -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw "Application dependency installation failed." }
}

& $python app.py
