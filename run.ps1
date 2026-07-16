$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot
$python = (Get-Command python -ErrorAction Stop).Source
$preferred = "D:\PyCharm Community Edition 2023.3.2\ai-train-env312\Scripts\python.exe"
if (Test-Path -LiteralPath $preferred) {
    & $preferred -c "import flask, py7zr, playwright" 2>$null
    if ($LASTEXITCODE -eq 0) { $python = $preferred }
}
& $python -c "import flask, py7zr" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "首次运行：正在安装平台依赖..." -ForegroundColor Cyan
    & $python -m pip install -r requirements.txt
}
& $python app.py
