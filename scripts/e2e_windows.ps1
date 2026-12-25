$ErrorActionPreference = "Stop"
if (-not (Test-Path .\.venv\Scripts\python.exe)) { throw "Create/activate project .venv first." }
.\.venv\Scripts\python.exe -m pip check
if ($LASTEXITCODE -ne 0) { throw "pip check failed" }
.\.venv\Scripts\python.exe -m pytest -q
if ($LASTEXITCODE -ne 0) { throw "pytest failed" }
.\.venv\Scripts\python.exe -m compileall -q sentinel tests
if ($LASTEXITCODE -ne 0) { throw "compileall failed" }
Write-Host "Windows local E2E checks passed." -ForegroundColor Green
