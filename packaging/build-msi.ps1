$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$python = Join-Path $project '.venv\Scripts\python.exe'

if (-not (Test-Path (Join-Path $project 'pyproject.toml'))) {
    throw 'pyproject.toml must exist before building the MSI.'
}

Push-Location $project
try {
    if (-not (Test-Path $python)) {
        if (Test-Path (Join-Path $project '.venv')) {
            throw '.venv exists but does not contain Scripts\python.exe.'
        }
        & py -3 -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw 'Failed to create .venv.' }
    }
    & $python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
    if ($LASTEXITCODE -ne 0) { throw 'Python 3.10 or later is required.' }
    & $python -m pip install '.[build]'
    if ($LASTEXITCODE -ne 0) { throw 'Failed to install build dependencies.' }
    & $python setup.py bdist_msi
    if ($LASTEXITCODE -ne 0) { throw 'MSI build failed.' }
}
finally {
    Pop-Location
}
