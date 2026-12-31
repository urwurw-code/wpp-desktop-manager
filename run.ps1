param([Parameter(ValueFromRemainingArguments = $true)] $AppArgs)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = if ($env:WPP_PYTHON) { $env:WPP_PYTHON } else { "python" }
if (-not $env:WPP_DESKTOP_DATA) {
    $env:WPP_DESKTOP_DATA = Join-Path $root ".wpp-data"
}
Push-Location $root
try {
    & $python -X utf8 -m wpp_desktop @AppArgs
    exit $LASTEXITCODE
} finally {
    Pop-Location
}

