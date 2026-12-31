param(
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root
try {
    & $Python -m PyInstaller --noconfirm --clean --distpath "release" "packaging/wpp-desktop.spec"
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller завершился с кодом $LASTEXITCODE" }
    Write-Host "Готово: release\WPP Desktop Manager.exe (один файл, все runtime-файлы внутри)"
} finally {
    Pop-Location
}
