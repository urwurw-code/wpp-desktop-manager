param(
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $root
try {
    & $Python -m PyInstaller --noconfirm --clean --distpath "release" "packaging/wpp-desktop.spec"
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller завершился с кодом $LASTEXITCODE" }
    Write-Host "Готово: release\WPP Desktop Manager\WPP Desktop Manager.exe (все файлы рядом с exe)"
} finally {
    Pop-Location
}
