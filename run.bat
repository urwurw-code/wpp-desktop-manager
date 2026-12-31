@echo off
setlocal
set "ROOT=%~dp0"
if not defined WPP_DESKTOP_DATA set "WPP_DESKTOP_DATA=%ROOT%.wpp-data"
powershell -NoProfile -ExecutionPolicy Bypass -File "%ROOT%run.ps1" %*
endlocal

