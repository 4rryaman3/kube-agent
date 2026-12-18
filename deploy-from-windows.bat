@echo off
setlocal DisableDelayedExpansion
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0go\deploy\deploy-from-windows.ps1" %*
exit /b %errorlevel%
