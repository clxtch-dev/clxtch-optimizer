@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0scripts\build.ps1"
set "CLXTCH_BUILD_EXIT=%ERRORLEVEL%"
if /i not "%~1"=="--no-pause" pause
exit /b %CLXTCH_BUILD_EXIT%
