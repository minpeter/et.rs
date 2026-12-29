@echo off
rem VS Code / Cursor Remote-SSH stand-in. Close the remote session on client
rem hangup, and drop it if the client stays disconnected for more than one week.
rem Prefer `et` on PATH; fall back to the sibling et.exe for portable installs.
where /q et 2>nul
if errorlevel 1 goto sibling
et --close-on-hangup --disconnect-timeout=10080 %*
exit /b %ERRORLEVEL%
:sibling
"%~dp0et.exe" --close-on-hangup --disconnect-timeout=10080 %*
