@echo off
setlocal
set "APPDIR=%LOCALAPPDATA%\Programs\RealiTLScanner"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$desktop = Join-Path ([Environment]::GetFolderPath('Desktop')) 'RealiTLScanner.lnk';" ^
  "$start = Join-Path ([Environment]::GetFolderPath('StartMenu')) 'Programs\RealiTLScanner';" ^
  "Remove-Item -Force -ErrorAction SilentlyContinue $desktop;" ^
  "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $start;"

cd /d "%TEMP%"
rmdir /S /Q "%APPDIR%" >nul 2>nul
echo RealiTLScanner has been removed.
endlocal
pause
