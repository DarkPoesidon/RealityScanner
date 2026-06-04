@echo off
setlocal
set "APPDIR=%LOCALAPPDATA%\Programs\RealiTLScanner"
mkdir "%APPDIR%" >nul 2>nul

copy /Y "RealiTLScanner-Windows-App.exe" "%APPDIR%\" >nul
copy /Y "RealiTLScanner.exe" "%APPDIR%\" >nul
copy /Y "README.md" "%APPDIR%\" >nul
copy /Y "LICENSE" "%APPDIR%\" >nul
copy /Y "uninstall.cmd" "%APPDIR%\" >nul

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$appDir = Join-Path $env:LOCALAPPDATA 'Programs\RealiTLScanner';" ^
  "$exe = Join-Path $appDir 'RealiTLScanner-Windows-App.exe';" ^
  "$ws = New-Object -ComObject WScript.Shell;" ^
  "$desktop = [Environment]::GetFolderPath('Desktop');" ^
  "$start = Join-Path ([Environment]::GetFolderPath('StartMenu')) 'Programs\RealiTLScanner';" ^
  "New-Item -ItemType Directory -Force $start | Out-Null;" ^
  "$s = $ws.CreateShortcut((Join-Path $desktop 'RealiTLScanner.lnk'));" ^
  "$s.TargetPath = $exe; $s.WorkingDirectory = $appDir; $s.IconLocation = $exe; $s.Save();" ^
  "$s = $ws.CreateShortcut((Join-Path $start 'RealiTLScanner.lnk'));" ^
  "$s.TargetPath = $exe; $s.WorkingDirectory = $appDir; $s.IconLocation = $exe; $s.Save();" ^
  "$s = $ws.CreateShortcut((Join-Path $start 'Uninstall RealiTLScanner.lnk'));" ^
  "$s.TargetPath = Join-Path $appDir 'uninstall.cmd'; $s.WorkingDirectory = $appDir; $s.Save();"

start "" "%APPDIR%\RealiTLScanner-Windows-App.exe"
endlocal
