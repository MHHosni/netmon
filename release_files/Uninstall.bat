@echo off
setlocal
rem Run from a temporary copy, because this removes the folder the original lives in.
if /i not "%~dp0"=="%TEMP%\" (
  copy /y "%~f0" "%TEMP%\NetMon-uninstall.bat" >nul
  start "" "%TEMP%\NetMon-uninstall.bat"
  exit /b
)
title NetMon uninstaller
echo.
echo  This removes NetMon from this PC.
echo  First quit NetMon: right-click its tray icon and choose Quit.
echo.
pause
set "DEST=%LOCALAPPDATA%\NetMon"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Remove-Item -LiteralPath ([Environment]::GetFolderPath('Desktop')+'\NetMon.lnk') -ErrorAction SilentlyContinue"
del "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\NetMon.lnk" >nul 2>&1
if exist "%DEST%\app\NetMon.exe" start "" /wait "%DEST%\app\NetMon.exe" --forget-secrets
echo  Saved passwords and PIN removed from Windows Credential Manager.
icacls "%DEST%" /reset /T /C /Q >nul 2>&1
cd /d "%TEMP%"
choice /c YN /n /m "  Also delete NetMon's history (devices, usage, activity)? Press Y or N: "
if errorlevel 2 (
  rmdir /s /q "%DEST%\app" >nul 2>&1
  del /q "%DEST%\Uninstall.bat" "%DEST%\README.md" "%DEST%\SECURITY.md" "%DEST%\components.txt" "%DEST%\sbom.cdx.json" >nul 2>&1
  echo  NetMon removed. Your history was kept in %DEST%\data
) else (
  rmdir /s /q "%DEST%"
  echo  NetMon and all its data were removed.
)
pause
