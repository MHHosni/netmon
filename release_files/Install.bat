@echo off
setlocal
cd /d "%~dp0"
title NetMon installer
echo.
echo  NetMon installer
echo  ================
echo.
if not exist "%~dp0NetMon\NetMon.exe" ( echo  NetMon\NetMon.exe is missing - unzip the whole release first. & pause & exit /b 1 )

echo  [1/6] Checking every file against its SHA-256 fingerprint...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0verify.ps1" -Root "%~dp0."
if errorlevel 1 ( pause & exit /b 1 )
powershell -NoProfile -Command "$s=(Get-AuthenticodeSignature '%~dp0NetMon\NetMon.exe').Status; if($s -eq 'Valid'){Write-Host '  Digital signature: valid'} else {Write-Host ('  Digital signature: ' + $s + ' (unsigned builds are normal for a personal build - see SECURITY.md)')}"

powershell -NoProfile -Command "$c=New-Object Net.Sockets.TcpClient; try{ if($c.ConnectAsync('127.0.0.1',8765).Wait(500)){exit 1} } catch {} ; exit 0"
if errorlevel 1 (
  echo.
  echo  NetMon is running. Right-click its tray icon, choose Quit, then run Install.bat again.
  pause & exit /b 1
)

set "DEST=%LOCALAPPDATA%\NetMon"
set "APPD=%DEST%\app"

rem Older NetMon versions (Python-based) may still be running in the background and lock their files.
powershell -NoProfile -Command "$p=Get-CimInstance Win32_Process | Where-Object { ($_.Name -match '^(NetMon\.exe|pythonw?\.exe)$') -and ($_.CommandLine -match 'NetMon') }; if($p){ $p | ForEach-Object { Write-Host ('  Still running: ' + $_.Name + ' (process ' + $_.ProcessId + ')') }; exit 1 } else { exit 0 }"
if errorlevel 1 (
  echo.
  echo  An older NetMon is still running in the background and would block the update.
  choice /c YN /n /m "  Close it now? Press Y or N: "
  if errorlevel 2 ( echo  Quit it from the tray icon, then run Install.bat again. & pause & exit /b 1 )
  powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -match '^(NetMon\.exe|pythonw?\.exe)$') -and ($_.CommandLine -match 'NetMon') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
  timeout /t 2 >nul
)

echo  [2/6] Installing to %APPD% ...
if not exist "%DEST%" mkdir "%DEST%"
rem Repair permissions first: older installers could lock the folder away from accounts like AzureAD\Name.
rem As the folder's owner you can always reset them; they are restricted again in step 5.
icacls "%DEST%" /reset /T /C /Q >nul 2>&1
rem /MIR makes the program folder an exact copy of the verified release (removes leftover files from older versions).
rem /R:2 /W:2 = give up after 2 short retries instead of robocopy's default of retrying for days.
robocopy "%~dp0NetMon" "%APPD%" /MIR /R:2 /W:2 /NFL /NDL /NJH /NP
if errorlevel 8 (
  echo.
  echo  Copying failed - see the lines above for the file that could not be written.
  echo  Close NetMon ^(tray icon ^> Quit^) and any File Explorer window showing that folder, then run Install.bat again.
  pause & exit /b 1
)
copy /y "%~dp0Uninstall.bat" "%DEST%\Uninstall.bat" >nul
for %%F in (README.md SECURITY.md components.txt sbom.cdx.json) do if exist "%~dp0%%F" copy /y "%~dp0%%F" "%DEST%\%%F" >nul

echo  [3/6] Removing the old Python-based NetMon environment (no longer needed)...
if exist "%DEST%\venv" rmdir /s /q "%DEST%\venv"
if exist "%DEST%\requirements.lock" del /q "%DEST%\requirements.lock"

echo  [4/6] Moving any NetMon data from this folder into the private data folder...
start "" /wait "%APPD%\NetMon.exe" --migrate-from "%~dp0."

echo  [5/6] Checking folder permissions...
rem %LOCALAPPDATA% is private to your account by default (you, SYSTEM, Administrators). NetMon keeps those
rem default, inherited permissions: removing inheritance can lock you out of your own program (fixed in 3.5.2).
icacls "%DEST%" /reset /T /C /Q >nul 2>&1
powershell -NoProfile -Command "$a=(Get-Acl '%DEST%').Access | Where-Object { $_.IdentityReference -match '^(Everyone|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users)$' }; if($a){ Write-Host '  Note: other accounts on this PC can read the NetMon folder (unusual AppData setup).' } else { Write-Host '  Private to your account (Windows default for AppData).' }"
if not exist "%APPD%\NetMon.exe" ( echo  NetMon.exe is missing after copying. & pause & exit /b 1 )

echo  [6/6] Creating shortcuts...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$w=New-Object -ComObject WScript.Shell; $s=$w.CreateShortcut([Environment]::GetFolderPath('Desktop')+'\NetMon.lnk'); $s.TargetPath='%APPD%\NetMon.exe'; $s.WorkingDirectory='%APPD%'; $s.IconLocation='%APPD%\NetMon.exe,0'; $s.Description='NetMon - home network monitor'; $s.Save()"
choice /c YN /n /m "        Start NetMon automatically when Windows starts? Press Y or N: "
if errorlevel 2 (
  del "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\NetMon.lnk" >nul 2>&1
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "$w=New-Object -ComObject WScript.Shell; $s=$w.CreateShortcut([Environment]::GetFolderPath('Startup')+'\NetMon.lnk'); $s.TargetPath='%APPD%\NetMon.exe'; $s.WorkingDirectory='%APPD%'; $s.IconLocation='%APPD%\NetMon.exe,0'; $s.Save()"
)
echo.
echo  Done! NetMon is installed in %DEST%
echo  Use the NetMon icon on your desktop. You can delete the unzipped release folder now.
echo.
start "" "%APPD%\NetMon.exe"
timeout /t 5 >nul
