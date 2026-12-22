@echo off
setlocal
cd /d "%~dp0"
title Build NetMon.exe
echo.
echo  Build NetMon.exe
echo  ===============
echo  This turns the NetMon source into a Windows program (NetMon.exe) and a release package.
echo  It needs Python and an internet connection once. The finished NetMon.exe doesn't need Python.
echo.
set "PY="
py -3 --version >nul 2>&1 && set "PY=py -3"
if not defined PY python --version >nul 2>&1 && set "PY=python"
if not defined PY (
  echo  Python 3 was not found. Install it from https://www.python.org/downloads/
  echo  ^(tick "Add python.exe to PATH"^), then run Build-EXE.bat again.
  pause & exit /b 1
)

echo  [1/7] Checking the source package...
%PY% -I "%~dp0tools\verify_package.py" "%~dp0."
if errorlevel 1 ( pause & exit /b 1 )

echo  [2/7] Creating a clean, isolated build environment...
if exist "%~dp0build" rmdir /s /q "%~dp0build"
if exist "%~dp0dist" rmdir /s /q "%~dp0dist"
%PY% -m venv "%~dp0build\venv"
set "BPY=%~dp0build\venv\Scripts\python.exe"
if not exist "%BPY%" ( echo  Could not create the build environment. & pause & exit /b 1 )

echo  [3/7] Downloading the components (pinned with SHA-256 hashes in build.lock)...
set "HASHED="
if exist "%~dp0build.lock" findstr /c:"--hash=" "%~dp0build.lock" >nul 2>&1 && set "HASHED=1"
if defined HASHED (
  rem Every file pip installs must match its SHA-256 hash in build.lock, or pip stops.
  "%BPY%" -m pip install --disable-pip-version-check -q --require-hashes --no-deps -r "%~dp0build.lock"
) else if exist "%~dp0build.lock" (
  "%BPY%" -m pip install --disable-pip-version-check -q --prefer-binary -r requirements.txt pyinstaller cyclonedx-bom -c "%~dp0build.lock"
) else (
  "%BPY%" -m pip install --disable-pip-version-check -q --prefer-binary -r requirements.txt pyinstaller cyclonedx-bom
)
if errorlevel 1 ( echo  Downloading failed - check the internet connection and try again. A changed file fails its hash check. & pause & exit /b 1 )
if not defined HASHED (
  echo  Pinning the components with SHA-256 hashes for the next builds...
  "%BPY%" "%~dp0tools\make_release.py" hashlock
  if errorlevel 1 ( pause & exit /b 1 )
)

echo  [4/7] Building NetMon.exe (takes a minute or two)...
"%BPY%" "%~dp0tools\make_release.py" prepare
rem Harmless notices from third-party libraries are kept out of the window; full details: build\NetMon\warn-NetMon.txt
set "PYTHONWARNINGS=ignore"
"%BPY%" -m PyInstaller --noconfirm --clean --log-level ERROR NetMon.spec
if not exist "%~dp0dist\NetMon\NetMon.exe" ( echo  The build failed - see the messages above. & pause & exit /b 1 )
rem Start the built program once in self-test mode: it loads every part it needs, then exits (nothing else runs).
"%~dp0dist\NetMon\NetMon.exe" --selftest > "%~dp0build\selftest.txt" 2>&1
if errorlevel 1 ( type "%~dp0build\selftest.txt" & echo  The built NetMon.exe failed its self-test - a needed part is missing. & pause & exit /b 1 )

echo  [5/7] Code signing NetMon.exe...
rem Signs when NETMON_SIGN_THUMBPRINT (set by tools\make_signing_cert.ps1) or NETMON_SIGN_PFX is set; otherwise skipped.
"%BPY%" "%~dp0tools\make_release.py" sign "%~dp0dist\NetMon\NetMon.exe"
if errorlevel 1 ( pause & exit /b 1 )

echo  [6/7] Packaging the release with fingerprints and a component list...
"%BPY%" "%~dp0tools\make_release.py" package
if errorlevel 1 ( pause & exit /b 1 )

echo  [7/7] Building the Setup program (needs Inno Setup 6 or 7)...
if exist "%~dp0release\NetMon-*-Setup.exe" del /q "%~dp0release\NetMon-*-Setup.exe"
"%BPY%" "%~dp0tools\make_release.py" setup
rem Exit code 2: Inno Setup isn't installed. Offer to install it with winget (default No), then try again.
if errorlevel 2 goto noinno
if errorlevel 1 ( pause & exit /b 1 )
goto setupdone
:noinno
where winget >nul 2>&1
if errorlevel 1 goto setupdone
echo.
echo  Inno Setup (free, from jrsoftware.org) makes NetMon-x.y.z-Setup.exe. winget can install it now.
choice /c YN /t 30 /d N /n /m "  Install Inno Setup 6 with winget now? Press Y or N (N after 30 seconds): "
if errorlevel 2 goto setupdone
winget install --id JRSoftware.InnoSetup -e
"%BPY%" "%~dp0tools\make_release.py" setup
if errorlevel 2 ( echo  Inno Setup still wasn't found. The release folder with Install.bat works. & goto setupdone )
if errorlevel 1 ( pause & exit /b 1 )
:setupdone
set "SETUP="
for %%F in ("%~dp0release\NetMon-*-Setup.exe") do set "SETUP=%%~fF"
echo.
echo  Done! Your release is in:  %~dp0release
if defined SETUP (
  echo  To install, run NetMon-x.y.z-Setup.exe from that folder.
) else (
  echo  To install on this PC, open the NetMon-x.y.z folder inside it and run Install.bat.
)
echo.
choice /c YN /n /m "  Install it on this PC now? Press Y or N: "
if errorlevel 2 exit /b 0
if defined SETUP (
  start "" "%SETUP%"
  exit /b 0
)
for /d %%D in ("%~dp0release\NetMon-*") do call "%%D\Install.bat"
