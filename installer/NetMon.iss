; NetMon Setup (Inno Setup 6). Built by Build-EXE.bat through "tools\make_release.py setup", which runs:
;   ISCC /DAppVersion=x.y.z /DSourceDir=<kit>\dist\NetMon /DKitDir=<kit> /DAppManifest=<kit>\build\setup\app.sha256
;        /O<kit>\release [/DSIGN /Snetmon=...] NetMon.iss
; Installs for the current user only (no administrator prompt) into the same folder Install.bat used, so an
; existing installation is upgraded in place. The data folder (%LOCALAPPDATA%\NetMon\data) is never replaced.

#ifndef AppVersion
  #error Build the setup with Build-EXE.bat (AppVersion is not defined)
#endif
#ifndef SourceDir
  #error Build the setup with Build-EXE.bat (SourceDir is not defined)
#endif
#ifndef AppManifest
  #error Build the setup with Build-EXE.bat (AppManifest, the program's fingerprint list, is not defined)
#endif
#ifndef KitDir
  #define KitDir AddBackslash(SourcePath) + ".."
#endif

[Setup]
AppId={{8F3C2A71-5B4E-4C1D-9A6F-2E7B0D4C1A93}
AppName=NetMon
AppVersion={#AppVersion}
AppVerName=NetMon {#AppVersion}
AppPublisher=NetMon
AppComments=Home network monitor
VersionInfoVersion={#AppVersion}
VersionInfoDescription=NetMon Setup
DefaultDirName={localappdata}\NetMon\app
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputBaseFilename=NetMon-{#AppVersion}-Setup
SetupIconFile={#KitDir}\netmon.ico
UninstallDisplayIcon={app}\NetMon.exe
UninstallDisplayName=NetMon
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=no
#ifdef SIGN
SignTool=netmon
SignedUninstaller=yes
#endif

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "startup"; Description: "Start NetMon automatically when Windows starts"; GroupDescription: "Startup:"

[InstallDelete]
; An exact copy of the new version: nothing left over from older versions (Install.bat did this with robocopy /MIR).
Type: filesandordirs; Name: "{app}\*"
; Left over from the Python-based versions and from Install.bat (history and settings are kept).
Type: filesandordirs; Name: "{localappdata}\NetMon\venv"
Type: files; Name: "{localappdata}\NetMon\requirements.lock"
Type: files; Name: "{localappdata}\NetMon\Uninstall.bat"
; Shortcuts are recreated below from the choices made in this setup. The Startup-folder shortcut of older
; versions is replaced by the per-user Run entry below, the same one Settings > Start with Windows uses.
Type: files; Name: "{userdesktop}\NetMon.lnk"
Type: files; Name: "{userstartup}\NetMon.lnk"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Fingerprints of the program files, checked after copying (CheckInstalledFiles below).
Source: "{#AppManifest}"; DestDir: "{app}"; DestName: "app.sha256"; Flags: ignoreversion
Source: "{#KitDir}\README.md"; DestDir: "{localappdata}\NetMon"; Flags: ignoreversion
Source: "{#KitDir}\SECURITY.md"; DestDir: "{localappdata}\NetMon"; Flags: ignoreversion
Source: "{#KitDir}\LICENSE"; DestDir: "{localappdata}\NetMon"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\NetMon"; Filename: "{app}\NetMon.exe"; WorkingDir: "{app}"; Comment: "NetMon - home network monitor"
Name: "{userdesktop}\NetMon"; Filename: "{app}\NetMon.exe"; WorkingDir: "{app}"; Comment: "NetMon - home network monitor"; Tasks: desktopicon

[Registry]
; Start with Windows: this user only. NetMon's Settings switch reads and changes the same value.
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "NetMon"; ValueData: """{app}\NetMon.exe"""; Flags: uninsdeletevalue; Tasks: startup
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "NetMon"; Flags: deletevalue; Tasks: not startup

[Run]
Filename: "{app}\NetMon.exe"; Description: "Start NetMon now"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Removes the saved router/extender passwords and the PIN from Windows Credential Manager.
Filename: "{app}\NetMon.exe"; Parameters: "--forget-secrets"; Flags: runhidden waituntilterminated; RunOnceId: "ForgetSecrets"

[Code]
{ True when NetMon is running: its dashboard port 8765 answers, or a NetMon / older Python-based NetMon
  process exists (the same checks Install.bat made). }
function NetMonRunning(): Boolean;
var
  Code: Integer;
begin
  Result := False;
  if Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -Command "$c=New-Object Net.Sockets.TcpClient; ' +
    'try{ if($c.ConnectAsync(''127.0.0.1'',8765).Wait(500)){exit 1} } catch {}; ' +
    '$p=Get-CimInstance Win32_Process | Where-Object { ($_.Name -match ''^(NetMon\.exe|pythonw?\.exe)$'') -and ($_.CommandLine -match ''NetMon'') }; ' +
    'if($p){exit 1}; exit 0"',
    '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := (Code = 1);
end;

function AskToQuit(): Boolean;
begin
  Result := True;
  while NetMonRunning() do
  begin
    if MsgBox('NetMon is running. Right-click its tray icon and choose Quit, then click OK to continue.',
              mbInformation, MB_OKCANCEL) = IDCANCEL then
    begin
      Result := False;
      exit;
    end;
  end;
end;

{ After copying: every installed program file must match the fingerprint list built with this Setup.
  Catches files damaged or changed while installing (for example by antivirus); it can't stop someone who
  already runs programs as this user. }
procedure CheckInstalledFiles();
var
  Lines: TArrayOfString;
  I, P, Bad: Integer;
  Hash, Rel, Wrong: String;
begin
  Bad := 0;
  Wrong := '';
  if not LoadStringsFromFile(ExpandConstant('{app}\app.sha256'), Lines) then
  begin
    SuppressibleMsgBox('NetMon''s file list (app.sha256) is missing, so the installed files could not be checked. ' +
      'Run the Setup again.', mbError, MB_OK, IDOK);
    exit;
  end;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    P := Pos(' *', Lines[I]);
    if P > 0 then
    begin
      Hash := Copy(Lines[I], 1, P - 1);
      Rel := Copy(Lines[I], P + 2, Length(Lines[I]));
      try
        if CompareText(GetSHA256OfFile(ExpandConstant('{app}\') + Rel), Hash) <> 0 then
        begin
          Bad := Bad + 1;
          if Bad <= 5 then Wrong := Wrong + #13#10 + Rel;
        end;
      except
        Bad := Bad + 1;
        if Bad <= 5 then Wrong := Wrong + #13#10 + Rel + ' (missing)';
      end;
    end;
  end;
  if Bad > 0 then
  begin
    Log(Format('%d installed file(s) differ from app.sha256', [Bad]));
    SuppressibleMsgBox(Format('%d installed file(s) don''t match the Setup''s fingerprints:%s', [Bad, Wrong]) + #13#10#13#10 +
      'Something changed them while installing (often antivirus). Run the Setup again; if this repeats, rebuild NetMon.',
      mbError, MB_OK, IDOK);
  end
  else
    Log('All installed files match app.sha256');
end;

#ifdef SIGN
{ A signed build: NetMon.exe must still carry a signature that matches the file. Other statuses (for example a
  personal certificate that isn't trusted on this PC) are only logged. }
procedure CheckSignature();
var
  Code: Integer;
  Exe: String;
begin
  Exe := ExpandConstant('{app}\NetMon.exe');
  StringChangeEx(Exe, '''', '''''', True);
  if Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -Command "$s=(Get-AuthenticodeSignature -LiteralPath ''' + Exe + ''').Status; ' +
    'if(($s -eq ''NotSigned'') -or ($s -eq ''HashMismatch'')){exit 2}; exit 0"',
    '', SW_HIDE, ewWaitUntilTerminated, Code) then
  begin
    Log(Format('NetMon.exe signature check exit code %d', [Code]));
    if Code = 2 then
      SuppressibleMsgBox('NetMon.exe is no longer signed, or was changed after it was signed. ' +
        'Run the Setup again; if this repeats, rebuild NetMon.', mbError, MB_OK, IDOK);
  end;
end;
#endif

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    CheckInstalledFiles();
#ifdef SIGN
    CheckSignature();
#endif
  end;
end;

function InitializeSetup(): Boolean;
begin
  Result := AskToQuit();
end;

function InitializeUninstall(): Boolean;
begin
  Result := AskToQuit();
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{localappdata}\NetMon\data');
    { History is kept unless the user says Yes; "No" is the default and a silent uninstall never deletes it. }
    if DirExists(DataDir) and not UninstallSilent then
      if MsgBox('Also delete NetMon''s history and settings (devices, usage, activity)?',
                mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        DelTree(DataDir, True, True, True);
    RemoveDir(ExpandConstant('{localappdata}\NetMon'));
  end;
end;
