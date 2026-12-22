#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

#define AppName "WinAppGuard"
#define AppExeName "ui.exe"

[Setup]
AppId={{8C2E5A1D-7B4F-4C0A-9D31-5E6F7A8B9C01}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppName}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename={#AppName}-Setup-{#AppVersion}
SetupIconFile=..\crates\ui\assets\app.ico
UninstallDisplayIcon={app}\{#AppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
Source: "..\target\release\svc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\wfp-smoke.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\svc.exe"; Parameters: "--install-service"; StatusMsg: "Installing WinAppGuard service..."; Flags: runhidden waituntilterminated; Check: ServiceNotInstalled
Filename: "{app}\svc.exe"; Parameters: "--start-service"; StatusMsg: "Starting WinAppGuard service..."; Flags: runhidden waituntilterminated; Check: ServiceInstalled
Filename: "{app}\{#AppExeName}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\svc.exe"; Parameters: "--uninstall-service --keep-data"; RunOnceId: "WagUninstallService"; Flags: runhidden waituntilterminated

[Code]
function ServiceInstalled: Boolean;
begin
  Result := RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\WinAppGuardSvc');
end;

function ServiceNotInstalled: Boolean;
begin
  Result := not ServiceInstalled;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  if ServiceInstalled then
    Exec('net.exe', 'stop WinAppGuardSvc /y', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
