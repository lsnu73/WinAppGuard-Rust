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
CloseApplications=force
CloseApplicationsFilter=ui.exe
RestartApplications=no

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
Filename: "{app}\{#AppExeName}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent runascurrentuser

[Code]
function GetWindowThreadProcessId(hWnd: HWND; var lpdwProcessId: DWORD): DWORD;
  external 'GetWindowThreadProcessId@user32.dll stdcall';
function OpenProcess(dwDesiredAccess: DWORD; bInheritHandle: BOOL; dwProcessId: DWORD): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function TerminateProcess(hProcess: THandle; uExitCode: UINT): BOOL;
  external 'TerminateProcess@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

var
  RemoveUserData: Boolean;

procedure TerminateRunningUi;
var
  Wnd: HWND;
  Pid: DWORD;
  Proc: THandle;
  Attempt: Integer;
begin
  { 界面已提权且会拦截 WM_CLOSE 弹关闭确认，Restart Manager 默认关闭可能失败，这里按窗口标题精确终止 }
  for Attempt := 1 to 10 do
  begin
    Wnd := FindWindowByWindowName('WinAppGuard');
    if Wnd = 0 then
      Exit;
    Pid := 0;
    GetWindowThreadProcessId(Wnd, Pid);
    if Pid = 0 then
      Exit;
    Proc := OpenProcess($0001, False, Pid);
    if Proc <> 0 then
    begin
      TerminateProcess(Proc, 1);
      CloseHandle(Proc);
    end;
    Sleep(200);
  end;
end;

function InitializeUninstall(): Boolean;
var
  Answer: Integer;
begin
  RemoveUserData := False;
  Result := True;

  { 静默卸载默认保留用户数据，便于无人值守脚本 }
  if UninstallSilent then
    Exit;

  Answer := MsgBox(
    '卸载 WinAppGuard 时，是否同时删除本机保存的用户数据？' + #13#10 + #13#10 +
    '是(Y)：卸载程序，并删除全部用户数据（规则、日志、审计与 DNS 记录、流量统计、告警等，删除后无法恢复）' + #13#10 +
    '否(N)：仅卸载程序，保留用户数据（重新安装后可恢复原有规则与设置）' + #13#10 +
    '取消：不卸载',
    mbConfirmation, MB_YESNOCANCEL);
  if Answer = IDCANCEL then
  begin
    Result := False;
    Exit;
  end;
  RemoveUserData := (Answer = IDYES);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  SvcPath: String;
  SvcParams: String;
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    SvcPath := ExpandConstant('{app}\svc.exe');
    if FileExists(SvcPath) then
    begin
      if RemoveUserData then
        SvcParams := '--uninstall-service'
      else
        SvcParams := '--uninstall-service --keep-data';
      Exec(SvcPath, SvcParams, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;
  end;
end;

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
  TerminateRunningUi;
  Result := '';
end;
