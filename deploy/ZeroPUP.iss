; ZeroPUP Windows x64 Installer Script (Inno Setup 6)
; Installer-only architecture: installs to Program Files\ZeroPUP + LocalSystem ZeroPUPGuardSvc + ProgramData\ZeroPUP

#ifndef APP_VERSION
  #define APP_VERSION "1.1.7.3"
#endif

#ifndef BUILD_DIR
  #define BUILD_DIR "..\build\v" + APP_VERSION + "\bin\Release"
#endif

#ifndef OUTPUT_DIR
  #define OUTPUT_DIR "..\dist"
#endif

#ifndef OUTPUT_FILENAME
  #define OUTPUT_FILENAME "ZeroPUP-" + APP_VERSION + "-windows-x64-setup"
#endif

#define APP_NAME "ZeroPUP"
#define APP_PUBLISHER "ZeroPUP Open Source"
#define APP_URL "https://github.com/heyang1743/ZeroPUP"
#define APP_GUARD_EXE "ZeroPUPGuard.exe"
#define APP_UI_EXE "ZeroPUPUI.exe"
#define APP_POPUP_EXE "ZeroPUPPopupBlocker.exe"
#define APP_WIN7_BAT "ZeroPUP-Win7-Console.bat"
#define APP_ICON_FILE "ZeroPUP.ico"
#define APP_SVC_NAME "ZeroPUPGuardSvc"

[Setup]
AppId={{8c94b2d1-6f35-4e7a-9b14-2d8a7e5c3109}
SetupMutex=Global\ZeroPUPSetupMutex
AppName={#APP_NAME}
AppVersion={#APP_VERSION}
AppVerName={#APP_NAME} {#APP_VERSION}
VersionInfoVersion={#APP_VERSION}
AppPublisher={#APP_PUBLISHER}
AppPublisherURL={#APP_URL}
AppSupportURL={#APP_URL}/issues
AppUpdatesURL={#APP_URL}/releases
DefaultDirName={autopf}\{#APP_NAME}
DefaultGroupName={#APP_NAME}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
; Supports Windows 7 SP1 x64 through Windows 11 x64 in a single adaptive installer
; (Note: build with Inno Setup 6.2.2 or earlier to preserve Windows 7 SP1 installer stub support)
MinVersion=6.1sp1
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OUTPUT_DIR}
OutputBaseFilename={#OUTPUT_FILENAME}
SetupIconFile=..\src\ui\assets\ZeroPUP.ico
UninstallDisplayIcon={app}\{#APP_GUARD_EXE}
UninstallDisplayName={#APP_NAME}
CloseApplications=yes
RestartApplications=no
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
LicenseFile=..\LICENSE

[Languages]
Name: "zh_CN"; MessagesFile: "languages\ChineseSimplified.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
zh_CN.TaskDesktopIcon=创建桌面快捷方式
en.TaskDesktopIcon=Create a desktop shortcut
zh_CN.TaskAutoStartUI=开机自动启动托盘界面（后台系统服务始终开机自启）
en.TaskAutoStartUI=Start tray UI at Windows logon (background service always starts at boot)
zh_CN.TaskAutoStartPopup=开机自动启动独立垃圾广告弹窗拦截器（免 UAC 托盘常驻）
en.TaskAutoStartPopup=Start standalone Popup Blocker at logon (zero-UAC tray resident)
zh_CN.StatusInstallSvc=正在注册并启动 ZeroPUPGuardSvc 系统服务与防篡改加固...
en.StatusInstallSvc=Registering and starting ZeroPUPGuardSvc with self-defense hardening...
zh_CN.LaunchUI=立即打开 ZeroPUP 主界面
en.LaunchUI=Launch ZeroPUP now
zh_CN.LaunchConsole=立即打开 ZeroPUP 控制台
en.LaunchConsole=Launch ZeroPUP Console now
zh_CN.AskDeleteData=是否同时删除 C:\ProgramData\ZeroPUP 下的日志、白名单与隔离区文件？%n%n如果您隔离过可能误报的文件，建议点击「否」保留数据。
en.AskDeleteData=Do you also want to delete logs, allowlist, and quarantined files under C:\ProgramData\ZeroPUP?%n%nClick No if you wish to keep your quarantine vault and settings.
zh_CN.SilentBlocked=ZeroPUP 强力自保护已开启，禁止静默卸载或静默覆盖安装。请以交互模式运行并完成人机安全验证。
en.SilentBlocked=ZeroPUP Self-Defense is active. Silent uninstall or silent overwrite is blocked. Please run interactively and complete security verification.
zh_CN.AuthFailed=未通过 ZeroPUP 人机安全验证，已取消本次维护操作。
en.AuthFailed=ZeroPUP security verification was cancelled or failed. Maintenance aborted.

[Tasks]
Name: "desktopicon"; Description: "{cm:TaskDesktopIcon}"
Name: "autostartui"; Description: "{cm:TaskAutoStartUI}"; Check: IsWin10OrNewer
Name: "autostartpopup"; Description: "{cm:TaskAutoStartPopup}"

[Files]
Source: "{#BUILD_DIR}\{#APP_GUARD_EXE}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BUILD_DIR}\{#APP_POPUP_EXE}"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
; Modern Slint GUI components: installed ONLY on Windows 10 (1809+) / Windows 11
Source: "{#BUILD_DIR}\{#APP_UI_EXE}"; DestDir: "{app}"; Flags: ignoreversion; Check: IsWin10OrNewer
Source: "{#BUILD_DIR}\slint_cpp.dll"; DestDir: "{app}"; Flags: ignoreversion; Check: IsWin10OrNewer
; Windows 7 SP1 / 8.x console launcher & standalone shortcut icon: installed ONLY on pre-Win10 1809 systems
Source: "{#BUILD_DIR}\{#APP_WIN7_BAT}"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist; Check: IsLegacyWin
Source: "..\src\ui\assets\{#APP_ICON_FILE}"; DestDir: "{app}"; Flags: ignoreversion; Check: IsLegacyWin
Source: "{#BUILD_DIR}\vcruntime140*.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#BUILD_DIR}\msvcp140*.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#BUILD_DIR}\concrt140.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#BUILD_DIR}\rules\*"; DestDir: "{app}\rules"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.zh-CN.md"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
; ProgramData runtime directory — ZeroPUPGuardSvc further locks this to SYSTEM-only write on startup
Name: "{commonappdata}\{#APP_NAME}"; Flags: uninsneveruninstall

[Icons]
; Windows 10 (1809+) / Windows 11 shortcuts -> Slint GUI
Name: "{group}\{#APP_NAME}"; Filename: "{app}\{#APP_UI_EXE}"; WorkingDir: "{app}"; Check: IsWin10OrNewer
Name: "{commondesktop}\{#APP_NAME}"; Filename: "{app}\{#APP_UI_EXE}"; WorkingDir: "{app}"; Tasks: desktopicon; Check: IsWin10OrNewer
; Windows 7 SP1 / 8.x shortcuts -> interactive console BAT with ZeroPUP shield icon
Name: "{group}\{#APP_NAME}"; Filename: "{app}\{#APP_WIN7_BAT}"; WorkingDir: "{app}"; IconFilename: "{app}\{#APP_ICON_FILE}"; Check: IsLegacyWin
Name: "{commondesktop}\{#APP_NAME}"; Filename: "{app}\{#APP_WIN7_BAT}"; WorkingDir: "{app}"; IconFilename: "{app}\{#APP_ICON_FILE}"; Tasks: desktopicon; Check: IsLegacyWin
; Universal Win7 ~ Win11 standalone Popup Blocker & Uninstaller shortcuts
Name: "{group}\{#APP_NAME} 弹窗拦截器"; Filename: "{app}\{#APP_POPUP_EXE}"; WorkingDir: "{app}"
Name: "{group}\{cm:UninstallProgram,{#APP_NAME}}"; Filename: "{uninstallexe}"

[Registry]
; Optional logon tray UI startup (Win10 1809+ / Win11 only)
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ZeroPUPUI"; ValueData: """{app}\{#APP_UI_EXE}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostartui; Check: IsWin10OrNewer
; Optional logon standalone Popup Blocker tray startup (Win7 SP1 ~ Win11)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ZeroPUPPopupBlocker"; ValueData: """{app}\{#APP_POPUP_EXE}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostartpopup

[Run]
; Register LocalSystem service (configures SCM 1s/2s/5s auto-recovery & starts service;
; service startup automatically applies Program Files & ProgramData NTFS ACL + DACL locks)
Filename: "{app}\{#APP_GUARD_EXE}"; Parameters: "--install-service"; StatusMsg: "{cm:StatusInstallSvc}"; Flags: runhidden waituntilterminated
Filename: "{app}\{#APP_UI_EXE}"; Description: "{cm:LaunchUI}"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: IsWin10OrNewer
Filename: "{app}\{#APP_WIN7_BAT}"; Description: "{cm:LaunchConsole}"; Flags: nowait postinstall skipifsilent shellexec; Check: IsLegacyWin

[UninstallRun]
; Authorized maintenance unlock + service stop/removal before Inno Setup removes {app}
Filename: "{app}\{#APP_GUARD_EXE}"; Parameters: "--uninstall-service"; Flags: runhidden waituntilterminated; RunOnceId: "ZeroPUPUninstallSvc"

[Code]
// True on Windows 10 1809 (Build 17763) and Windows 11+ where Slint UI (ZeroPUPUI.exe) is supported.
function IsWin10OrNewer(): Boolean;
var
  Version: TWindowsVersion;
begin
  GetWindowsVersionEx(Version);
  Result := (Version.Major > 10) or ((Version.Major = 10) and (Version.Build >= 17763));
end;

function IsLegacyWin(): Boolean;
begin
  Result := not IsWin10OrNewer();
end;

// Resolve the ACTUAL directory of any currently registered ZeroPUPGuardSvc (even if previously
// installed from a different folder/build) so maintenance verification always launches the exact
// paired ZeroPUPUI.exe matching the running service's compile-time SHA-256 baseline.
function GetActiveServiceInstallDir(const FallbackDir: string): string;
var
  ImgPath, ExePath: string;
  P: Integer;
begin
  Result := FallbackDir;
  if RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Services\{#APP_SVC_NAME}', 'ImagePath', ImgPath) then
  begin
    ImgPath := Trim(ImgPath);
    if Length(ImgPath) > 0 then
    begin
      if ImgPath[1] = '"' then
      begin
        Delete(ImgPath, 1, 1);
        P := Pos('"', ImgPath);
        if P > 1 then
          ExePath := Copy(ImgPath, 1, P - 1)
        else
          ExePath := ImgPath;
      end
      else
      begin
        P := Pos(' ', ImgPath);
        if P > 1 then
          ExePath := Copy(ImgPath, 1, P - 1)
        else
          ExePath := ImgPath;
      end;
      if (ExePath <> '') and FileExists(ExePath) then
        Result := ExtractFileDir(ExePath);
    end;
  end;
end;

function IsExistingSelfDefenseActive(const InstallDir: string): Boolean;
var
  GuardExe: string;
  ResultCode: Integer;
begin
  Result := False;
  GuardExe := AddBackslash(InstallDir) + '{#APP_GUARD_EXE}';
  if FileExists(GuardExe) then
  begin
    // v1.1.5+ ZeroPUPGuard.exe --check-self-defense exits 0 ONLY when Self-Defense is active & locked
    if Exec(GuardExe, '--check-self-defense', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    begin
      Result := (ResultCode = 0);
    end;
  end;
end;

function AuthorizeMaintenanceIfNeeded(const InstallDir: string; const Reason: string;
  const IsSilent: Boolean; var OutError: string): Boolean;
var
  UiExe: string;
  GuardExe: string;
  ResultCode: Integer;
begin
  Result := True;
  OutError := '';
  if not IsExistingSelfDefenseActive(InstallDir) then
    Exit;

  // Hard-block /VERYSILENT and /SILENT uninstall or overwrite while Self-Defense is active
  if IsSilent then
  begin
    OutError := ExpandConstant('{cm:SilentBlocked}');
    Result := False;
    Exit;
  end;

  UiExe := AddBackslash(InstallDir) + '{#APP_UI_EXE}';
  GuardExe := AddBackslash(InstallDir) + '{#APP_GUARD_EXE}';

  // Win10 1809+ / Win11 with Slint UI installed: launch ZeroPUPUI --maintenance-auth
  if IsWin10OrNewer() and FileExists(UiExe) then
  begin
    if Exec(UiExe, '--maintenance-auth --reason ' + Reason, InstallDir, SW_SHOWNORMAL,
            ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
    begin
      Result := True;
    end
    else
    begin
      OutError := ExpandConstant('{cm:AuthFailed}');
      Result := False;
    end;
    Exit;
  end;

  // Windows 7 SP1 / 8.x (no ZeroPUPUI.exe installed): launch ZeroPUPGuard's built-in
  // pure Win32 GDI 6-digit anti-OCR challenge dialog to verify, stop service, and unlock dirs!
  if FileExists(GuardExe) then
  begin
    if Exec(GuardExe, '--interactive-stop-service', InstallDir, SW_HIDE,
            ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
    begin
      Result := True;
    end
    else
    begin
      OutError := ExpandConstant('{cm:AuthFailed}');
      Result := False;
    end;
    Exit;
  end;

  OutError := ExpandConstant('{cm:AuthFailed}');
  Result := False;
end;

function PrepareExistingInstallationForMaintenance(const InstallDir: string): Boolean;
var
  GuardExe: string;
  ResultCode: Integer;
begin
  Result := True;
  GuardExe := AddBackslash(InstallDir) + '{#APP_GUARD_EXE}';
  if FileExists(GuardExe) then
  begin
    // 1. Authorized maintenance unlock + graceful close of ZeroPUPUI.exe (releases slint_cpp.dll)
    Exec(GuardExe, '--prepare-maintenance', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(300);
    // 2. Stop ZeroPUPGuardSvc and wait until SERVICE_STOPPED + recursively unlock InstallDir/ProgramData
    Exec(GuardExe, '--stop-service', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(300);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  AuthErr: string;
  ActiveDir: string;
begin
  Result := '';
  ActiveDir := GetActiveServiceInstallDir(ExpandConstant('{app}'));
  if not AuthorizeMaintenanceIfNeeded(ActiveDir, 'upgrade', WizardSilent, AuthErr) then
  begin
    Result := AuthErr;
    Exit;
  end;
  PrepareExistingInstallationForMaintenance(ActiveDir);
  if CompareText(ActiveDir, ExpandConstant('{app}')) <> 0 then
    PrepareExistingInstallationForMaintenance(ExpandConstant('{app}'));
end;

function InitializeUninstall(): Boolean;
var
  AuthErr: string;
  ActiveDir: string;
begin
  ActiveDir := GetActiveServiceInstallDir(ExpandConstant('{app}'));
  Result := AuthorizeMaintenanceIfNeeded(ActiveDir, 'uninstall', UninstallSilent, AuthErr);
  if (not Result) and (not UninstallSilent) and (AuthErr <> '') then
  begin
    MsgBox(AuthErr, mbError, MB_OK);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: string;
  GuardExe: string;
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    GuardExe := ExpandConstant('{app}\{#APP_GUARD_EXE}');
    if FileExists(GuardExe) then
    begin
      Exec(GuardExe, '--prepare-maintenance', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Sleep(300);
    end;
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{commonappdata}\{#APP_NAME}');
    if DirExists(DataDir) then
    begin
      if not UninstallSilent then
      begin
        if MsgBox(ExpandConstant('{cm:AskDeleteData}'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        begin
          DelTree(DataDir, True, True, True);
        end;
      end;
    end;
  end;
end;
