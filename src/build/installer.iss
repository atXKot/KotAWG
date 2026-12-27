; Inno Setup 6 script for KotAWG Windows 11 Network Gateway (v1.05)
; Produces: dist\KotAWG_1.05_Windows_x64.exe

#define MyAppName "KotAWG"
#ifndef MyAppVersion
  #define MyAppVersion "1.05"
#endif
#ifndef MyAppVersionQuad
  #define MyAppVersionQuad "1.0.5.0"
#endif
#define MyAppPublisher "atXKot"
#define MyAppExeName "KotAWG.exe"
#define MyAppDescription "KotAWG — Split-Tunneling Gateway for AmneziaVPN"

[Setup]
AppId={{8E9D5C42-4B71-4F2A-9B3E-71D6A0E3F812}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
VersionInfoVersion={#MyAppVersionQuad}
VersionInfoCompany=atXKot
VersionInfoDescription={#MyAppDescription}
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCopyright=Copyright (c) 2026 atXKot
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=KotAWG_{#MyAppVersion}_Windows_x64
SetupIconFile=..\assets\icons\kotawg.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
RestartApplications=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительные значки:"
Name: "autostart"; Description: "Запускать KotAWG автоматически при входе в Windows (свёрнутым в трей)"; GroupDescription: "Автозапуск:"; Flags: unchecked
Name: "cleaninstall"; Description: "Чистая установка (полностью удалить старую версию, все настройки, логи и кэш)"; GroupDescription: "Параметры установки:"; Flags: unchecked

#ifndef SourceDistDir
  #define SourceDistDir "..\dist\KotAWG"
#endif

[Files]
Source: "{#SourceDistDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "{#MyAppDescription}"
Name: "{group}\Удалить {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; Comment: "{#MyAppDescription}"

[Run]
; Harden C:\ProgramData\KotAWG (and \bin) ACL so standard Users cannot tamper with route backups or mihomo.exe (prevents LPE)
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""$r = Join-Path $env:ProgramData 'KotAWG'; $d = Join-Path $r 'bin'; New-Item -ItemType Directory -Force -Path $d | Out-Null; & icacls $r /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null; & icacls $d /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null"""; Flags: runhidden waituntilterminated
; Configure elevated Task Scheduler autostart (required for UAC apps on Windows 11)
Filename: "schtasks.exe"; Parameters: "/Create /F /RL HIGHEST /SC ONLOGON /TN ""KotAWG AutoStart"" /TR ""\""{app}\{#MyAppExeName}\"" --minimized"""; Tasks: autostart; Flags: runhidden waituntilterminated
; Launch KotAWG right after installation
Filename: "{app}\{#MyAppExeName}"; Description: "Запустить {#MyAppName} сейчас"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
; Stop running KotAWG cleanly, kill only KotAWG's mihomo instance, and restore all routes/metrics/NRPT before uninstalling
Filename: "taskkill.exe"; Parameters: "/IM KotAWG.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "KillKotAWG"
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""$ErrorActionPreference='SilentlyContinue'; Get-CimInstance Win32_Process -Filter \""Name='mihomo.exe'\"" | Where-Object {{ $_.CommandLine -like '*KotAWG*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"""; Flags: runhidden waituntilterminated; RunOnceId: "KillMihomo"
Filename: "{app}\{#MyAppExeName}"; Parameters: "--restore-routes"; Flags: runhidden waituntilterminated; RunOnceId: "RestoreRoutes"
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""$ErrorActionPreference='SilentlyContinue'; Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'KotAWG_DNS_Shield' }} | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache"""; Flags: runhidden waituntilterminated; RunOnceId: "CleanNrptShield"
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""KotAWG AutoStart"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAutoStart"

[Code]
function GetPreviousInstallLocation(): String;
var
  RegKey: String;
  InstDir: String;
begin
  Result := '';
  RegKey := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{8E9D5C42-4B71-4F2A-9B3E-71D6A0E3F812}_is1';
  if RegQueryStringValue(HKLM, RegKey, 'InstallLocation', InstDir) then
    Result := InstDir
  else if RegQueryStringValue(HKLM64, RegKey, 'InstallLocation', InstDir) then
    Result := InstDir
  else if RegQueryStringValue(HKCU, RegKey, 'InstallLocation', InstDir) then
    Result := InstDir;
end;

procedure CleanStopAndRestoreNetwork(const IsUninstall: Boolean);
var
  ResultCode: Integer;
  AppExe: String;
  PrevDir: String;
begin
  // 1. Stop KotAWG and only KotAWG's own mihomo.exe child (never touch third-party Clash/Mihomo instances)
  Exec('taskkill.exe', '/IM KotAWG.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('powershell.exe',
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
    '$ErrorActionPreference=''SilentlyContinue''; ' +
    'Get-CimInstance Win32_Process -Filter \"Name=''mihomo.exe''\" | ' +
    'Where-Object { $_.CommandLine -like ''*KotAWG*'' } | ' +
    'ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  // 2. Restore original AmneziaVPN metrics, /1-/32 routes, WeakHost, and NRPT via KotAWG --restore-routes
  if IsUninstall then
    AppExe := ExpandConstant('{app}\{#MyAppExeName}')
  else
  begin
    PrevDir := RemoveBackslashUnlessRoot(RemoveQuotes(GetPreviousInstallLocation()));
    if PrevDir <> '' then
      AppExe := PrevDir + '\{#MyAppExeName}'
    else
      AppExe := ExpandConstant('{autopf}\{#MyAppName}\{#MyAppExeName}');
  end;
  if FileExists(AppExe) then
    Exec(AppExe, '--restore-routes', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  // 3. Fallback guarantee: remove NRPT DNS shield (198.19.0.2) even if AppExe was already deleted
  Exec('powershell.exe',
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
    '$ErrorActionPreference=''SilentlyContinue''; ' +
    'Get-DnsClientNrptRule | Where-Object { $_.Comment -eq ''KotAWG_DNS_Shield'' } | Remove-DnsClientNrptRule -Force; ' +
    'Clear-DnsClientCache"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function GetPreviousUninstallString(): String;
var
  RegKey: String;
  UninstStr: String;
begin
  Result := '';
  RegKey := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{8E9D5C42-4B71-4F2A-9B3E-71D6A0E3F812}_is1';
  if RegQueryStringValue(HKLM, RegKey, 'UninstallString', UninstStr) then
    Result := UninstStr
  else if RegQueryStringValue(HKLM64, RegKey, 'UninstallString', UninstStr) then
    Result := UninstStr
  else if RegQueryStringValue(HKCU, RegKey, 'UninstallString', UninstStr) then
    Result := UninstStr;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  UninstExe: String;
  PrevDir: String;
  ProgDataDir: String;
  LocalAppDataDir: String;
  RoamingAppDataDir: String;
  ResultCode: Integer;
begin
  Result := '';
  // Always stop running KotAWG & restore routes before replacing files (never on wizard Cancel).
  // Without 'cleaninstall', user settings in %LOCALAPPDATA%\KotAWG are 100% preserved.
  CleanStopAndRestoreNetwork(False);
  if WizardIsTaskSelected('cleaninstall') then
  begin
    UninstExe := RemoveQuotes(GetPreviousUninstallString());
    PrevDir := RemoveBackslashUnlessRoot(RemoveQuotes(GetPreviousInstallLocation()));
    if (UninstExe <> '') and FileExists(UninstExe) then
    begin
      Exec(UninstExe, '/VERYSILENT /NORESTART /SUPPRESSMSGBOXES', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Sleep(400);
    end;
    Exec('schtasks.exe', '/Delete /F /TN "KotAWG AutoStart"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    if (PrevDir <> '') and DirExists(PrevDir) then
      DelTree(PrevDir, True, True, True);
    ProgDataDir := ExpandConstant('{commonappdata}\{#MyAppName}');
    if DirExists(ProgDataDir) then
      DelTree(ProgDataDir, True, True, True);
    LocalAppDataDir := ExpandConstant('{localappdata}\{#MyAppName}');
    if DirExists(LocalAppDataDir) then
      DelTree(LocalAppDataDir, True, True, True);
    RoamingAppDataDir := ExpandConstant('{userappdata}\{#MyAppName}');
    if DirExists(RoamingAppDataDir) then
      DelTree(RoamingAppDataDir, True, True, True);
  end;
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
end;

function InitializeUninstall(): Boolean;
begin
  CleanStopAndRestoreNetwork(True);
  Result := True;
end;
