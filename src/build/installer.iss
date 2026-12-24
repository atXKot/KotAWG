; Inno Setup 6 script for KotAWG Windows 11 Network Gateway (v1.02)
; Produces: dist\KotAWG_1.02_Windows_x64.exe

#define MyAppName "KotAWG"
#define MyAppVersion "1.02"
#define MyAppPublisher "atXKot"
#define MyAppExeName "KotAWG.exe"
#define MyAppDescription "KotAWG — Split-Tunneling Gateway for AmneziaVPN"

[Setup]
AppId={{8E9D5C42-4B71-4F2A-9B3E-71D6A0E3F812}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
VersionInfoVersion=1.0.2.0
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
; Configure elevated Task Scheduler autostart (required for UAC apps on Windows 11)
Filename: "schtasks.exe"; Parameters: "/Create /F /RL HIGHEST /SC ONLOGON /TN ""KotAWG AutoStart"" /TR ""\""{app}\{#MyAppExeName}\"" --minimized"""; Tasks: autostart; Flags: runhidden waituntilterminated
; Launch KotAWG right after installation
Filename: "{app}\{#MyAppExeName}"; Description: "Запустить {#MyAppName} сейчас"; Flags: nowait postinstall skipifsilent shellexec

[UninstallRun]
; Stop running processes and cleanly remove NRPT DNS shield + scheduled autostart task before uninstalling
Filename: "taskkill.exe"; Parameters: "/IM KotAWG.exe"; Flags: runhidden waituntilterminated; RunOnceId: "GracefulKotAWG"
Filename: "taskkill.exe"; Parameters: "/IM KotAWG.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "KillKotAWG"
Filename: "taskkill.exe"; Parameters: "/IM mihomo.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "KillMihomo"
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""$ErrorActionPreference='SilentlyContinue'; Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'KotAWG_DNS_Shield' }} | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache"""; Flags: runhidden waituntilterminated; RunOnceId: "CleanNrptShield"
Filename: "schtasks.exe"; Parameters: "/Delete /F /TN ""KotAWG AutoStart"""; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAutoStart"

[Code]
procedure CleanStopAndRestoreNetwork();
var
  ResultCode: Integer;
begin
  // 1. Polite WM_CLOSE first so KotAWG can run GatewayEngine.stop() cleanly
  Exec('taskkill.exe', '/IM KotAWG.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1200);
  // 2. Ensure no locked binaries remain before overwriting files
  Exec('taskkill.exe', '/IM KotAWG.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM mihomo.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  // 3. Guarantee NRPT DNS shield (198.19.0.2) is removed even if process was force-killed or setup is cancelled
  Exec('powershell.exe',
    '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' +
    '$ErrorActionPreference=''SilentlyContinue''; ' +
    'Get-DnsClientNrptRule | Where-Object { $_.Comment -eq ''KotAWG_DNS_Shield'' } | Remove-DnsClientNrptRule -Force; ' +
    'Clear-DnsClientCache"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function InitializeSetup(): Boolean;
begin
  CleanStopAndRestoreNetwork();
  Result := True;
end;

function InitializeUninstall(): Boolean;
begin
  CleanStopAndRestoreNetwork();
  Result := True;
end;
