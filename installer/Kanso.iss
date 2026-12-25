; Kanso v2.3.0 — Inno Setup 6 installer script
; Installs to C:\Kanso (short ASCII path, avoids Cyrillic/bracket pythonnet loader errors),
; removes Zone.Identifier marks, checks .NET Framework 4.8 and WebView2 Runtime,
; and preserves existing config.json / network_profiles.json on upgrade.

#define MyAppName "Kanso"
#define MyAppVersion "2.3.0"
#define MyAppPublisher "Jez"
#define MyAppURL "https://github.com/jezevi/Kanso"
#define MyAppExeName "Kanso.exe"

[Setup]
AppId={{8C9E5A1B-6D2F-4F7A-9C3B-2E5A8B7D1F40}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName=C:\Kanso
DisableDirPage=no
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=..\dist_kanso
OutputBaseFilename=Kanso-Setup-v{#MyAppVersion}
SetupIconFile=..\ui\kanso.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist_kanso\Kanso\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist_kanso\Kanso\README_БЕЗОПАСНОСТЬ.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist_kanso\Kanso\_internal\*"; DestDir: "{app}\_internal"; Flags: ignoreversion recursesubdirs createallsubdirs
; Preserve existing user config on upgrade
Source: "..\dist_kanso\Kanso\config.json"; DestDir: "{app}"; Flags: onlyifdoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Get-ChildItem -LiteralPath '{app}' -Recurse | Unblock-File -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent shellexec

[Code]
function HasDotNet48(): Boolean;
var
  Release: Cardinal;
begin
  Result := RegQueryDWordValue(HKLM, 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full', 'Release', Release)
            and (Release >= 528040);
end;

function HasWebView2(): Boolean;
var
  Ver: String;
begin
  Result :=
    (RegQueryStringValue(HKLM64, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0')) or
    (RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0')) or
    (RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Ver) and (Ver <> '') and (Ver <> '0.0.0.0'));
end;

function InitializeSetup(): Boolean;
var
  Msg: String;
begin
  Result := True;
  Msg := '';
  if not HasDotNet48() then
    Msg := Msg + '- .NET Framework 4.8 не найден (нужен для запуска UI).' + #13#10;
  if not HasWebView2() then
    Msg := Msg + '- Microsoft Edge WebView2 Runtime не найден (нужен для окна Kanso).' + #13#10;
  if Msg <> '' then
    MsgBox('Обнаружены отсутствующие компоненты Windows:' + #13#10#13#10 + Msg + #13#10 +
           'Установка продолжится, но для запуска Kanso установите их с сайта Microsoft.', mbInformation, MB_OK);
end;
