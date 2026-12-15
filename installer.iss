; Doğrudan değil, scripts\package.ps1 ile derlenir (sürümü ve kaynak klasörü o verir).
#ifndef AppVersion
  #error AppVersion verilmedi: scripts\package.ps1 kullanin
#endif

[Setup]
AppId={{C3F6A134-5D9E-4BA3-9042-SUPERDPI0001}
AppName=SuperDpi
AppVersion={#AppVersion}
AppPublisher=Nitoeus
AppPublisherURL=https://github.com/Nitoeus/SuperDpi
DefaultDirName={autopf}\SuperDpi
DefaultGroupName=SuperDpi
PrivilegesRequired=admin
DisableProgramGroupPage=yes
OutputDir=releases
OutputBaseFilename=SuperDpi-{#AppVersion}-Setup
SetupIconFile=assets\icon.ico
; Güncellemede kısayol simgesi önbellekte eski kalmasın.
ChangesAssociations=yes
UninstallDisplayIcon={app}\superdpi.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=force

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Excludes: "*.log,WinDivert.dll,WinDivert64.sys"; Flags: ignoreversion recursesubdirs createallsubdirs
; ignoreversion yok: aynı sürümse dokunulmaz, yüklü sürücü güncellemeyi engellemesin.
Source: "{#SourceDir}\WinDivert.dll"; DestDir: "{app}"
Source: "{#SourceDir}\WinDivert64.sys"; DestDir: "{app}"

[Icons]
Name: "{autoprograms}\SuperDpi"; Filename: "{app}\superdpi.exe"
Name: "{autodesktop}\SuperDpi"; Filename: "{app}\superdpi.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\superdpi.exe"; Description: "{cm:LaunchProgram,SuperDpi}"; Flags: nowait postinstall skipifsilent runascurrentuser
; Uygulama içinden güncelleme (/SILENT) bitince yeniden aç.
Filename: "{app}\superdpi.exe"; Flags: nowait skipifnotsilent

[UninstallRun]
; Pencere kapatma isteği uygulamayı tepsiye indirir; bu yüzden önce zorla kapat, sonra DNS ve görevi geri al.
Filename: "{sys}\taskkill.exe"; Parameters: "/f /im superdpi.exe"; Flags: runhidden; RunOnceId: "StopApp"
Filename: "{app}\superdpi.exe"; Parameters: "--uninstall"; Flags: runhidden; RunOnceId: "Cleanup"
