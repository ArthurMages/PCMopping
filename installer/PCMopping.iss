#define MyAppName "PCMopping"
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#define MyAppExeName "PCMopping.exe"

[Setup]
AppId={{A40E0545-F589-4E39-97EE-B455AF4DF116}
AppName={#MyAppName}
AppVersion={#AppVersion}
AppPublisher=Arthur Mages
LicenseFile=..\LICENSE
DefaultDirName={localappdata}\Programs\PCMopping
DefaultGroupName=PCMopping
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist\installer
OutputBaseFilename=PCMopping-Setup-{#AppVersion}
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\PCMopping.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\PCMopping"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{autodesktop}\PCMopping"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Lancer PCMopping"; Flags: postinstall nowait skipifsilent
