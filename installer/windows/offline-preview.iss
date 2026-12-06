; Standalone installer for the read-only preview, not the Red Night engine.
[Setup]
AppId=NightRecon.RedNight.OfflinePreview
AppName=Red Night Offline Preview
AppVersion=0.1.0
AppPublisher=NightRecon
DefaultDirName={localappdata}\Programs\Red Night Offline Preview
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputBaseFilename=RedNightOfflinePreview-Setup
Compression=lzma2
SolidCompression=yes

[Files]
Source: "{#PreviewSource}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Red Night Offline Preview"; Filename: "{app}\RedNightOfflinePreview.exe"; WorkingDir: "{app}"
