#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

#define AppName "StrikeWire"
#define AppPublisher "StrikeWire"
#define AppExeName "strike_wire.exe"
#define BuildDir "..\build"

[Setup]
AppId={{B8F3A2D1-7C4E-4F5A-9D2B-1E8F6A3C5D7E}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
LicenseFile=EULA.txt
OutputDir=..\dist
OutputBaseFilename=StrikeWire-{#AppVersion}-Setup
SetupIconFile=..\resources\icons\app-icon.ico
UninstallDisplayIcon={app}\{#AppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
LZMAUseSeparateProcess=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
DisableProgramGroupPage=yes
MinVersion=10.0

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#BuildDir}\strike_wire.exe"; DestDir: "{app}"; Flags: ignoreversion

Source: "{#BuildDir}\Qt6Core.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\Qt6Gui.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\Qt6Widgets.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\Qt6Network.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\Qt6Svg.dll"; DestDir: "{app}"; Flags: ignoreversion

Source: "{#BuildDir}\WinDivert.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BuildDir}\WinDivert64.sys"; DestDir: "{app}"; Flags: ignoreversion

Source: "{#BuildDir}\libssl-3-x64.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#BuildDir}\libcrypto-3-x64.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#BuildDir}\libssl-3.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#BuildDir}\libcrypto-3.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

Source: "{#BuildDir}\dxcompiler.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#BuildDir}\dxil.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

Source: "{#BuildDir}\platforms\*"; DestDir: "{app}\platforms"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#BuildDir}\imageformats\*"; DestDir: "{app}\imageformats"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#BuildDir}\tls\*"; DestDir: "{app}\tls"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#BuildDir}\styles\*"; DestDir: "{app}\styles"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#BuildDir}\iconengines\*"; DestDir: "{app}\iconengines"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#BuildDir}\networkinformation\*"; DestDir: "{app}\networkinformation"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "{#BuildDir}\generic\*"; DestDir: "{app}\generic"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist

Source: "{#BuildDir}\vc_redist.x64.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall skipifsourcedoesntexist

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{tmp}\vc_redist.x64.exe"; Parameters: "/install /quiet /norestart"; \
  StatusMsg: "Installing Visual C++ Runtime..."; \
  Check: VCRedistNeedsInstall; Flags: waituntilterminated skipifdoesntexist

Filename: "{app}\{#AppExeName}"; Description: "Launch {#AppName}"; \
  Flags: nowait postinstall skipifsilent shellexec

[UninstallDelete]
Type: filesandordirs; Name: "{app}\logs"
Type: filesandordirs; Name: "{app}\cache"

[Messages]
FinishedLabel=Setup has finished installing [name] on your computer.%n%nNote: If you previously installed a StrikeWire CA certificate for TLS interception, it will NOT be automatically removed. You can manage certificates via certmgr.msc if needed.

[Code]
function VCRedistNeedsInstall: Boolean;
var
  Version: String;
begin
  Result := True;
  if RegQueryStringValue(HKLM,
    'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\X64',
    'Version', Version) then
  begin
    if (CompareStr(Version, 'v14.38') >= 0) then
      Result := False;
  end;
end;

var
  ResultCode: Integer;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if MsgBox('StrikeWire has been removed.' + #13#10 + #13#10 +
      'If you installed a StrikeWire CA certificate for TLS interception, ' +
      'it has NOT been removed automatically.' + #13#10 + #13#10 +
      'Would you like to open Certificate Manager to remove it manually?',
      mbConfirmation, MB_YESNO) = IDYES then
    begin
      Exec('mmc.exe', 'certmgr.msc', '', SW_SHOWNORMAL, ewNoWait, ResultCode);
    end;
  end;
end;
