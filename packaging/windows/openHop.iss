; Manual, private development build only. No unattended upgrades or public release.
#ifndef AppVersion
  #error Supply the verified bundle version via build_installer.py
#endif
#define Title "openHop Repeater (Development)"
#define Root "openHop Repeater Dev"
[Setup]
AppId=openHop.Repeater.Native.Development
AppName={#Title}
AppVersion={#AppVersion}
AppPublisher=openHop
DefaultDirName={autopf}\{#Root}
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableWelcomePage=no
UsePreviousAppDir=no
UsePreviousTasks=no
AllowCancelDuringInstall=no
PrivilegesRequired=admin
MinVersion=10.0.22000
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
OutputBaseFilename=openHop-Repeater-{#AppVersion}-windows-x64-DEV
OutputDir=artifacts
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
SetupIconFile=payload\icons\green.ico
UninstallDisplayIcon={app}\icons\green.ico
CloseApplications=no
RestartApplications=no
ChangesAssociations=no

[Messages]
WelcomeLabel2=This unsigned test build installs the openHop engine, tray and WebUI. No separate Python installation is needed.%n%nUse a Windows 11 test machine. Access is local to this PC. Uninstalling keeps your node data. To restore it, run this same installer as the same Windows user. In-place upgrades are not enabled yet.

[Tasks]
Name: "service"; Description: "Run before sign-in and keep running after sign-out (Windows service)"; GroupDescription: "Leave unchecked to run only with the desktop app."
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "payload\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "installer_host.py"; DestDir: "{app}"; Flags: ignoreversion; AfterInstall: ProvisionHost

[Icons]
Name: "{commonprograms}\{#Title}"; Filename: "{app}\runtime\pythonw.exe"; Parameters: "{code:TrayArgs}"; WorkingDir: "{app}"; IconFilename: "{app}\icons\green.ico"
Name: "{commondesktop}\{#Title}"; Filename: "{app}\runtime\pythonw.exe"; Parameters: "{code:TrayArgs}"; WorkingDir: "{app}"; IconFilename: "{app}\icons\green.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\runtime\pythonw.exe"; Parameters: "{code:TrayArgs}"; WorkingDir: "{app}"; Description: "Open openHop Repeater and start setup in your browser"; Flags: nowait postinstall skipifsilent runasoriginaluser; Check: CanLaunch

[Code]
var
  Extracted, Provisioned: Boolean;
  HostAction: String;

function TrayArgs(Param: String): String;
begin
  Result := ExpandConstant('-I -B -m repeater.windows_host.desktop --data-dir "{commonappdata}\{#Root}" --icons "{app}\icons" --open');
  if WizardIsTaskSelected('service') then
    Result := Result + ' --service-name OpenHopRepeaterDev';
end;

function ManageHost(Base, Action: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(Base + '\runtime\python.exe', '-I -B "' + Base + '\installer_host.py" ' + Action,
    Base, SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Stamp, Mode, OperatorId, Stage: String;
  Retained, Registered, Confirmed: Boolean;
  I: Integer;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\{#Root}')) <> 0 then begin
    Result := 'Use the default Program Files location.';
    Exit;
  end;
  if DirExists(ExpandConstant('{app}')) then begin
    Result := 'An existing application was found. No files were changed. In-place upgrades are not enabled in this build.';
    Exit;
  end;
  Retained := DirExists(ExpandConstant('{commonappdata}\{#Root}'));
  Registered := RegQueryStringValue(HKLM64, 'SOFTWARE\openHop\RepeaterDev', 'State', Stamp);
  if Retained <> Registered then begin
    Result := 'The node directory or its installation record is missing. Restore the original data before continuing.';
    Exit;
  end;
  Mode := 'desktop';
  if WizardIsTaskSelected('service') then Mode := 'service';
  HostAction := Mode;
  if WizardSilent then begin
    OperatorId := ExpandConstant('{param:OPERATOR|}');
    Result := 'An explicit Windows user SID is required for silent testing.';
    if Copy(OperatorId, 1, 4) <> 'S-1-' then Exit;
    for I := 2 to Length(OperatorId) do
      if Pos(OperatorId[I], '0123456789-') = 0 then Exit;
    HostAction := HostAction + ' --operator ' + OperatorId;
  end;
  if Retained then begin
    if Copy(Stamp, Length(Stamp) - Length(Mode), Length(Mode) + 1) <> ':' + Mode then begin
      Result := 'Go back and select the same Windows service or desktop choice as the original installation.';
      Exit;
    end;
    if WizardSilent then
      Confirmed := ExpandConstant('{param:RESTORE|0}') = '1'
    else
      Confirmed := MsgBox('Reopen the retained node with this installation? Its identity, settings and history will be kept.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
    if not Confirmed then begin
      Result := 'The retained node was not changed.';
      Exit;
    end;
    HostAction := HostAction + ' --restore';
  end else if ExpandConstant('{param:RESTORE|0}') = '1' then begin
    Result := 'No retained installation was found.';
    Exit;
  end;
  { Preflight the account, directory, service and port before installing any files.
    Inno does not treat Abort in AfterInstall as a failed installation. }
  Result := 'Could not verify the bundled runtime.';
  try
    if not Extracted then begin
      ExtractTemporaryFiles('{app}\*');
      Extracted := True;
    end;
    Stage := ExpandConstant('{tmp}') + '\{app}';
    if ManageHost(Stage, HostAction + ' --check') then Result := ''
    else Result := 'Check that port 8000 is free, the service name is unused and this is the original operator and installer.';
  except
    Log('Could not stage the openHop runtime for preflight.');
  end;
end;

procedure ProvisionHost;
begin
  Provisioned := ManageHost(ExpandConstant('{app}'), HostAction);
  if not Provisioned then begin
    Log('openHop host provisioning failed after preflight.');
    SuppressibleMsgBox('Windows could not start openHop. No browser will open. Uninstall this test application before retrying. Keep the node data.', mbError, MB_OK, IDOK);
  end;
end;

function CanLaunch(): Boolean;
begin
  Result := Provisioned;
end;

function GetCustomSetupExitCode(): Integer;
begin
  Result := 0;
  if not Provisioned then Result := 20;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and not Provisioned then begin
    WizardForm.FinishedHeadingLabel.Caption := 'openHop could not be started';
    WizardForm.FinishedLabel.Caption := 'Uninstall the test application before retrying. Keep the node data.';
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  { Only remove the service after the user has confirmed uninstall. }
  if CurUninstallStep = usUninstall then begin
    if not ManageHost(ExpandConstant('{app}'), 'remove') then begin
      SuppressibleMsgBox('Exit the openHop tray first, then try uninstalling again. Node data will be kept.', mbError, MB_OK, IDOK);
      Abort;
    end;
  end;
end;
