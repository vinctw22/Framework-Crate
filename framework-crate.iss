; Framework Crate all-users installer (Inno Setup 6).
;
; Canonical source compiled by .github/workflows/ci.yml on v* tags. CI passes
; /DMyAppVersion=<Cargo.toml version>; keep the fallback below equal to
; Cargo.toml's version so direct ISCC debugging works without a build script.
#ifndef MyAppVersion
  #define MyAppVersion "0.9.13"
#endif

#define MyAppName "Framework Crate"
#define MyAppPublisher "Framework Crate"
#define MyAppURL "https://github.com/vinctw22/Framework-Crate"
#define MyAppExeName "framework-crate.exe"

[Setup]
; Stable AppId: upgrades replace the same Settings entry and uninstaller.
AppId={{C7165D6D-ADB1-4252-8A0C-67732FBAB266}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppCopyright=Copyright (c) 2026 Vincent Chang
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\Framework Crate
DisableDirPage=yes
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=dist
OutputBaseFilename=FrameworkCrate-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
SetupIconFile=assets\app.ico
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\{#MyAppExeName}
Uninstallable=yes
; Local\ matches the app's per-session single-instance mutex. Setup asks the
; user to close the app instead of force-terminating it (fan state matters).
AppMutex=Local\FrameworkCrateSingleInstance
CloseApplications=no
RestartApplications=no
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoCopyright=Copyright (c) 2026 Vincent Chang
VersionInfoDescription={#MyAppName} installer
LicenseFile=LICENSE

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "target\release\framework-crate.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
; The app manifest requires administrator. A postinstall entry defaults to
; runasoriginaluser (non-elevated), which makes CreateProcess fail with 740;
; runascurrentuser inherits Setup's elevated token.
Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runascurrentuser

[UninstallRun]
; Restore hardware defaults before the app files are removed. The uninstaller
; is elevated, and AppMutex keeps the app closed for this step.
Filename: "{app}\{#MyAppExeName}"; Parameters: "--uninstall-cleanup"; Flags: runhidden waituntilterminated; RunOnceId: "RestoreHardwareDefaults"; Check: AppDirIsTrusted
; Direct fallback for environments where the exe is already missing. The
; --remove-tasks call below is idempotent and covers both tasks.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""FrameworkCrateHandover"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "DelHandoverTask"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""FrameworkCrate"" /F"; Flags: runhidden waituntilterminated; RunOnceId: "DelStartupTask"
Filename: "{app}\{#MyAppExeName}"; Parameters: "--remove-tasks"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAppTasks"; Check: AppDirIsTrusted

[Code]
function PathIsUnderAutopf(const Path: String): Boolean;
var
  Root: String;
begin
  Root := ExpandConstant('{autopf}');
  Result := False;
  if Length(Path) <= Length(Root) then
    Exit;
  if CompareText(Copy(Path, 1, Length(Root)), Root) <> 0 then
    Exit;
  Result := Path[Length(Root) + 1] = '\';
end;

const
  // Runs from an elevated uninstaller before it executes anything from the
  // app directory. The check is inline so no user-writable script can be
  // swapped in. Exit codes: 0 trusted, 3 reparse point, 4 untrusted owner,
  // 5 untrusted modify ACE, 6 path escape, 7 null, absent or empty DACL.
  // Any launch or parse failure is treated as untrusted.
  //
  // A null, absent or empty DACL has nothing to inspect and must not read as
  // trusted. Get-Acl leaves the D: part out of the SDDL for a null or absent
  // DACL and shows no ACE for an empty one, so all three fail the DACL test.
  AclCheckScript =
    '$ErrorActionPreference=''Stop'';' +
    '$allowed=@(''S-1-5-32-544'',''S-1-5-18'',''S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'');' +
    '$mask=0x500D0156;' +
    'function Check($p){' +
    '  $i=Get-Item -LiteralPath $p -Force;' +
    '  if(($i.Attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){exit 3};' +
    '  $acl=Get-Acl -LiteralPath $p;' +
    '  if($acl.Sddl -notmatch ''D:[A-Z]*\(''){exit 7};' +
    '  $owner=(New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value;' +
    '  if($allowed -notcontains $owner){exit 4};' +
    '  foreach($ace in $acl.Access){' +
    '    if($ace.AccessControlType -ne ''Allow''){continue};' +
    '    if(($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)-ne 0){continue};' +
    '    if(([int]$ace.FileSystemRights -band $mask)-ne 0){' +
    '      $sid=$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value;' +
    '      if($allowed -notcontains $sid){exit 5}' +
    '    }' +
    '  }' +
    '};' +
    'Check $env:FC_APPEXE;' +
    '$dir=$env:FC_APPDIR;' +
    'while($true){' +
    '  Check $dir;' +
    '  if($dir -ieq $env:FC_APPROOT){break};' +
    '  $parent=Split-Path -Parent $dir;' +
    '  if(-not $parent -or $parent -eq $dir){exit 6};' +
    '  $dir=$parent' +
    '};' +
    'exit 0' +
    '';

var
  AppDirTrustedChecked: Boolean;
  AppDirTrustedResult: Boolean;
  // Latched when an AppDirIsTrusted refusal skipped the hardware-restore and
  // task-removal steps; drives the user-facing notification after uninstall.
  HardwareRestoreSkipped: Boolean;

function AppDirIsTrusted: Boolean;
var
  AppDir, Exe, Root, Params, Cmd, PowerShell: String;
  ResultCode: Integer;
begin
  if AppDirTrustedChecked then
  begin
    Result := AppDirTrustedResult;
    Exit;
  end;
  AppDirTrustedChecked := True;
  Result := False;
  AppDirTrustedResult := False;
  AppDir := ExpandConstant('{app}');
  Root := ExpandConstant('{autopf}');
  Exe := AppDir + '\{#MyAppExeName}';
  if not PathIsUnderAutopf(AppDir) then
  begin
    // The ACL trust model is anchored at Program Files; a custom install
    // directory is outside it, so the check cannot even apply (its parent
    // walk never reaches the {autopf} root). Refuse both gated
    // [UninstallRun] entries and latch the flag so usPostUninstall notifies
    // the user. The unconditional schtasks fallbacks above still remove the
    // scheduled tasks.
    Log('AppDirIsTrusted: the app directory is not under the protected ' +
        'Program Files location; the ACL check does not apply there (the ' +
        'schtasks fallbacks still remove the scheduled tasks)');
    Log('*** Hardware restore and app task cleanup will be SKIPPED: the app ' +
        'directory is not under the protected Program Files location. The ' +
        'fans may stay in app-managed mode until a manual restore is run.');
    HardwareRestoreSkipped := True;
    Exit;
  end;
  if not FileExists(Exe) then
  begin
    // Deliberate non-latch: the exe is already gone, so both the in-app
    // restore and the notification's manual "--uninstall-cleanup" command
    // would point at a missing binary. Not a forgotten flag.
    Log('AppDirIsTrusted: the app executable is missing; no restore to run');
    Exit;
  end;

  // Program Files ACLs are normally owned by Administrators/TrustedInstaller
  // with modify access only for those principals. Reject a redirected path or
  // a DACL weakened for a specific user before the elevated uninstaller runs
  // --uninstall-cleanup/--remove-tasks from the app directory.
  Cmd := ExpandConstant('{sys}\cmd.exe');
  PowerShell := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  Params := '/D /C set "FC_APPDIR=' + AppDir + '" && set "FC_APPEXE=' + Exe +
            '" && set "FC_APPROOT=' + Root + '" && "' + PowerShell +
            '" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& {' +
            AclCheckScript + '}"';
  if not Exec(Cmd, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    Log('AppDirIsTrusted: cannot run the ACL check');
    Log('*** Hardware restore will be SKIPPED: the ACL check could not run. ' +
        'The fans may stay in app-managed mode until a manual restore is run.');
    HardwareRestoreSkipped := True;
    Exit;
  end;
  if ResultCode <> 0 then
  begin
    Log('AppDirIsTrusted: rejected by the ACL check (code ' + IntToStr(ResultCode) + ')');
    Log('*** Hardware restore will be SKIPPED: the app directory failed the ACL check. ' +
        'The fans may stay in app-managed mode until a manual restore is run.');
    HardwareRestoreSkipped := True;
  end;
  Result := (ResultCode = 0);
  AppDirTrustedResult := Result;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  // Final-step notification for the AppDirIsTrusted refusals above: when the
  // elevated uninstaller refused to execute the app's own hardware restore,
  // say so to the user once the uninstall has finished instead of only
  // hiding it in the setup log. Kept out of the Check function itself (Inno
  // can evaluate Check functions more than once and modals there would
  // interrupt the flow); the flag is latched in AppDirIsTrusted. Uses
  // SuppressibleMsgBox, not MsgBox: the official docs list MsgBox among the
  // boxes /SUPPRESSMSGBOXES cannot suppress, so a modal MsgBox would block a
  // silent ACL-refused uninstall. With /SUPPRESSMSGBOXES (combined with
  // /SILENT or /VERYSILENT, as winget-style automation uses) the box is
  // skipped silently and Default returned, which makes the *** Log lines
  // written alongside the only trace in non-interactive runs.
  if (CurUninstallStep = usPostUninstall) and HardwareRestoreSkipped then
  begin
    // The reason phrase covers all three latched refusals: the check could
    // not run (Exec failure), was skipped (custom install directory outside
    // Program Files), or failed (rejected). Keep the two renderings below in
    // step when adding causes.
    Log('*** Hardware may remain in app-managed mode: hardware restore was ' +
        'skipped during this uninstall (the ACL security check could not run, ' +
        'was skipped, or failed).');
    SuppressibleMsgBox('Framework Crate did not restore the hardware defaults '
      + 'during this uninstall because the ACL security check could not run, '
      + 'was skipped, or failed.'
      + #13#10 + #13#10
      + 'Your hardware may still be in app-managed mode (fans kept at the '
      + 'last configured duty). To return it to firmware control:'
      + #13#10
      + '- reinstall Framework Crate, open it, then quit it normally: a '
      + 'normal quit runs the in-app handover, or'
      + #13#10
      + '- if the app files survived the uninstall, run this from an '
      + 'elevated command prompt: "' +
      ExpandConstant('{app}\{#MyAppExeName}') + '" --uninstall-cleanup'
      + #13#10 + #13#10
      + 'See the uninstall log for details.', mbInformation, MB_OK, idOK);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
    if not PathIsUnderAutopf(ExpandConstant('{app}')) then
      RaiseException('Framework Crate must be installed under Program Files. Uninstall the existing copy and reinstall from the installer.');
  end;
end;

[UninstallDelete]
; Machine-wide artifacts created by the app/task; per-user config in
; %APPDATA%\framework-crate is intentionally preserved.
Type: filesandordirs; Name: "{commonappdata}\framework-crate"
Type: filesandordirs; Name: "{commonappdata}\FrameworkCrate"

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
