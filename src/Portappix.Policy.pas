unit Portappix.Policy;

interface

uses
  Winapi.Windows,
  System.SysUtils,
  System.Classes,
  System.StrUtils,
  System.IOUtils,
  System.Generics.Collections,
  Portappix.Common,
  Portappix.Manifest,
  Portappix.Registry,
  Portappix.Junction;

type
  TPolicyResult = class
  private
    FAllowed: Boolean;
    FMessages: TStringList;
  public
    constructor Create;
    destructor Destroy; override;
    procedure AddError(const AMessage: string);
    procedure AddNote(const AMessage: string);
    function Summary: string;
    property Allowed: Boolean read FAllowed;
    property Messages: TStringList read FMessages;
  end;

  TPortappixPolicy = class
  public
    class function ValidateRegistryPath(const AKey: string;
      const AResult: TPolicyResult): Boolean; static;
    class function ValidateJunctionHost(const AHostPath: string;
      const AResult: TPolicyResult): Boolean; static;
    class function ValidateJunctionTarget(const ATargetPath: string;
      const AResult: TPolicyResult): Boolean; static;
    class function ValidateEnvironment(const AEnvironment: TDictionary<string, string>;
      const AResult: TPolicyResult): Boolean; static;
    class function ValidateManifest(const AManifest: TPortappixManifest): TPolicyResult; static;
    class function DescribeManifest(const AManifest: TPortappixManifest): string; static;
  end;

implementation

const
  AllowedEnvironmentVariables: array[0..13] of string = (
    'APPDATA', 'LOCALAPPDATA', 'USERPROFILE', 'TEMP', 'TMP', 'HOME', 'PATH',
    'PATHEXT', 'PROGRAMDATA', 'PUBLIC', 'XDG_CONFIG_HOME',
    'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'USERNAME');

  PathLikeEnvironmentVariables: array[0..0] of string = ('PATH');

  DeniedPathComponents: array[0..7] of string = (
    'Documents', 'Desktop', 'Downloads', 'OneDrive', 'Windows', 'System32',
    'Program Files', 'Program Files (x86)');

  /// Dot-folders directly under %USERPROFILE% that hold credentials or
  /// cloud/cluster control data. A junction over one of them would let an
  /// untrusted app read or replace the user's secrets.
  SensitiveProfileDotFolders: array[0..5] of string = (
    '.ssh', '.aws', '.gnupg', '.kube', '.azure', '.docker');

  /// %PROGRAMDATA% subtrees owned by the operating system itself. Hosting a
  /// junction over them tampers with machine-wide state.
  SensitiveProgramDataSubtrees: array[0..3] of string = (
    'Microsoft', 'Package Cache', 'USOShared', 'USOPrivate');

constructor TPolicyResult.Create;
begin
  inherited Create;
  FAllowed := True;
  FMessages := TStringList.Create;
end;

destructor TPolicyResult.Destroy;
begin
  FMessages.Free;
  inherited;
end;

procedure TPolicyResult.AddError(const AMessage: string);
begin
  FAllowed := False;
  FMessages.Add(AMessage);
end;

procedure TPolicyResult.AddNote(const AMessage: string);
begin
  FMessages.Add(AMessage);
end;

function TPolicyResult.Summary: string;
begin
  Result := FMessages.Text.Trim;
end;

class function TPortappixPolicy.ValidateRegistryPath(const AKey: string;
  const AResult: TPolicyResult): Boolean;
var
  ErrorMsg: string;
begin
  Result := ValidateRegistryKeyDepthAndVendor(AKey, ErrorMsg);
  if not Result then
    AResult.AddError(ErrorMsg);
end;

function FirstRelativeComponent(const APath, ARootPath: string): string;
var
  FullPath: string;
  FullRoot: string;
  Parts: TArray<string>;
begin
  Result := '';
  FullPath := TrimTrailingPathDelimiter(TPath.GetFullPath(APath));
  FullRoot := TrimTrailingPathDelimiter(TPath.GetFullPath(ARootPath));
  if not TextStartsWith(FullPath, FullRoot + '\') then
    Exit;
  Result := FullPath.Substring(Length(FullRoot) + 1);
  Parts := Result.Split(['\']);
  if Length(Parts) > 0 then
    Result := Parts[0]
  else
    Result := '';
end;

function ValidateJunctionHostLocation(const APath, AReportedPath: string;
  const AResult: TPolicyResult): Boolean;
var
  AppData: string;
  LocalAppData: string;
  ProgramData: string;
  Profile: string;
  UnderProfile: Boolean;
  Relative: string;
begin
  Result := False;
  AppData := TrimTrailingPathDelimiter(GetEnvironmentVariable('APPDATA'));
  LocalAppData := TrimTrailingPathDelimiter(GetEnvironmentVariable('LOCALAPPDATA'));
  ProgramData := TrimTrailingPathDelimiter(GetEnvironmentVariable('PROGRAMDATA'));
  Profile := TrimTrailingPathDelimiter(GetEnvironmentVariable('USERPROFILE'));

  for var Component in APath.Split(['\']) do
    for var DeniedComponent in DeniedPathComponents do
      if SameText(Component, DeniedComponent) then
      begin
        AResult.AddError(Format(
          'Junction host path "%s" is in a protected system or user folder.',
          [AReportedPath]));
        Exit;
      end;

  if ((AppData <> '') and IsPathUnder(APath, AppData + '\Microsoft')) or
     ((LocalAppData <> '') and IsPathUnder(APath, LocalAppData + '\Microsoft')) then
  begin
    AResult.AddError(Format('Junction host path "%s" is in a protected system folder.',
      [AReportedPath]));
    Exit;
  end;

  if ProgramData <> '' then
    for var Subtree in SensitiveProgramDataSubtrees do
      if IsPathUnder(APath, ProgramData + '\' + Subtree) then
      begin
        AResult.AddError(Format(
          'Junction host path "%s" is in the operating-system subtree "%s".',
          [AReportedPath, Subtree]));
        Exit;
      end;

  if (AppData <> '') and IsPathUnder(APath, AppData) and
     not SameText(APath, AppData) then
    Exit(True);
  if (LocalAppData <> '') and IsPathUnder(APath, LocalAppData) and
     not SameText(APath, LocalAppData) then
    Exit(True);
  if (ProgramData <> '') and IsPathUnder(APath, ProgramData) and
     not SameText(APath, ProgramData) then
    Exit(True);

  UnderProfile := (Profile <> '') and IsPathUnder(APath, Profile) and
    not SameText(APath, Profile);
  if UnderProfile then
  begin
    Relative := FirstRelativeComponent(APath, Profile);
    if Relative.StartsWith('.') then
    begin
      for var DeniedDotFolder in SensitiveProfileDotFolders do
        if SameText(Relative, DeniedDotFolder) then
        begin
          AResult.AddError(Format(
            'Junction host path "%s" targets the sensitive profile folder "%s".',
            [AReportedPath, Relative]));
          Exit;
        end;
      Exit(True);
    end;
  end;

  AResult.AddError(Format(
    'Junction host path "%s" must be inside %%APPDATA%%, %%LOCALAPPDATA%%, %%PROGRAMDATA%%, or %%USERPROFILE%%\.<name>.',
    [AReportedPath]));
end;

class function TPortappixPolicy.ValidateJunctionHost(const AHostPath: string;
  const AResult: TPolicyResult): Boolean;
var
  Expanded: string;
  ParentPath: string;
  LeafName: string;
  ResolvedParent: string;
  ResolvedPath: string;
  ResolveError: string;
begin
  Result := False;
  if AHostPath.Trim = '' then
  begin
    AResult.AddError('Junction host path must not be empty.');
    Exit;
  end;

  if AHostPath.IndexOf('{') >= 0 then
  begin
    AResult.AddError(Format('Junction host path "%s" must not contain manifest tokens.',
      [AHostPath]));
    Exit;
  end;

  if ContainsStr(AHostPath, '..\') or ContainsStr(AHostPath, '../') then
  begin
    AResult.AddError(Format('Junction host path "%s" must not contain path traversal.',
      [AHostPath]));
    Exit;
  end;

  Expanded := ExpandPercentVariables(AHostPath).Trim;
  if (Expanded = '') or not TPath.IsPathRooted(Expanded) then
  begin
    AResult.AddError(Format('Junction host path "%s" must be an absolute path.', [AHostPath]));
    Exit;
  end;

  Expanded := TrimTrailingPathDelimiter(TPath.GetFullPath(Expanded));

  if not ValidateJunctionHostLocation(Expanded, AHostPath, AResult) then
    Exit;

  // The host leaf itself may be an existing junction that the runner is
  // expected to preserve or replace. Resolve its parent only, then append the
  // leaf so ancestor junctions cannot redirect the operation unnoticed.
  ParentPath := TPath.GetDirectoryName(Expanded);
  LeafName := TPath.GetFileName(Expanded);
  if (ParentPath = '') or (LeafName = '') or
     not ResolvePhysicalPath(ParentPath, ResolvedParent, ResolveError) then
  begin
    if ResolveError = '' then
      ResolveError := 'the host path has no resolvable parent directory';
    AResult.AddError(Format(
      'Unable to resolve junction host path "%s" through its existing ancestors: %s.',
      [AHostPath, ResolveError]));
    Exit;
  end;

  ResolvedPath := TrimTrailingPathDelimiter(TPath.GetFullPath(
    TPath.Combine(ResolvedParent, LeafName)));
  if not SameText(ResolvedPath, Expanded) and
     not ValidateJunctionHostLocation(ResolvedPath, AHostPath, AResult) then
    Exit;
  Result := True;
end;

class function TPortappixPolicy.ValidateJunctionTarget(const ATargetPath: string;
  const AResult: TPolicyResult): Boolean;
var
  Normalized: string;
  Parts: TArray<string>;
begin
  Result := False;
  if ATargetPath.Trim = '' then
  begin
    AResult.AddError('Junction target path must not be empty.');
    Exit;
  end;

  // Normalize both separators BEFORE validating: a leading "/" used to count
  // as relative, which let an absolute path through as an {app}-relative one.
  Normalized := StringReplace(ATargetPath.Trim, '/', '\', [rfReplaceAll]);
  Parts := Normalized.Split(['\']);

  for var Part in Parts do
    if Part = '..' then
    begin
      AResult.AddError(Format('Junction target "%s" must not contain path traversal.',
        [ATargetPath]));
      Exit;
    end;

  if ContainsText(Normalized, '{root}') or ContainsText(Normalized, '{app}') then
  begin
    AResult.AddError(Format(
      'Junction target "%s" must not reference {root} or {app}; it must live strictly inside {data}.',
      [ATargetPath]));
    Exit;
  end;

  // Every brace reference must be a whole, recognised token. "data{x}" is
  // neither a relative path nor a {data} reference, so it is refused.
  for var Part in Parts do
    if (Part.IndexOf('{') >= 0) or (Part.IndexOf('}') >= 0) then
      if not (SameText(Part, '{data}') or SameText(Part, '{id}')) then
      begin
        AResult.AddError(Format(
          'Junction target "%s" uses an unsupported or misplaced manifest token.',
          [ATargetPath]));
        Exit;
      end;

  // Accepted shapes: the first component is exactly {data} (the target lives
  // inside the portable data tree), or the whole path is relative and is
  // therefore resolved under {data} by the runner.
  if (Length(Parts) > 0) and SameText(Parts[0], '{data}') then
    Exit(True);
  if IsRelativePath(Normalized) then
    Exit(True);

  AResult.AddError(Format('Junction target "%s" must live inside the portable {data} directory.',
    [ATargetPath]));
end;

function IsAppOrDataPathEntry(const AEntry: string): Boolean;
var
  Entry: string;
begin
  // A PATH entry must be rooted at {app} or {data} so the expansion can never
  // hand the app a host directory. Quoted entries (Windows allows them) are
  // unwrapped first; nothing else is accepted.
  Entry := AEntry.Trim;
  if (Length(Entry) >= 2) and (Entry[1] = '"') and (Entry[Length(Entry)] = '"') then
    Entry := Entry.Substring(1, Length(Entry) - 2).Trim;
  Result := SameText(Entry, '{app}') or SameText(Entry, '{data}') or
    TextStartsWith(Entry, '{app}\') or TextStartsWith(Entry, '{data}\') or
    TextStartsWith(Entry, '{app}/') or TextStartsWith(Entry, '{data}/');
end;

function ValidatePathEntries(const AName, AValue: string;
  const AResult: TPolicyResult): Boolean;
var
  Entry: string;
  HasRootedEntry: Boolean;
begin
  Result := True;
  HasRootedEntry := False;
  for Entry in AValue.Split([';']) do
  begin
    var Trimmed := Entry.Trim;
    if Trimmed = '' then
      Continue;
    if IsAppOrDataPathEntry(Trimmed) then
      HasRootedEntry := True
    else
    begin
      AResult.AddError(Format(
        'PATH entry "%s" in "%s" must be rooted at {app} or {data}; host PATH entries are not permitted.',
        [Trimmed, AName]));
      Result := False;
    end;
  end;

  if not HasRootedEntry then
  begin
    AResult.AddError(Format(
      'Path-like environment variable "%s" must reference {app} or {data} so host PATH is not inherited wholesale.',
      [AName]));
    Result := False;
  end;
end;

function IsFileExtensionEntry(const AEntry: string): Boolean;
begin
  // ".exe", ".cmd", ".py": a dot followed by 1-15 letters, digits or "_".
  // Anything path-like (separators, tokens, %VAR%) is not an extension.
  Result := (Length(AEntry) >= 2) and (Length(AEntry) <= 16) and (AEntry[1] = '.');
  if not Result then
    Exit;
  for var Index := 2 to Length(AEntry) do
    if not CharInSet(AEntry[Index], ['A'..'Z', 'a'..'z', '0'..'9', '_']) then
      Exit(False);
end;

function ValidatePathExtEntries(const AName, AValue: string;
  const AResult: TPolicyResult): Boolean;
var
  HasEntry: Boolean;
begin
  // PATHEXT is a list of file extensions, not directories, so the {app} /
  // {data} rooting rule of PATH does not apply. Each entry must be a plain
  // extension; a %PATHEXT% reference to inherit the host list is allowed.
  Result := True;
  HasEntry := False;
  for var Entry in AValue.Split([';']) do
  begin
    var Trimmed := Entry.Trim;
    if Trimmed = '' then
      Continue;
    HasEntry := True;
    if SameText(Trimmed, '%PATHEXT%') or IsFileExtensionEntry(Trimmed) then
      Continue;
    AResult.AddError(Format(
      'PATHEXT entry "%s" in "%s" must be a file extension such as ".exe".',
      [Trimmed, AName]));
    Result := False;
  end;
  if not HasEntry then
  begin
    AResult.AddError(Format('Environment variable "%s" must not be empty.', [AName]));
    Result := False;
  end;
end;

class function TPortappixPolicy.ValidateEnvironment(
  const AEnvironment: TDictionary<string, string>; const AResult: TPolicyResult): Boolean;
var
  Allowed: Boolean;
  IsPathLike: Boolean;
  Val: string;
begin
  Result := True;
  for var Pair in AEnvironment do
  begin
    Allowed := False;
    for var Name in AllowedEnvironmentVariables do
      if SameText(Pair.Key, Name) then
      begin
        Allowed := True;
        Break;
      end;

    if not Allowed then
    begin
      AResult.AddError(Format(
        'Environment variable "%s" is not in the allow-list; overriding it is not permitted.',
        [Pair.Key]));
      Result := False;
      Continue;
    end;

    Val := Pair.Value;
    if (Val.IndexOf(#0) >= 0) or (Val.IndexOf(#10) >= 0) or (Val.IndexOf(#13) >= 0) then
    begin
      AResult.AddError(Format(
        'Environment variable "%s" contains invalid control characters.', [Pair.Key]));
      Result := False;
      Continue;
    end;

    if (Val = '..') or ContainsStr(Val, '..\') or ContainsStr(Val, '../') or
       ContainsStr(Val, '\..') or ContainsStr(Val, '/..') then
    begin
      AResult.AddError(Format(
        'Environment variable "%s" contains path traversal.', [Pair.Key]));
      Result := False;
      Continue;
    end;

    IsPathLike := False;
    for var Name in PathLikeEnvironmentVariables do
      if SameText(Pair.Key, Name) then
      begin
        IsPathLike := True;
        Break;
      end;

    // PATH is stricter than the other path-like variables: every entry must
    // be rooted at {app} or {data}, otherwise the manifest could prepend a
    // host directory (e.g. "C:\evil;{app}") to the search order.
    if SameText(Pair.Key, 'PATH') then
    begin
      if not ValidatePathEntries(Pair.Key, Pair.Value, AResult) then
        Result := False;
    end
    else if SameText(Pair.Key, 'PATHEXT') then
    begin
      if not ValidatePathExtEntries(Pair.Key, Pair.Value, AResult) then
        Result := False;
    end
    else if IsPathLike and not ContainsText(Pair.Value, '{app}') and
       not ContainsText(Pair.Value, '{data}') then
    begin
      AResult.AddError(Format(
        'Path-like environment variable "%s" must reference {app} or {data} so host PATH is not inherited wholesale.',
        [Pair.Key]));
      Result := False;
    end;
  end;
end;

class function TPortappixPolicy.ValidateManifest(
  const AManifest: TPortappixManifest): TPolicyResult;
begin
  Result := TPolicyResult.Create;
  if AManifest = nil then
  begin
    Result.AddError('Manifest is missing.');
    Exit;
  end;

  for var Key in AManifest.RegistryKeys do
    ValidateRegistryPath(Key, Result);

  for var Pair in AManifest.Junctions do
  begin
    ValidateJunctionHost(Pair.Key, Result);
    ValidateJunctionTarget(Pair.Value, Result);
  end;

  ValidateEnvironment(AManifest.Environment, Result);
end;

class function TPortappixPolicy.DescribeManifest(
  const AManifest: TPortappixManifest): string;
var
  Builder: TStringBuilder;
begin
  Builder := TStringBuilder.Create;
  try
    // The program and its arguments are part of what the user approves (the
    // consent hash covers them), so show them first.
    Builder.AppendLine('Program:');
    Builder.AppendLine('  ' + AManifest.Exe);
    Builder.AppendLine('Arguments:');
    if AManifest.Args.Trim = '' then
      Builder.AppendLine('  (none)')
    else
      Builder.AppendLine('  ' + AManifest.Args);

    Builder.AppendLine('Registry keys:');
    if Length(AManifest.RegistryKeys) = 0 then
      Builder.AppendLine('  (none)')
    else
      for var Key in AManifest.RegistryKeys do
        Builder.AppendLine('  ' + Key);

    Builder.AppendLine('Junctions:');
    if AManifest.Junctions.Count = 0 then
      Builder.AppendLine('  (none)')
    else
      for var Pair in AManifest.Junctions do
        Builder.AppendLine('  ' + Pair.Key + ' -> ' + Pair.Value);

    Builder.AppendLine('Environment overrides:');
    if AManifest.Environment.Count = 0 then
      Builder.AppendLine('  (none)')
    else
      for var Pair in AManifest.Environment do
        Builder.AppendLine('  ' + Pair.Key + '=' + Pair.Value);

    Result := Builder.ToString.Trim;
  finally
    Builder.Free;
  end;
end;

end.
