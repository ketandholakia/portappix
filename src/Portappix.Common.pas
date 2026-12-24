unit Portappix.Common;

interface

uses
  Winapi.Windows,
  System.SysUtils,
  System.StrUtils,
  System.Classes,
  System.IOUtils,
  System.DateUtils,
  System.Hash;

const
  PortappixManifestSchema = 1;

function LauncherDirectory: string;
function IsRelativePath(const APath: string): Boolean;
function ResolveRootPath(const APath: string): string;
function ResolveFromRoot(const ARootPath, APath: string): string;
function TrimTrailingPathDelimiter(const APath: string): string;
function ExpandManifestTokens(const AValue, ARootPath, AAppDir, ADataDir, AAppId: string): string;
function ExpandPercentVariables(const AValue: string): string;
function IsSafeFileComponent(const AValue: string): Boolean;
function IsTransientAppFolder(const AFolderName: string): Boolean;
function TextStartsWith(const AValue, APrefix: string): Boolean;
function TextEndsWith(const AValue, ASuffix: string): Boolean;
function IsPathUnder(const APath, ARootPath: string): Boolean;
function IsZipSlip(const ABaseDir, AEntryName: string): Boolean;
/// Validates an RFC3339 timestamp against a maximum age. Returns False (with
/// AError) when the value is missing, unparsable, older than AMaxAgeDays, or
/// more than a day in the future. Used for signed artifact freshness.
function IsWithinMaxAge(const ARfc3339: string; AMaxAgeDays: Integer;
  const AArtifactName: string; out AError: string): Boolean;
function Sha256File(const AFileName: string): string;
function Sha256Handle(const AHandle: THandle): string;
function Sha256Bytes(const AData: TBytes): string;
function Sha256Raw(const AData: TBytes): TBytes;
function Sha256FileBytes(const AFileName: string): TBytes;
function Sha256Text(const AText: string): string;
function BytesToHexString(const AData: TBytes): string;
function IsValidSha256Hex(const AValue: string): Boolean;
function MutexNameFor(const APrefix, AValue: string): string;
function LauncherMutexName(const ARootPath: string): string;
function AppMutexName(const ARootPath, AAppId: string): string;
function IsAppRunning(const ARootPath, AAppId: string): Boolean;
function TryAcquireMutex(const AName: string; out AHandle: THandle): Boolean;
procedure ReleaseMutexHandle(var AHandle: THandle);
function WriteTextFileAtomic(const AFileName, AContent: string): Boolean;
function WriteTextFileDurable(const AFileName, AContent: string): Boolean;
function FlushDirectoryWindows(const ADirectory: string): Boolean;

{$IFDEF PORTAPPIX_TESTINJECT}
type
  /// Deterministic write-failure injection, available only in test builds
  /// (compiled with PORTAPPIX_TESTINJECT). Production binaries contain no
  /// reference to this type, the hook variable or the marker constant.
  TPortappixWriteHookResult = (
    whPass,             // run the real write
    whFail,             // return False without touching anything
    whFailAfterTemp,    // write then remove the temp file (disk-full semantics:
                        // the replace never happened, the old content is intact)
    whRaiseAccessDenied // raise EInOutError(ERROR_ACCESS_DENIED)
  );
  TPortappixWriteHook = reference to function(const AFileName,
    AContent: string): TPortappixWriteHookResult;
var
  PortappixWriteHook: TPortappixWriteHook = nil;
  /// Milliseconds the write hook sleeps before returning its result. Used to
  /// widen read-modify-write windows deterministically in race-repro tests.
  PortappixWriteDelayMs: Integer = 0;
const
  PortappixTestInjectMarker = 'PORTAPPIX-TESTINJECT-BUILD-2026-11-11';
{$ENDIF}

type
  TPortappixSingleInstance = class
  private
    FHandle: THandle;
    FName: string;
  public
    constructor Create(const ARootPath: string);
    destructor Destroy; override;
    property Handle: THandle read FHandle;
    property Name: string read FName;
    function IsOwner: Boolean;
  end;

implementation

function LauncherDirectory: string;
begin
  Result := TPath.GetDirectoryName(ParamStr(0));
  if Result = '' then
    Result := GetCurrentDir;
end;

function IsRelativePath(const APath: string): Boolean;
begin
  if APath = '' then
    Exit(True);
  if (Length(APath) >= 2) and (APath[2] = ':') then
    Exit(False);
  // A leading delimiter (either spelling) is rooted, never relative: this
  // covers "\x", "\\server\share" and "/x", "//server/share" alike.
  if (APath[1] = '\') or (APath[1] = '/') then
    Exit(False);
  Result := True;
end;

function ResolveRootPath(const APath: string): string;
begin
  if APath = '' then
    Exit(TPath.GetFullPath(LauncherDirectory));
  if IsRelativePath(APath) then
    Result := TPath.GetFullPath(TPath.Combine(LauncherDirectory, APath))
  else
    Result := TPath.GetFullPath(APath);
end;

function ResolveFromRoot(const ARootPath, APath: string): string;
var
  ResolvedRoot: string;
begin
  if APath = '' then
    Exit('');
  ResolvedRoot := ResolveRootPath(ARootPath);
  if IsRelativePath(APath) then
    Result := TPath.GetFullPath(TPath.Combine(ResolvedRoot, APath))
  else
    Result := TPath.GetFullPath(APath);
end;

function TrimTrailingPathDelimiter(const APath: string): string;
begin
  Result := APath;
  if (Length(Result) <= 1) or (Result[Length(Result)] <> '\') then
    Exit;
  if (Length(Result) = 3) and (Result[2] = ':') then
    Exit;
  Result := Copy(Result, 1, Length(Result) - 1);
end;

function ExpandManifestTokens(const AValue, ARootPath, AAppDir, ADataDir,
  AAppId: string): string;
begin
  Result := AValue;
  Result := StringReplace(Result, '{root}', TrimTrailingPathDelimiter(ARootPath),
    [rfReplaceAll, rfIgnoreCase]);
  Result := StringReplace(Result, '{app}', TrimTrailingPathDelimiter(AAppDir),
    [rfReplaceAll, rfIgnoreCase]);
  Result := StringReplace(Result, '{data}', TrimTrailingPathDelimiter(ADataDir),
    [rfReplaceAll, rfIgnoreCase]);
  Result := StringReplace(Result, '{id}', AAppId, [rfReplaceAll, rfIgnoreCase]);
end;

function ExpandPercentVariables(const AValue: string): string;
var
  StartPosition: Integer;
  EndPosition: Integer;
  VariableName: string;
  Replacement: string;
begin
  Result := AValue;
  StartPosition := 1;

  while StartPosition <= Length(Result) do
  begin
    if Result[StartPosition] <> '%' then
    begin
      Inc(StartPosition);
      Continue;
    end;

    EndPosition := PosEx('%', Result, StartPosition + 1);
    if EndPosition = 0 then
      Break;

    VariableName := Copy(Result, StartPosition + 1, EndPosition - StartPosition - 1);
    Replacement := GetEnvironmentVariable(VariableName);
    if (VariableName <> '') and (Replacement <> '') then
    begin
      Result := Copy(Result, 1, StartPosition - 1) + Replacement +
        Copy(Result, EndPosition + 1, MaxInt);
      Inc(StartPosition, Length(Replacement));
    end
    else
      Inc(StartPosition, EndPosition - StartPosition + 1);
  end;
end;

function IsSafeFileComponent(const AValue: string): Boolean;
const
  InvalidCharacters: TSysCharSet = ['\', '/', ':', '*', '?', '"', '<', '>', '|'];
begin
  Result := (AValue <> '') and (AValue <> '.') and (AValue <> '..');
  if not Result then
    Exit;

  for var Character in AValue do
    if (Character < ' ') or CharInSet(Character, InvalidCharacters) then
      Exit(False);

  // Windows silently strips trailing dots and spaces from file and directory
  // names, so "evil." and "evil " would alias "evil" after creation. Reject
  // them instead of accepting a second spelling of an existing name.
  if (AValue[Length(AValue)] = '.') or (AValue[Length(AValue)] = ' ') then
    Exit(False);
end;

function TextStartsWith(const AValue, APrefix: string): Boolean;
begin
  if APrefix = '' then
    Exit(True);
  if Length(AValue) < Length(APrefix) then
    Exit(False);
  Result := SameText(Copy(AValue, 1, Length(APrefix)), APrefix);
end;

function TextEndsWith(const AValue, ASuffix: string): Boolean;
var
  StartPosition: Integer;
begin
  if ASuffix = '' then
    Exit(True);
  StartPosition := Length(AValue) - Length(ASuffix) + 1;
  Result := (StartPosition > 0) and SameText(Copy(AValue, StartPosition, Length(ASuffix)), ASuffix);
end;

function IsTransientAppFolder(const AFolderName: string): Boolean;
begin
  Result := TextEndsWith(AFolderName, '.new') or
    TextEndsWith(AFolderName, '.old') or
    TextEndsWith(AFolderName, '.prev');
end;

function IsPathUnder(const APath, ARootPath: string): Boolean;
var
  FullPath: string;
  FullRoot: string;
begin
  FullPath := IncludeTrailingPathDelimiter(TPath.GetFullPath(APath));
  FullRoot := IncludeTrailingPathDelimiter(TPath.GetFullPath(ARootPath));
  Result := TextStartsWith(FullPath, FullRoot);
end;

function IsZipSlip(const ABaseDir, AEntryName: string): Boolean;
var
  FullPath: string;
  BasePath: string;
begin
  BasePath := IncludeTrailingPathDelimiter(TPath.GetFullPath(ABaseDir));
  FullPath := TPath.GetFullPath(TPath.Combine(ABaseDir, AEntryName));
  Result := not TextStartsWith(FullPath, BasePath);
end;

function IsWithinMaxAge(const ARfc3339: string; AMaxAgeDays: Integer;
  const AArtifactName: string; out AError: string): Boolean;
var
  Timestamp: TDateTime;
  AgeDays: Int64;
begin
  AError := '';
  Result := False;
  if ARfc3339.Trim = '' then
  begin
    AError := Format('%s is missing its timestamp; freshness cannot be verified.',
      [AArtifactName]);
    Exit;
  end;

  try
    // RFC3339 is ISO8601 with a mandatory offset; the RTL parser accepts the
    // trailing Z form used by the release tooling.
    Timestamp := ISO8601ToDate(ARfc3339.Trim, True);
  except
    AError := Format('%s has an invalid RFC3339 timestamp: "%s".',
      [AArtifactName, ARfc3339]);
    Exit;
  end;

  AgeDays := Trunc(Now - Timestamp);
  if AgeDays > AMaxAgeDays then
  begin
    AError := Format('%s is stale: its timestamp is %d days old (the limit is %d days).',
      [AArtifactName, AgeDays, AMaxAgeDays]);
    Exit;
  end;
  if AgeDays < -1 then
  begin
    AError := Format('%s is dated %d days in the future; refusing it.',
      [AArtifactName, -AgeDays]);
    Exit;
  end;
  Result := True;
end;

function BytesToHexString(const AData: TBytes): string;
const
  HexDigits: array[0..15] of Char = '0123456789abcdef';
begin
  SetLength(Result, Length(AData) * 2);
  for var Index := 0 to High(AData) do
  begin
    Result[Index * 2 + 1] := HexDigits[AData[Index] shr 4];
    Result[Index * 2 + 2] := HexDigits[AData[Index] and $0F];
  end;
end;

function Sha256Raw(const AData: TBytes): TBytes;
var
  Hash: THashSHA2;
begin
  Hash := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  if Length(AData) > 0 then
    Hash.Update(AData);
  Result := Hash.HashAsBytes;
end;

function Sha256Bytes(const AData: TBytes): string;
begin
  Result := BytesToHexString(Sha256Raw(AData));
end;

function Sha256FileBytes(const AFileName: string): TBytes;
var
  Stream: TFileStream;
begin
  Stream := TFileStream.Create(AFileName, fmOpenRead or fmShareDenyWrite);
  try
    SetLength(Result, Stream.Size);
    if Length(Result) > 0 then
      Stream.ReadBuffer(Result[0], Length(Result));
  finally
    Stream.Free;
  end;
end;

function Sha256File(const AFileName: string): string;
begin
  Result := Sha256Bytes(Sha256FileBytes(AFileName));
end;

function Sha256Handle(const AHandle: THandle): string;
const
  ChunkSize = 64 * 1024;
var
  Stream: THandleStream;
  Hash: THashSHA2;
  Buffer: TBytes;
  Read: Integer;
begin
  // Hashes from an already-open handle so a verify-then-use sequence can keep
  // the handle (and its share mode) open across the entire check.
  Stream := THandleStream.Create(AHandle);
  Hash := THashSHA2.Create(THashSHA2.TSHA2Version.SHA256);
  SetLength(Buffer, ChunkSize);
  repeat
    Read := Stream.Read(Buffer[0], ChunkSize);
    if Read > 0 then
      Hash.Update(Buffer, Read);
  until Read < ChunkSize;
  Result := BytesToHexString(Hash.HashAsBytes);
end;

function Sha256Text(const AText: string): string;
begin
  Result := Sha256Bytes(TEncoding.UTF8.GetBytes(AText));
end;

function IsValidSha256Hex(const AValue: string): Boolean;
const
  HexDigits = '0123456789abcdefABCDEF';
var
  Index: Integer;
begin
  Result := False;
  if Length(AValue) <> 64 then
    Exit;
  for Index := 1 to Length(AValue) do
    if Pos(AValue[Index], HexDigits) = 0 then
      Exit;
  Result := True;
end;

function MutexNameFor(const APrefix, AValue: string): string;
begin
  Result := 'Local\Portappix.' + APrefix + '.' +
    Copy(Sha256Text(AValue), 1, 24);
end;

function LauncherMutexName(const ARootPath: string): string;
begin
  Result := MutexNameFor('Launcher', ResolveRootPath(ARootPath).ToLower);
end;

function AppMutexName(const ARootPath, AAppId: string): string;
begin
  Result := MutexNameFor('App',
    ResolveRootPath(ARootPath).ToLower + '|' + AAppId.ToLower);
end;

function TryAcquireMutex(const AName: string; out AHandle: THandle): Boolean;
var
  LastError: DWORD;
begin
  AHandle := CreateMutex(nil, True, PChar(AName));
  if AHandle = 0 then
    Exit(False);

  LastError := GetLastError;
  if LastError = ERROR_ALREADY_EXISTS then
  begin
    CloseHandle(AHandle);
    AHandle := 0;
    Exit(False);
  end;

  Result := True;
end;

procedure ReleaseMutexHandle(var AHandle: THandle);
begin
  if AHandle <> 0 then
  begin
    ReleaseMutex(AHandle);
    CloseHandle(AHandle);
    AHandle := 0;
  end;
end;

function IsAppRunning(const ARootPath, AAppId: string): Boolean;
var
  Handle: THandle;
begin
  Handle := OpenMutex(SYNCHRONIZE, False, PChar(AppMutexName(ARootPath, AAppId)));
  Result := Handle <> 0;
  if Result then
    CloseHandle(Handle);
end;

var
  // Per-process temp-file counter shared by WriteTextFileDurable and the
  // test-only disk-full simulation (same naming scheme, P3).
  GDurableTempCounter: Integer = 0;

{$IFDEF PORTAPPIX_TESTINJECT}
/// Dispatches the test write hook (if armed). Returns True when the caller
/// must stop (failure already produced); False when the real write proceeds.
function DispatchWriteHook(const AFileName, AContent: string): Boolean;
var
  HookResult: TPortappixWriteHookResult;
  SimulatedTemp: string;
begin
  Result := False;
  if not Assigned(PortappixWriteHook) then
    Exit;
  if PortappixWriteDelayMs > 0 then
    Sleep(PortappixWriteDelayMs);
  HookResult := PortappixWriteHook(AFileName, AContent);
  case HookResult of
    whFail:
      Result := True;
    whFailAfterTemp:
      begin
        // Disk-full semantics with the SAME per-process temp naming the
        // durable writer uses (P3): the temp file was written and then
        // lost, the target was never replaced, the previous content is
        // untouched.
        SimulatedTemp := Format('%s.%d.%d.tmp', [AFileName, GetCurrentProcessId,
          InterlockedIncrement(GDurableTempCounter)]);
        try
          TFile.WriteAllText(SimulatedTemp, AContent, TEncoding.UTF8);
          TFile.Delete(SimulatedTemp);
        except
        end;
        Result := True;
      end;
    whRaiseAccessDenied:
      raise EInOutError.Create(SysErrorMessage(ERROR_ACCESS_DENIED));
  end;
end;
{$ENDIF}

function WriteTextFileAtomic(const AFileName, AContent: string): Boolean;
var
  TemporaryFile: string;
begin
  {$IFDEF PORTAPPIX_TESTINJECT}
  if DispatchWriteHook(AFileName, AContent) then
    Exit(False);
  {$ENDIF}
  TemporaryFile := AFileName + '.tmp';
  try
    TFile.WriteAllText(TemporaryFile, AContent, TEncoding.UTF8);
  except
    Exit(False);
  end;

  Result := MoveFileEx(PChar(TemporaryFile), PChar(AFileName),
    MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH);
  if not Result then
    try
      TFile.Delete(TemporaryFile);
    except
    end;
end;

function FlushDirectoryWindows(const ADirectory: string): Boolean;
var
  Handle: THandle;
begin
  // Best-effort directory metadata flush so a rename inside ADirectory is
  // itself durable. Not supported on every file system; failures are ignored
  // by callers that treat this as an extra guarantee, not a requirement.
  Result := False;
  if ADirectory = '' then
    Exit;
  Handle := CreateFile(PChar(ADirectory), GENERIC_READ,
    FILE_SHARE_READ or FILE_SHARE_WRITE, nil, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, 0);
  if Handle = INVALID_HANDLE_VALUE then
    Exit;
  try
    Result := FlushFileBuffers(Handle);
  finally
    CloseHandle(Handle);
  end;
end;

function WriteTextFileDurable(const AFileName, AContent: string): Boolean;
var
  DirectoryName: string;
  TemporaryFile: string;
  Stream: TFileStream;
  ContentBytes: TBytes;
begin
  {$IFDEF PORTAPPIX_TESTINJECT}
  if DispatchWriteHook(AFileName, AContent) then
    Exit(False);
  {$ENDIF}
  // Crash-durable variant of WriteTextFileAtomic: the data is flushed to the
  // platter (FlushFileBuffers) BEFORE the atomic replace, and the parent
  // directory is flushed afterwards so the replacement itself survives a
  // power loss. Any failed step leaves the previous file untouched.
  ContentBytes := TEncoding.UTF8.GetBytes(AContent);
  DirectoryName := TPath.GetDirectoryName(TPath.GetFullPath(AFileName));
  if (DirectoryName <> '') and not TDirectory.Exists(DirectoryName) then
    try
      TDirectory.CreateDirectory(DirectoryName);
    except
      Exit(False);
    end;

  TemporaryFile := Format('%s.%d.%d.tmp', [AFileName, GetCurrentProcessId,
    InterlockedIncrement(GDurableTempCounter)]);
  Stream := nil;
  try
    try
      Stream := TFileStream.Create(TemporaryFile, fmCreate or fmShareExclusive);
      if Length(ContentBytes) > 0 then
      begin
        Stream.WriteBuffer(ContentBytes[0], Length(ContentBytes));
        // WriteBuffer already raised on a partial write; flush for durability.
        if not FlushFileBuffers(Stream.Handle) then
          raise EWriteError.Create('FlushFileBuffers failed for the durable write.');
      end;
      // Verify the write completed before replacing anything.
      if Stream.Size <> Length(ContentBytes) then
        raise EWriteError.Create('The durable write was incomplete.');
    except
      on E: Exception do
      begin
        // P3: remove the abandoned temp file so a failed durable write
        // leaves no debris behind.
        try
          if TFile.Exists(TemporaryFile) then
            TFile.Delete(TemporaryFile);
        except
        end;
        Exit(False);
      end;
    end;
  finally
    Stream.Free;
  end;

  if not MoveFileEx(PChar(TemporaryFile), PChar(AFileName),
    MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH) then
  begin
    try
      TFile.Delete(TemporaryFile);
    except
    end;
    Exit(False);
  end;

  FlushDirectoryWindows(DirectoryName);
  Result := True;
end;

constructor TPortappixSingleInstance.Create(const ARootPath: string);
begin
  inherited Create;
  FName := LauncherMutexName(ARootPath);
  if not TryAcquireMutex(FName, FHandle) then
    FHandle := 0;
end;

destructor TPortappixSingleInstance.Destroy;
begin
  ReleaseMutexHandle(FHandle);
  inherited;
end;

function TPortappixSingleInstance.IsOwner: Boolean;
begin
  Result := FHandle <> 0;
end;

end.
