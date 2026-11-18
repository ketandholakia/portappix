unit Portappix.Process;

interface

uses
  Winapi.Windows,
  Winapi.TlHelp32,
  System.SysUtils,
  System.Classes,
  System.IOUtils,
  Portappix.Common;

type
  TJobObjectAccounting = record
    TotalUserTime: Int64;
    TotalKernelTime: Int64;
    ThisPeriodTotalUserTime: Int64;
    ThisPeriodTotalKernelTime: Int64;
    TotalPageFaultCount: DWORD;
    TotalProcesses: DWORD;
    ActiveProcesses: DWORD;
    TotalTerminatedProcesses: DWORD;
  end;

  TPortappixJob = class
  private
    FHandle: THandle;
  public
    constructor Create;
    destructor Destroy; override;
    function IsValid: Boolean;
    function AssignProcess(const AProcessHandle: THandle): Boolean;
    function ActiveProcessCount(out ACount: DWORD): Boolean;
    function WaitForEmpty(const ATimeoutMs: Cardinal = INFINITE;
      const APollMs: Cardinal = 100): Boolean;
    property Handle: THandle read FHandle;
  end;

function QuoteArgument(const AValue: string): string;
function RunHiddenProcess(const ACommandLine: string; out AExitCode: Cardinal;
  const ACurrentDirectory: string = ''; const ATimeoutMs: DWORD = 30000): Boolean;
function IsProcessRunningUnderPath(const ABaseDir: string): Boolean;
/// Waits for a launched process to finish. When AAssignedToJob is True the
/// job object is authoritative and the whole process tree is waited for;
/// otherwise the main process handle is waited on. Returns False (with
/// AError) when the wait itself fails: an empty job object is never treated
/// as "the app finished".
function WaitForLaunchedProcess(const AProcessHandle: THandle;
  const AJob: TPortappixJob; const AAssignedToJob: Boolean;
  out AError: string): Boolean;

implementation

const
  PROCESS_QUERY_LIMITED_INFORMATION = $1000;

function QueryFullProcessImageNameW(hProcess: THandle; dwFlags: DWORD;
  lpExeName: PChar; var lpdwSize: DWORD): BOOL; stdcall;
  external kernel32 name 'QueryFullProcessImageNameW';

function ProcessImagePath(const AProcessId: DWORD): string;
var
  Handle: THandle;
  Buffer: array[0..1023] of Char;
  Size: DWORD;
begin
  Result := '';
  Handle := OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, AProcessId);
  if Handle = 0 then
    Exit;
  try
    Size := Length(Buffer);
    if QueryFullProcessImageNameW(Handle, 0, @Buffer[0], Size) and (Size > 0) then
      SetString(Result, PChar(@Buffer[0]), Size);
  finally
    CloseHandle(Handle);
  end;
end;

function IsProcessRunningUnderPath(const ABaseDir: string): Boolean;
var
  Snapshot: THandle;
  Entry: TProcessEntry32;
  Base: string;
  ImagePath: string;
begin
  Result := False;
  Base := IncludeTrailingPathDelimiter(TPath.GetFullPath(ABaseDir));
  if SameText(Base, IncludeTrailingPathDelimiter(TPath.GetPathRoot(Base))) then
    Exit;   // refuse drive roots: everything runs "under" them

  Snapshot := CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if Snapshot = INVALID_HANDLE_VALUE then
    Exit;
  try
    FillChar(Entry, SizeOf(Entry), 0);
    Entry.dwSize := SizeOf(Entry);
    if Process32First(Snapshot, Entry) then
    begin
      repeat
        if Entry.th32ProcessID = GetCurrentProcessId then
          Continue;
        ImagePath := ProcessImagePath(Entry.th32ProcessID);
        if (ImagePath <> '') and
           TextStartsWith(ImagePath.ToLower, Base.ToLower) then
          Exit(True);
      until not Process32Next(Snapshot, Entry);
    end;
  finally
    CloseHandle(Snapshot);
  end;
end;

function QuoteArgument(const AValue: string): string;
var
  Backslashes: Integer;
begin
  // MSVCRT argument parsing rules: the value is always quoted, a run of
  // backslashes is doubled only when it precedes an embedded quote or the
  // closing quote, and embedded quotes are escaped with one backslash.
  Result := '"';
  Backslashes := 0;
  for var Index := 1 to Length(AValue) do
  begin
    case AValue[Index] of
      '\':
        begin
          Inc(Backslashes);
          Result := Result + '\';
        end;
      '"':
        begin
          Result := Result + StringOfChar('\', Backslashes) + '\"';
          Backslashes := 0;
        end;
    else
      begin
        Result := Result + AValue[Index];
        Backslashes := 0;
      end;
    end;
  end;
  Result := Result + StringOfChar('\', Backslashes) + '"';
end;

function WaitForLaunchedProcess(const AProcessHandle: THandle;
  const AJob: TPortappixJob; const AAssignedToJob: Boolean;
  out AError: string): Boolean;
var
  WaitResult: DWORD;
begin
  AError := '';
  Result := False;
  if AProcessHandle = 0 then
  begin
    AError := 'no process handle was supplied';
    Exit;
  end;

  if AAssignedToJob then
  begin
    // The job only covers what was actually assigned. A job object that is
    // empty drains instantly, so a failed assignment must never take this
    // branch (that would report the app as finished while it still runs).
    if (AJob = nil) or not AJob.IsValid then
    begin
      AError := 'the process job object is no longer valid';
      Exit;
    end;
    if not AJob.WaitForEmpty(INFINITE) then
    begin
      AError := 'the process tree did not drain';
      Exit;
    end;
    Exit(True);
  end;

  WaitResult := WaitForSingleObject(AProcessHandle, INFINITE);
  if WaitResult <> WAIT_OBJECT_0 then
  begin
    AError := SysErrorMessage(Integer(GetLastError));
    Exit;
  end;
  Result := True;
end;

function RunHiddenProcess(const ACommandLine: string; out AExitCode: Cardinal;
  const ACurrentDirectory: string; const ATimeoutMs: DWORD): Boolean;
var
  StartupInfo: TStartupInfo;
  ProcessInfo: TProcessInformation;
  CommandLine: string;
  ProcessExitCode: DWORD;
  CurrentDirectoryPointer: PChar;
  WaitResult: DWORD;
begin
  AExitCode := Cardinal(-1);
  CurrentDirectoryPointer := nil;
  if ACurrentDirectory <> '' then
    CurrentDirectoryPointer := PChar(ACurrentDirectory);

  FillChar(StartupInfo, SizeOf(StartupInfo), 0);
  StartupInfo.cb := SizeOf(StartupInfo);
  StartupInfo.dwFlags := STARTF_USESHOWWINDOW;
  StartupInfo.wShowWindow := SW_HIDE;

  CommandLine := ACommandLine;
  UniqueString(CommandLine);

  Result := CreateProcess(nil, PChar(CommandLine), nil, nil, False,
    CREATE_NO_WINDOW or CREATE_UNICODE_ENVIRONMENT, nil, CurrentDirectoryPointer,
    StartupInfo, ProcessInfo);
  if not Result then
    Exit;

  try
    WaitResult := WaitForSingleObject(ProcessInfo.hProcess, ATimeoutMs);
    if WaitResult <> WAIT_OBJECT_0 then
    begin
      TerminateProcess(ProcessInfo.hProcess, 1);
      Result := False;
      Exit;
    end;

    if GetExitCodeProcess(ProcessInfo.hProcess, ProcessExitCode) then
      AExitCode := ProcessExitCode
    else
      Result := False;
  finally
    CloseHandle(ProcessInfo.hThread);
    CloseHandle(ProcessInfo.hProcess);
  end;
end;

constructor TPortappixJob.Create;
var
  Info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
begin
  inherited Create;
  FHandle := CreateJobObject(nil, nil);
  if FHandle = 0 then
    Exit;

  // Advisory hard limit: when the launcher exits without draining the job,
  // Windows terminates the remaining members instead of orphaning them. The
  // wait decision never relies on this limit — the explicit Assigned flag
  // from AssignProcess governs it — so a failed SetInformationJobObject
  // degrades to the old no-limit behaviour instead of changing the wait.
  FillChar(Info, SizeOf(Info), 0);
  Info.BasicLimitInformation.LimitFlags := JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  SetInformationJobObject(FHandle, JobObjectExtendedLimitInformation, @Info,
    SizeOf(Info));
end;

destructor TPortappixJob.Destroy;
begin
  if FHandle <> 0 then
    CloseHandle(FHandle);
  inherited;
end;

function TPortappixJob.IsValid: Boolean;
begin
  Result := FHandle <> 0;
end;

function TPortappixJob.AssignProcess(const AProcessHandle: THandle): Boolean;
begin
  Result := IsValid and AssignProcessToJobObject(FHandle, AProcessHandle);
end;

function TPortappixJob.ActiveProcessCount(out ACount: DWORD): Boolean;
var
  Information: TJobObjectAccounting;
begin
  ACount := 0;
  Result := IsValid and QueryInformationJobObject(FHandle,
    JobObjectBasicAccountingInformation, @Information, SizeOf(Information), nil);
  if Result then
    ACount := Information.ActiveProcesses;
end;

function TPortappixJob.WaitForEmpty(const ATimeoutMs, APollMs: Cardinal): Boolean;
var
  StartedAt: UInt64;
  Active: DWORD;
begin
  StartedAt := GetTickCount64;
  repeat
    if not ActiveProcessCount(Active) then
      Exit(False);
    if Active = 0 then
      Exit(True);
    if (ATimeoutMs <> INFINITE) and (GetTickCount64 - StartedAt >= ATimeoutMs) then
      Exit(False);
    Sleep(APollMs);
  until False;
end;

end.
