unit Portappix.Junction;

{
  NTFS junction support: creation, deletion, and read-only inspection of
  reparse points. Inspection classifies the object (mount-point junction,
  symbolic link, other reparse tag, ordinary directory/file, missing,
  uninspectable) WITHOUT following the reparse point, captures the parsed
  target and the filesystem object identity, and never treats a failed
  inspection as an ordinary directory.

  Junction buffer layout (verified byte-for-byte against junctions created
  by Windows itself, e.g. mklink /J): the generic reparse header is 8 bytes
  (tag, data length, reserved), the mount-point fields are four USHORTs
  after it, the substitute and print names carry no terminators, the print
  name starts one WCHAR after the substitute name ends, and the data length
  covers the fields plus both names plus two trailing pad bytes. Any
  deviation is rejected by the file system with
  ERROR_REPARSE_ATTRIBUTE_MISMATCH (4392).
}

interface

uses
  Winapi.Windows,
  System.SysUtils,
  System.Classes,
  System.IOUtils,
  Portappix.Common;

const
  // Public so callers (tests, reconciler) can compare tags without magic
  // numbers. Other tags exist; Portappix only interprets these two.
  IO_REPARSE_TAG_MOUNT_POINT = $A0000003;
  IO_REPARSE_TAG_SYMLINK = $A000000C;
  // The generic reparse-point header: tag + data length + reserved. The
  // mount-point fields (4 x USHORT) live AFTER this header; name offsets
  // are relative to the PathBuffer that follows them.
  ReparseHeaderSize = SizeOf(ULONG) + SizeOf(USHORT) * 2;
  // Minimum bytes needed to read the header plus the tag-specific fields.
  MinReparseBufferSize = ReparseHeaderSize + SizeOf(USHORT) * 4;
  // Where each tag's PathBuffer begins: mount points follow the four USHORT
  // name fields directly; symbolic links have an extra ULONG Flags first.
  MountPointPathBufferOffset = MinReparseBufferSize;
  SymlinkPathBufferOffset = MinReparseBufferSize + SizeOf(ULONG);
  MaxReparseDataSize = 16 * 1024;

type
  EPortappixJunctionError = class(Exception);

  // The Microsoft reparse-data layout shared by mount points and symlinks;
  // exposed for callers that feed synthetic buffers to ParseReparseBuffer.
  TReparseDataBuffer = record
    ReparseTag: ULONG;
    ReparseDataLength: USHORT;
    Reserved: USHORT;
    SubstituteNameOffset: USHORT;
    SubstituteNameLength: USHORT;
    PrintNameOffset: USHORT;
    PrintNameLength: USHORT;
    PathBuffer: array[0..0] of WCHAR;
  end;
  PReparseDataBuffer = ^TReparseDataBuffer;

  TPortappixReparseKind = (
    rkMissing,          // the path does not exist
    rkFile,             // ordinary file
    rkDirectory,        // ordinary directory (not a reparse point)
    rkJunction,         // mount-point junction (IO_REPARSE_TAG_MOUNT_POINT)
    rkSymlink,          // symbolic link (IO_REPARSE_TAG_SYMLINK)
    rkOtherReparse,     // any other reparse-tagged object
    rkInspectionFailed  // the object exists but could not be inspected
  );

  TPortappixPathInspection = record
    Path: string;
    Kind: TPortappixReparseKind;
    Attributes: DWORD;
    ReparseTag: ULONG;
    // Decoded substitute name (junction/symlink target) with the NT prefix
    // removed; empty when unsupported or not safely parsed.
    Target: string;
    TargetParsed: Boolean;
    // Object identity "volumeSerial:fileIndex" captured from the open
    // handle; empty when unavailable.
    Identity: string;
    ErrorMessage: string;
    function IsMountPoint: Boolean;
  end;

function IsReparsePoint(const APath: string): Boolean;
function GetJunctionTarget(const AJunctionPath: string): string;
function InspectPath(const APath: string): TPortappixPathInspection;
function ParseReparseBuffer(const AData: TBytes; const APath: string;
  var AInspection: TPortappixPathInspection): Boolean;
function ResolvePhysicalPath(const APath: string; out AResolvedPath,
  AErrorMessage: string): Boolean;
function CreateJunction(const AJunctionPath, ATargetPath: string): Boolean;
function DeleteJunction(const AJunctionPath: string): Boolean;
/// Recursively deletes ADir without ever following a reparse point: junctions
/// and symbolic links inside the tree are removed as links, so the delete can
/// never escape into their targets. Raises EPortappixJunctionError when a
/// step fails; a missing path is not an error.
procedure SafeDeleteTree(const ADir: string);

implementation

const
  FSCTL_SET_REPARSE_POINT = $000900A4;
  FSCTL_GET_REPARSE_POINT = $000900A8;
  FSCTL_DELETE_REPARSE_POINT = $000900AC;

type
  TReparseDataBufferPriv = record
    ReparseTag: ULONG;
    ReparseDataLength: USHORT;
    Reserved: USHORT;
    SubstituteNameOffset: USHORT;
    SubstituteNameLength: USHORT;
    PrintNameOffset: USHORT;
    PrintNameLength: USHORT;
    PathBuffer: array[0..0] of WCHAR;
  end;
  PReparseDataBufferPriv = ^TReparseDataBufferPriv;

function GetFinalPathNameByHandlePortappix(AHandle: THandle;
  AFilePath: PWideChar; AFilePathLength, AFlags: DWORD): DWORD; stdcall;
  external 'kernel32.dll' name 'GetFinalPathNameByHandleW';

function IsReparsePoint(const APath: string): Boolean;
var
  Attributes: DWORD;
begin
  Attributes := GetFileAttributes(PChar(APath));
  Result := (Attributes <> INVALID_FILE_ATTRIBUTES) and
    ((Attributes and FILE_ATTRIBUTE_REPARSE_POINT) <> 0);
end;

function OpenReparsePoint(const APath: string): THandle;
begin
  Result := CreateFile(PChar(APath), GENERIC_READ or GENERIC_WRITE,
    FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE, nil, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS or FILE_FLAG_OPEN_REPARSE_POINT, 0);
end;

function TPortappixPathInspection.IsMountPoint: Boolean;
begin
  Result := (Kind = rkJunction) and (ReparseTag = IO_REPARSE_TAG_MOUNT_POINT);
end;

function OpenReparsePointRead(const APath: string; out AHandle: THandle;
  out AErrorMessage: string): Boolean;
var
  LastError: DWORD;
begin
  // Open WITHOUT following the reparse point so the object's own tag and
  // data are inspected, and read-only so inspection never mutates.
  AHandle := CreateFile(PChar(APath), GENERIC_READ,
    FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE, nil, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS or FILE_FLAG_OPEN_REPARSE_POINT, 0);
  Result := AHandle <> INVALID_HANDLE_VALUE;
  if not Result then
  begin
    LastError := GetLastError;
    AErrorMessage := Format('unable to open the object for inspection (error %u: %s)',
      [LastError, SysErrorMessage(Integer(LastError))]);
  end;
end;

function ReadReparseBuffer(AHandle: THandle; out AData: TBytes;
  out AErrorMessage: string): Boolean;
var
  Returned: DWORD;
begin
  Result := False;
  SetLength(AData, MaxReparseDataSize);
  if not DeviceIoControl(AHandle, FSCTL_GET_REPARSE_POINT, nil, 0,
    @AData[0], Length(AData), Returned, nil) then
  begin
    AErrorMessage := Format('FSCTL_GET_REPARSE_POINT failed (error %u: %s)',
      [GetLastError, SysErrorMessage(Integer(GetLastError))]);
    Exit;
  end;
  if Returned < MinReparseBufferSize then
  begin
    AErrorMessage := Format('the reparse buffer is too small (%u bytes)', [Returned]);
    Exit;
  end;
  SetLength(AData, Returned);
  Result := True;
end;

function ParseReparseBuffer(const AData: TBytes; const APath: string;
  var AInspection: TPortappixPathInspection): Boolean;
var
  Data: PReparseDataBufferPriv;
  BufferEnd: Integer;
  SubstituteName, PrintName: string;

  // APathBufferOffset is where the tag's PathBuffer starts inside AData:
  // mount points have 4 USHORT fields after the header (offset 16); symbolic
  // links carry an extra ULONG Flags field (offset 20). Name offsets and
  // lengths are byte counts relative to that PathBuffer.
  function ReadName(APathBufferOffset: Integer; AOffset, ALength: USHORT): string;
  begin
    Result := '';
    if ALength = 0 then
      Exit;
    if Odd(ALength) then
      raise ERangeError.Create('reparse name length is not a whole number of characters');
    if (APathBufferOffset + Integer(AOffset) + Integer(ALength)) > BufferEnd then
      raise ERangeError.Create('reparse name exceeds the reparse buffer');
    // Copy exactly ALength bytes. The names carry no terminator, so scanning
    // for one would read past the end of the buffer.
    SetString(Result, PWideChar(PByte(@AData[0]) + APathBufferOffset + AOffset),
      ALength div SizeOf(WCHAR));
  end;

begin
  Result := False;
  // AInspection arrives pre-filled (path, kind, identity from the open
  // handle); only the parse-dependent fields are managed here.
  AInspection.Path := APath;
  AInspection.Target := '';
  AInspection.TargetParsed := False;

  if Length(AData) < MinReparseBufferSize then
  begin
    AInspection.ErrorMessage := Format('the reparse buffer is too small (%d bytes)',
      [Length(AData)]);
    Exit;
  end;

  Data := PReparseDataBufferPriv(@AData[0]);
  AInspection.ReparseTag := Data.ReparseTag;

  // Validate the declared data length against the actual buffer before any
  // tag-specific parsing; a lying length is treated as malformed. The names
  // live in the PathBuffer after the 8-byte header and the 8-byte
  // mount-point fields, and must end within the returned buffer.
  if (ReparseHeaderSize + Integer(Data.ReparseDataLength)) > Length(AData) then
  begin
    AInspection.ErrorMessage := Format(
      'the reparse data length (%d) exceeds the buffer size (%d)',
      [Data.ReparseDataLength, Length(AData)]);
    Exit;
  end;
  BufferEnd := Length(AData);

  if Data.ReparseTag = IO_REPARSE_TAG_MOUNT_POINT then
  begin
    try
      SubstituteName := ReadName(MountPointPathBufferOffset,
        Data.SubstituteNameOffset, Data.SubstituteNameLength);
      PrintName := ReadName(MountPointPathBufferOffset,
        Data.PrintNameOffset, Data.PrintNameLength);
    except
      on E: ERangeError do
      begin
        AInspection.ErrorMessage := 'malformed mount-point reparse data: ' + E.Message;
        Exit;
      end;
    end;
    if SubstituteName = '' then
    begin
      AInspection.ErrorMessage := 'the mount point has an empty substitute name';
      Exit;
    end;
    if SubstituteName.StartsWith('\??\', True) then
      Delete(SubstituteName, 1, 4);
    AInspection.Kind := rkJunction;
    AInspection.Target := TrimTrailingPathDelimiter(SubstituteName);
    AInspection.TargetParsed := True;
    Exit(True);
  end;

  if Data.ReparseTag = IO_REPARSE_TAG_SYMLINK then
  begin
    if Length(AData) < SymlinkPathBufferOffset then
    begin
      AInspection.ErrorMessage := Format(
        'the symbolic-link reparse buffer is too small (%d bytes)', [Length(AData)]);
      Exit;
    end;
    try
      SubstituteName := ReadName(SymlinkPathBufferOffset,
        Data.SubstituteNameOffset, Data.SubstituteNameLength);
      PrintName := ReadName(SymlinkPathBufferOffset,
        Data.PrintNameOffset, Data.PrintNameLength);
    except
      on E: ERangeError do
      begin
        AInspection.ErrorMessage := 'malformed symbolic-link reparse data: ' + E.Message;
        Exit;
      end;
    end;
    AInspection.Kind := rkSymlink;
    if SubstituteName.StartsWith('\??\', True) then
      Delete(SubstituteName, 1, 4);
    AInspection.Target := SubstituteName;
    AInspection.TargetParsed := True;
    Exit(True);
  end;

  // Any other tag is recognized but never interpreted.
  AInspection.Kind := rkOtherReparse;
  AInspection.ErrorMessage := Format('unsupported reparse tag 0x%.8x', [Data.ReparseTag]);
  Result := True;
end;

function GetJunctionTarget(const AJunctionPath: string): string;
var
  Inspection: TPortappixPathInspection;
begin
  Inspection := InspectPath(AJunctionPath);
  if Inspection.IsMountPoint and Inspection.TargetParsed then
    Result := Inspection.Target
  else
    Result := '';
end;

function InspectPath(const APath: string): TPortappixPathInspection;
var
  Attributes: DWORD;
  Handle: THandle;
  ErrorMessage: string;
  Data: TBytes;
  Info: TByHandleFileInformation;
begin
  Result := Default(TPortappixPathInspection);
  Result.Path := APath;
  Result.TargetParsed := False;

  Attributes := GetFileAttributes(PChar(APath));
  if Attributes = INVALID_FILE_ATTRIBUTES then
  begin
    case GetLastError of
      ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND:
        Result.Kind := rkMissing;
      ERROR_ACCESS_DENIED:
        begin
          Result.Kind := rkInspectionFailed;
          Result.ErrorMessage := 'access denied while inspecting the path';
        end;
    else
      begin
        Result.Kind := rkInspectionFailed;
        Result.ErrorMessage := Format('GetFileAttributes failed (error %u: %s)',
          [GetLastError, SysErrorMessage(Integer(GetLastError))]);
      end;
    end;
    Exit;
  end;

  Result.Attributes := Attributes;
  if (Attributes and FILE_ATTRIBUTE_REPARSE_POINT) = 0 then
  begin
    if (Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
      Result.Kind := rkDirectory
    else
      Result.Kind := rkFile;
    Exit;
  end;

  // A reparse point: open the object itself (never the target).
  if not OpenReparsePointRead(APath, Handle, ErrorMessage) then
  begin
    Result.Kind := rkInspectionFailed;
    Result.ErrorMessage := ErrorMessage;
    Exit;
  end;
  try
    // Object identity from the same handle: a deleted-and-recreated object
    // gets a new file index, which is how external replacement is detected.
    if GetFileInformationByHandle(Handle, Info) then
      Result.Identity := Format('%.8x:%.8x%.8x', [Info.dwVolumeSerialNumber,
        Info.nFileIndexHigh, Info.nFileIndexLow]);

    if not ReadReparseBuffer(Handle, Data, ErrorMessage) then
    begin
      Result.Kind := rkInspectionFailed;
      Result.ErrorMessage := ErrorMessage;
      Exit;
    end;
    if not ParseReparseBuffer(Data, APath, Result) then
      Result.Kind := rkInspectionFailed;
  finally
    CloseHandle(Handle);
  end;
end;

function ResolvePhysicalPath(const APath: string; out AResolvedPath,
  AErrorMessage: string): Boolean;
var
  Candidate: string;
  MissingSuffix: string;
  ParentPath: string;
  FinalPath: string;
  Buffer: string;
  CharacterCount: DWORD;
  Attributes: DWORD;
  LastError: DWORD;
  Handle: THandle;
  Info: TByHandleFileInformation;
begin
  Result := False;
  AResolvedPath := '';
  AErrorMessage := '';
  if APath.Trim = '' then
  begin
    AErrorMessage := 'the path is empty';
    Exit;
  end;

  Candidate := TPath.GetFullPath(APath);
  MissingSuffix := '';
  while Candidate <> '' do
  begin
    Handle := CreateFile(PChar(Candidate), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE, nil,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0);
    if Handle <> INVALID_HANDLE_VALUE then
    begin
      try
        if not GetFileInformationByHandle(Handle, Info) then
        begin
          LastError := GetLastError;
          AErrorMessage := Format('unable to inspect "%s" (error %u: %s)',
            [Candidate, LastError, SysErrorMessage(Integer(LastError))]);
          Exit;
        end;
        Attributes := Info.dwFileAttributes;
        if (Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0 then
        begin
          AErrorMessage := Format('existing ancestor "%s" is not a directory.',
            [Candidate]);
          Exit;
        end;

        SetLength(Buffer, 32768);
        CharacterCount := GetFinalPathNameByHandlePortappix(Handle,
          PWideChar(Buffer), Length(Buffer), 0);
        if (CharacterCount = 0) or (CharacterCount >= DWORD(Length(Buffer))) then
        begin
          LastError := GetLastError;
          if LastError = ERROR_SUCCESS then
            AErrorMessage := Format('the resolved path for "%s" is too long.',
              [Candidate])
          else
            AErrorMessage := Format('unable to resolve "%s" (error %u: %s)',
              [Candidate, LastError, SysErrorMessage(Integer(LastError))]);
          Exit;
        end;
        SetLength(Buffer, CharacterCount);
        FinalPath := Buffer;
        if SameText(Copy(FinalPath, 1, 8), '\\?\UNC\') then
          FinalPath := '\\' + Copy(FinalPath, 9, MaxInt)
        else if SameText(Copy(FinalPath, 1, 4), '\\?\') then
          Delete(FinalPath, 1, 4);

        if MissingSuffix <> '' then
          FinalPath := TPath.Combine(FinalPath, MissingSuffix);
        AResolvedPath := TPath.GetFullPath(FinalPath);
        Result := True;
        Exit;
      finally
        CloseHandle(Handle);
      end;
    end;

    LastError := GetLastError;
    if (LastError <> ERROR_FILE_NOT_FOUND) and (LastError <> ERROR_PATH_NOT_FOUND) then
    begin
      AErrorMessage := Format('unable to open existing ancestor "%s" (error %u: %s)',
        [Candidate, LastError, SysErrorMessage(Integer(LastError))]);
      Exit;
    end;

    ParentPath := TPath.GetDirectoryName(Candidate);
    if (ParentPath = '') or SameText(ParentPath, Candidate) then
    begin
      AErrorMessage := Format('no existing directory ancestor could be resolved for "%s".',
        [APath]);
      Exit;
    end;
    if MissingSuffix = '' then
      MissingSuffix := TPath.GetFileName(Candidate)
    else
      MissingSuffix := TPath.Combine(TPath.GetFileName(Candidate), MissingSuffix);
    Candidate := ParentPath;
  end;

  AErrorMessage := Format('no existing directory ancestor could be resolved for "%s".',
    [APath]);
end;

function CreateJunction(const AJunctionPath, ATargetPath: string): Boolean;
var
  Handle: THandle;
  Buffer: TBytes;
  Data: PReparseDataBufferPriv;
  Sub, Print: string;
  SubBytes, PrintBytes, DataLen: Integer;
  Returned: DWORD;
begin
  Result := False;
  if not CreateDirectory(PChar(AJunctionPath), nil) and
     (GetLastError <> ERROR_ALREADY_EXISTS) then
    Exit;

  Handle := OpenReparsePoint(AJunctionPath);
  if Handle = INVALID_HANDLE_VALUE then
  begin
    RemoveDir(AJunctionPath);
    Exit;
  end;

  try
    // The layout Windows itself produces for junctions (verified against
    // mklink /J): no terminators inside the name lengths, the print name
    // starts one WCHAR after the substitute name ends, and the data length
    // covers the fields, both names, and two trailing pad bytes.
    Sub := '\??\' + TrimTrailingPathDelimiter(ATargetPath);
    Print := TrimTrailingPathDelimiter(ATargetPath);
    SubBytes := Length(Sub) * SizeOf(WCHAR);
    PrintBytes := Length(Print) * SizeOf(WCHAR);
    DataLen := SizeOf(USHORT) * 4 + SubBytes + SizeOf(WCHAR) + PrintBytes +
      SizeOf(WCHAR);
    SetLength(Buffer, ReparseHeaderSize + DataLen);
    FillChar(Buffer[0], Length(Buffer), 0);
    Data := PReparseDataBufferPriv(@Buffer[0]);
    Data.ReparseTag := IO_REPARSE_TAG_MOUNT_POINT;
    Data.ReparseDataLength := USHORT(DataLen);
    Data.SubstituteNameOffset := 0;
    Data.SubstituteNameLength := USHORT(SubBytes);
    Data.PrintNameOffset := USHORT(SubBytes + SizeOf(WCHAR));
    Data.PrintNameLength := USHORT(PrintBytes);
    Move(Sub[1], Data.PathBuffer[0], Length(Sub) * SizeOf(WCHAR));
    Move(Print[1], PByte(@Data.PathBuffer[0])[Data.PrintNameOffset],
      Length(Print) * SizeOf(WCHAR));

    Result := DeviceIoControl(Handle, FSCTL_SET_REPARSE_POINT, @Buffer[0],
      ReparseHeaderSize + DataLen, nil, 0, Returned, nil);
  finally
    CloseHandle(Handle);
  end;

  if not Result then
    RemoveDir(AJunctionPath);
end;

function DeleteJunction(const AJunctionPath: string): Boolean;
var
  Handle: THandle;
  Buffer: array[0..7] of Byte;
  Data: PReparseDataBufferPriv;
  Returned: DWORD;
begin
  Result := False;
  Handle := OpenReparsePoint(AJunctionPath);
  if Handle <> INVALID_HANDLE_VALUE then
  begin
    try
      FillChar(Buffer, SizeOf(Buffer), 0);
      Data := PReparseDataBufferPriv(@Buffer[0]);
      Data.ReparseTag := IO_REPARSE_TAG_MOUNT_POINT;
      Data.ReparseDataLength := 0;
      Data.Reserved := 0;
      Result := DeviceIoControl(Handle, FSCTL_DELETE_REPARSE_POINT, @Buffer[0],
        SizeOf(ULONG) + SizeOf(USHORT) * 2, nil, 0, Returned, nil);
    finally
      CloseHandle(Handle);
    end;
  end;

  if Result then
    Result := RemoveDir(AJunctionPath);
end;

/// Removes one object without following a reparse point. Read-only attributes
/// are cleared first so an extracted read-only file cannot wedge a cleanup.
function DeletePathShallow(const APath: string; AAttributes: DWORD): Boolean;
begin
  if (AAttributes and FILE_ATTRIBUTE_READONLY) <> 0 then
    SetFileAttributes(PChar(APath), AAttributes and not FILE_ATTRIBUTE_READONLY);
  if (AAttributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
    Result := RemoveDirectory(PChar(APath))
  else
    Result := DeleteFile(PChar(APath));
end;

procedure SafeDeleteTree(const ADir: string);
var
  Attributes: DWORD;
  LastError: DWORD;
  SearchRec: TSearchRec;
  Children: TStringList;
  ChildPath: string;
begin
  if ADir.Trim = '' then
    raise EPortappixJunctionError.Create('Refusing to delete an empty path.');

  Attributes := GetFileAttributes(PChar(ADir));
  if Attributes = INVALID_FILE_ATTRIBUTES then
  begin
    LastError := GetLastError;
    if (LastError = ERROR_FILE_NOT_FOUND) or (LastError = ERROR_PATH_NOT_FOUND) then
      Exit;
    raise EPortappixJunctionError.CreateFmt(
      'Unable to inspect path "%s" before deleting it (error %u: %s).',
      [ADir, LastError, SysErrorMessage(Integer(LastError))]);
  end;

  if (Attributes and FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
  begin
    // A junction is removed with FSCTL_DELETE_REPARSE_POINT (the link only,
    // never its target). Any other reparse point falls back to the primitive
    // that operates on the link itself, again never on the target.
    if ((Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) and DeleteJunction(ADir) then
      Exit;
    if not DeletePathShallow(ADir, Attributes) then
      raise EPortappixJunctionError.CreateFmt(
        'Unable to remove the reparse point "%s": %s',
        [ADir, SysErrorMessage(Integer(GetLastError))]);
    Exit;
  end;

  if (Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0 then
  begin
    if not DeletePathShallow(ADir, Attributes) then
      raise EPortappixJunctionError.CreateFmt('Unable to delete the file "%s": %s',
        [ADir, SysErrorMessage(Integer(GetLastError))]);
    Exit;
  end;

  // Snapshot the children first: deleting while an enumeration is open is
  // unreliable on some file systems.
  Children := TStringList.Create;
  try
    if FindFirst(IncludeTrailingPathDelimiter(ADir) + '*', faAnyFile, SearchRec) = 0 then
    try
      repeat
        if (SearchRec.Name <> '.') and (SearchRec.Name <> '..') then
          Children.Add(SearchRec.Name);
      until FindNext(SearchRec) <> 0;
    finally
      FindClose(SearchRec);
    end;

    for var Name in Children do
    begin
      ChildPath := TPath.Combine(ADir, Name);
      SafeDeleteTree(ChildPath);
    end;
  finally
    Children.Free;
  end;

  Attributes := GetFileAttributes(PChar(ADir));
  if Attributes = INVALID_FILE_ATTRIBUTES then
  begin
    LastError := GetLastError;
    if (LastError = ERROR_FILE_NOT_FOUND) or (LastError = ERROR_PATH_NOT_FOUND) then
      Exit;
    raise EPortappixJunctionError.CreateFmt(
      'Unable to inspect path "%s" after deleting its children (error %u: %s).',
      [ADir, LastError, SysErrorMessage(Integer(LastError))]);
  end;
  if not DeletePathShallow(ADir, Attributes) then
    raise EPortappixJunctionError.CreateFmt('Unable to delete the directory "%s": %s',
      [ADir, SysErrorMessage(Integer(GetLastError))]);
end;

end.
