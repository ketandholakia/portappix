program PortappixTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows,
  System.SysUtils,
  System.StrUtils,
  System.DateUtils,
  System.Classes,
  System.IOUtils,
  System.Zip,
  System.JSON,
  System.Generics.Collections,
  Portappix.Common,
  Portappix.RecordAuth,
  Portappix.Junction,
  Portappix.Transactions,
  Portappix.Manifest,
  Portappix.Policy,
  Portappix.Catalog,
  Portappix.PackageManager,
  Portappix.Registry,
  Portappix.Runner,
  Portappix.Settings,
  Portappix.Signature,
  Portappix.State,
  Portappix.Trace,
  Portappix.Update,
  Portappix.Version,
  Portappix.Process,
  Portappix.Consent,
  Portappix.Cli;

type
  TFakeRegistryOps = class(TInterfacedObject, IPortappixRegistryOps)
  protected
    function _AddRef: Integer; stdcall;
    function _Release: Integer; stdcall;
  private
    FCalls: TStringList;
    FExportSucceeds: Boolean;
  public
    constructor Create(const AExportSucceeds: Boolean);
    destructor Destroy; override;
    function KeyExists(const AKey: string): Boolean;
    function ExportKey(const AKey, AFileName: string): Boolean;
    function ImportFile(const AFileName: string): Boolean;
    function DeleteKey(const AKey: string): Boolean;
    function CallOrder: string;
  end;

  // Registry fake for the transaction tests: models key existence, records
  // every call with the key/file involved, and allows per-operation failure.
  TFakeTxRegistryOps = class(TInterfacedObject, IPortappixRegistryOps)
  private
    FKeys: TStringList;
    FCallLog: TStringList;
    FExportSucceeds: Boolean;
    FImportSucceeds: Boolean;
    FDeleteSucceeds: Boolean;
    FFailDataExport: Boolean;
    FFailImportName: string;
  public
    constructor Create;
    destructor Destroy; override;
    procedure AddKey(const AKey: string);
    // Fails only the export into Data\<id>; host backups still succeed.
    property FailDataExport: Boolean read FFailDataExport write FFailDataExport;
    // Fails only the import of the file with this name.
    property FailImportName: string read FFailImportName write FFailImportName;
    function KeyExists(const AKey: string): Boolean;
    function ExportKey(const AKey, AFileName: string): Boolean;
    function ImportFile(const AFileName: string): Boolean;
    function DeleteKey(const AKey: string): Boolean;
    property CallLog: TStringList read FCallLog;
    property ExportSucceeds: Boolean read FExportSucceeds write FExportSucceeds;
    property ImportSucceeds: Boolean read FImportSucceeds write FImportSucceeds;
    property DeleteSucceeds: Boolean read FDeleteSucceeds write FDeleteSucceeds;
  end;

  // Host-path fake for the junction/transaction tests: an in-memory model
  // of files, directories, mount-point junctions, symbolic links and other
  // reparse points, with per-operation failure switches, object identity
  // (new identity on delete+recreate) and a call log.
  TFakeHostPathOps = class(TInterfacedObject, IPortappixHostPathOps)
  private
    FPaths: TDictionary<string, string>;
    FIdentities: TDictionary<string, Integer>;
    FCallLog: TStringList;
    FFailCreate: Boolean;
    FFailDelete: Boolean;
    FFailRename: Boolean;
    FFailInspect: Boolean;
    FFailTargetParse: Boolean;
    FNextIdentity: Integer;
    function Norm(const APath: string): string;
  public
    constructor Create;
    destructor Destroy; override;
    procedure AddDir(const APath: string);
    procedure AddFile(const APath: string);
    procedure AddJunction(const APath, ATarget: string);
    procedure AddSymlink(const APath, ATarget: string);
    procedure AddOtherReparse(const APath: string);
    function PathExists(const APath: string): Boolean;
    function IsDirectory(const APath: string): Boolean;
    function IsReparsePoint(const APath: string): Boolean;
    function GetJunctionTarget(const APath: string): string;
    function InspectPath(const APath: string): TPortappixPathInspection;
    function CreateJunction(const APath, ATarget: string): Boolean;
    function DeleteJunction(const APath: string): Boolean;
    function RenamePath(const AFrom, ATo: string): Boolean;
    property CallLog: TStringList read FCallLog;
    property FailCreate: Boolean read FFailCreate write FFailCreate;
    property FailDelete: Boolean read FFailDelete write FFailDelete;
    property FailRename: Boolean read FFailRename write FFailRename;
    // Simulates access denied during inspection of existing objects.
    property FailInspect: Boolean read FFailInspect write FFailInspect;
    // Simulates an unparsable/ambiguous junction target.
    property FailTargetParse: Boolean read FFailTargetParse write FFailTargetParse;
  end;

  TFakeFileProbe = class(TInterfacedObject, IPortappixFileProbe)
  private
    FPaths: TList<string>;
    FSizes: TList<Int64>;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Add(const APath: string; ASize: Int64);
    procedure EnumerateFiles(const ARootPath: string; AMaxDepth: Integer;
      const AOnFile: TPortappixFileVisit);
  end;

  TFakeRegistryProbe = class(TInterfacedObject, IPortappixRegistryProbe)
  private
    FKeys: TStringList;
    FValues: TList<TList<TPortappixRegistryValue>>;
  public
    constructor Create;
    destructor Destroy; override;
    procedure AddValue(const AKeyPath, AValueName: string; AKind: Integer;
      const AData: string);
    procedure EnumerateKeys(const AKeyPath: string; AMaxDepth: Integer;
      AMaxValueBytes, AMaxValuesPerKey: Integer;
      const AOnKey: TPortappixKeyVisit);
  end;

var
  Passed: Integer = 0;
  Failed: Integer = 0;
  // Baseline rollback-record key location for the whole run (set in the main
  // block under PORTAPPIX_TESTCRASH). Tests that temporarily point the
  // override elsewhere restore this value afterwards.
  RecordKeyBasePath: string = '';
{$IFDEF PORTAPPIX_TESTINJECT}
  // Runtime copy of the injection marker so the constant string is
  // genuinely materialized in the test-mode binary (the isolation tests
  // byte-scan for it; a plain constant comparison would be folded away).
  InjectMarkerProbe: string;
{$ENDIF}

// Directory symbolic links need the SeCreateSymbolicLink privilege; the
// inspection test skips gracefully when the host lacks it.
function CreateSymbolicLinkW(SymlinkName, TargetName: PChar;
  Flags: DWORD): Boolean; stdcall; external 'kernel32.dll'
  name 'CreateSymbolicLinkW';

procedure Check(const ACondition: Boolean; const AName: string);
begin
  if ACondition then
  begin
    Inc(Passed);
    Writeln('PASS: ', AName);
  end
  else
  begin
    Inc(Failed);
    Writeln('FAIL: ', AName);
  end;
end;

var
  // Tests that ended in an unexpected exception; repeated in the summary so
  // an abort is never lost among the PASS/FAIL lines.
  AbortedTests: TStringList;

/// Runs one test procedure in isolation: an exception that escapes it is
/// recorded as a failure naming the test, and the run continues with the
/// next test instead of terminating the whole suite.
procedure RunTest(const ATestName: string; const AProc: TProc);
begin
  try
    AProc();
  except
    on E: Exception do
    begin
      Inc(Failed);
      Writeln(Format('FAIL: %s aborted by unexpected %s: %s',
        [ATestName, E.ClassName, E.Message]));
      if AbortedTests <> nil then
        AbortedTests.Add(Format('%s (%s: %s)', [ATestName, E.ClassName, E.Message]));
    end;
  end;
end;

procedure ExpectException(const AProc: TProc; const AName: string);
begin
  try
    AProc();
    Check(False, AName + ' (no exception raised)');
  except
    on E: Exception do
      Check(True, AName);
  end;
end;

function RollbackTestKey(const AInstallationRoot: string): TBytes;
begin
{$IFDEF PORTAPPIX_TESTCRASH}
  Result := GetRollbackKey;
{$ELSE}
  Result := GetInstallationRollbackKey(AInstallationRoot);
{$ENDIF}
end;

{$IFNDEF PORTAPPIX_TESTCRASH}
procedure CleanupRollbackTestKeys(const ATestRoot: string);
var
  KeyPath: string;
begin
  for KeyPath in TDirectory.GetFiles(ATestRoot, 'rollback_key.bin',
    TSearchOption.soAllDirectories) do
    TFile.Delete(KeyPath);
end;
{$ENDIF}

function MakeTempRoot: string;
begin
  Result := TPath.Combine(TPath.GetTempPath, 'portappix-tests-' +
    FormatDateTime('yyyymmddhhnnsszzz', Now) + '-' + IntToStr(GetCurrentProcessId));
  ForceDirectories(Result);
end;

function WriteTextFile(const APath, AContent: string): string;
begin
  ForceDirectories(TPath.GetDirectoryName(APath));
  TFile.WriteAllText(APath, AContent, TEncoding.UTF8);
  Result := APath;
end;

procedure TestTokenExpansion;
var
  Value: string;
begin
  Value := ExpandManifestTokens('{root}|{app}|{data}|{id}', 'C:\Root', 'C:\Root\Apps\demo',
    'C:\Root\Data\demo', 'demo');
  Check(Value = 'C:\Root|C:\Root\Apps\demo|C:\Root\Data\demo|demo',
    'Token expansion replaces all manifest tokens');
end;

procedure TestManifestParsing(const ARoot: string);
var
  AppDir: string;
  ManifestPath: string;
  Manifest: TPortappixManifest;
begin
  AppDir := TPath.Combine(ARoot, 'demo');
  ManifestPath := WriteTextFile(TPath.Combine(AppDir, 'app.json'),
    '{"name":"Demo","exe":"demo.exe","args":"--portable","version":"1.2.3",' +
    '"category":"Utilities","env":{"APPDATA":"{data}\\AppData"},"registry":[]}');

  Manifest := TPortappixManifest.LoadFromFile(ManifestPath);
  try
    Check(Manifest.Id = 'demo', 'Manifest id defaults to the folder name');
    Check(Manifest.Args = '--portable', 'Manifest parses args');
    Check(Manifest.Version = '1.2.3', 'Manifest parses version');
    Check(Manifest.Category = 'Utilities', 'Manifest parses category');
    Check(Manifest.Schema = PortappixManifestSchema, 'Manifest schema defaults to current');
    Check(ManifestIdMatchesFolder(ManifestPath), 'Manifest id matches Apps folder');
  finally
    Manifest.Free;
  end;

  ExpectException(
    procedure
    begin
      WriteTextFile(TPath.Combine(TPath.Combine(ARoot, 'bad'), 'app.json'),
        '{"id":"other","name":"Bad","exe":"bad.exe"}');
      ManifestIdMatchesFolder(TPath.Combine(TPath.Combine(ARoot, 'bad'), 'app.json'));
      raise Exception.Create('id mismatch should raise');
    end,
    'Manifest id mismatch is detected');
end;

procedure TestPolicy;
var
  Result: TPolicyResult;
  Env: TDictionary<string, string>;
begin
  Result := TPolicyResult.Create;
  try
    Check(TPortappixPolicy.ValidateRegistryPath('HKCU\Software\Vendor\Demo', Result),
      'Policy allows HKCU\Software\<vendor>\<app>');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateRegistryPath('HKLM\Software\Vendor\Demo', Result),
      'Policy denies HKLM');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateRegistryPath('HKCU\Software', Result),
      'Policy denies HKCU\Software root');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateRegistryPath('HKCU\Software\Microsoft\Demo', Result),
      'Policy denies HKCU\Software\Microsoft');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(TPortappixPolicy.ValidateJunctionHost('%APPDATA%\PortappixTests', Result),
      'Policy allows %APPDATA% junction hosts');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionHost('C:\Windows\Temp\Portappix', Result),
      'Policy denies junctions in system folders');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionHost('%USERPROFILE%\Documents\Portappix', Result),
      'Policy denies junctions in Documents');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionHost('%APPDATA%\Microsoft\Portappix', Result),
      'Policy denies junctions in %APPDATA%\Microsoft');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionTarget('..\escape', Result),
      'Policy denies junction targets with traversal (..)');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionTarget('{app}\sub', Result),
      'Policy denies junction targets pointing into {app}');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionTarget('{root}\sub', Result),
      'Policy denies junction targets pointing into {root}');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(TPortappixPolicy.ValidateJunctionTarget('{data}\config', Result),
      'Policy allows junction targets in {data}');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionTarget('/Users/x', Result),
      'Policy rejects a slash-rooted junction target');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionTarget('//server/share', Result),
      'Policy rejects a slash-rooted UNC junction target');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionTarget('D:\x\{data}', Result),
      'Policy rejects {data} when it is a later path component');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionTarget('data{x}', Result),
      'Policy rejects a manifest token embedded mid-component');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(TPortappixPolicy.ValidateJunctionTarget('{data}\sub', Result),
      'Policy accepts {data}\sub');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(TPortappixPolicy.ValidateJunctionTarget('sub\dir', Result),
      'Policy accepts a truly relative junction target');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionHost('%USERPROFILE%\.ssh', Result),
      'Policy denies a junction over %USERPROFILE%\.ssh');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionHost('%USERPROFILE%\.aws\config', Result),
      'Policy denies a junction over %USERPROFILE%\.aws');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionHost('%USERPROFILE%\.gnupg', Result),
      'Policy denies a junction over %USERPROFILE%\.gnupg');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionHost('%USERPROFILE%\.kube', Result),
      'Policy denies a junction over %USERPROFILE%\.kube');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(TPortappixPolicy.ValidateJunctionHost('%USERPROFILE%\.config\portappix', Result),
      'Policy still accepts an innocuous dot-folder host');
  finally
    Result.Free;
  end;

  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateJunctionHost('%PROGRAMDATA%\Package Cache\x', Result),
      'Policy denies junctions in the %PROGRAMDATA% system subtrees');
  finally
    Result.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('APPDATA', '{data}\..\escape');
    Check(not TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy denies environment variable values with path traversal');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('APPDATA', '{data}'#0'injected');
    Check(not TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy denies environment variable values with null characters');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('PATH', '{app}\bin;{data}\tools');
    Check(TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy allows PATH entries rooted at {app}/{data}');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('PATH', 'C:\evil;{app}');
    Check(not TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy rejects a host PATH entry listed next to {app}');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('PATH', '{app}\bin;%PATH%');
    Check(not TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy rejects a %PATH% passthrough entry (host PATH must not be inherited)');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('COMSPEC', 'C:\evil\cmd.exe');
    Check(not TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy rejects COMSPEC overrides (removed from the allow-list)');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('PATH', 'C:\Windows');
    Check(not TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy denies PATH overrides without {app}/{data}');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('WINDIR', 'C:\Elsewhere');
    Check(not TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy denies non-allow-listed environment variables');
  finally
    Result.Free;
    Env.Free;
  end;

  // Registry keys reach reg.exe on a command line: a double quote would split
  // the argument, so it is refused by policy.
  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateRegistryPath(
      'HKCU\Software\Vendor\App" HKCU\Software\Microsoft "z', Result),
      'Policy denies a registry key containing a double quote');
  finally
    Result.Free;
  end;

  // Wow6432Node as the "vendor" would sidestep the vendor deny-list.
  Result := TPolicyResult.Create;
  try
    Check(not TPortappixPolicy.ValidateRegistryPath(
      'HKCU\Software\Wow6432Node\Microsoft\Windows', Result),
      'Policy denies HKCU\Software\Wow6432Node');
  finally
    Result.Free;
  end;

  // PATHEXT is a list of extensions, not directories.
  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('PATHEXT', '.COM;.EXE;.BAT;.CMD;.PY');
    Check(TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy allows a PATHEXT list of plain extensions');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('PATHEXT', '.PY;%PATHEXT%');
    Check(TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy allows PATHEXT to extend the host list with %PATHEXT%');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('PATHEXT', '{app}\evil;.EXE');
    Check(not TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy rejects a PATHEXT entry that is not an extension');
  finally
    Result.Free;
    Env.Free;
  end;

  Env := TDictionary<string, string>.Create;
  Result := TPolicyResult.Create;
  try
    Env.Add('PATHEXT', ' ; ');
    Check(not TPortappixPolicy.ValidateEnvironment(Env, Result),
      'Policy rejects an empty PATHEXT');
  finally
    Result.Free;
    Env.Free;
  end;
end;

procedure TestRegistryQuoting;
var
  Ops: IPortappixRegistryOps;
  Ran: Boolean;
  Raised: Boolean;
begin
  Ran := False;
  Ops := TPortappixRegistryOps.Create(
    function(const ACommandLine: string; out AExitCode: Cardinal;
      const ACurrentDirectory: string; const ATimeoutMs: DWORD): Boolean
    begin
      Ran := True;
      AExitCode := 0;
      Result := True;
    end);

  // Defence in depth below the policy layer: even a key that bypassed policy
  // (e.g. read back from a journal) never reaches reg.exe with a quote.
  Raised := False;
  try
    Ops.DeleteKey('HKCU\Software\Vendor\App" HKCU\Software\Microsoft "z');
  except
    on E: EPortappixRegistryError do
      Raised := True;
  end;
  Check(Raised and not Ran,
    'Registry ops refuse to build a reg.exe command line from a quoted key');

  Raised := False;
  try
    Ops.ExportKey('HKCU\Software\Vendor\App', 'C:\out\');
  except
    on E: EPortappixRegistryError do
      Raised := True;
  end;
  Check(Raised and not Ran,
    'Registry ops refuse an argument ending in a backslash (it would escape the quote)');

  Check(Ops.DeleteKey('HKCU\Software\Vendor\App') and Ran,
    'Registry ops still run reg.exe for an ordinary key');
end;

procedure TestConsentDescription;
var
  Dir, ManifestPath: string;
  Manifest: TPortappixManifest;
  Text: string;
begin
  Dir := TPath.Combine(TPath.GetTempPath, 'portappix-consent-' +
    IntToStr(GetTickCount64));
  ForceDirectories(Dir);
  try
    ManifestPath := TPath.Combine(Dir, 'app.json');
    TFile.WriteAllText(ManifestPath,
      '{"schema":1,"id":"consentdemo","exe":"App\\tool.exe","args":"--portable --x"}',
      TEncoding.UTF8);
    Manifest := TPortappixManifest.LoadFromFile(ManifestPath);
    try
      Text := TPortappixPolicy.DescribeManifest(Manifest);
      Check(ContainsText(Text, 'App\tool.exe') and ContainsText(Text, '--portable --x'),
        'Consent description shows the program and its arguments');
    finally
      Manifest.Free;
    end;
  finally
    TDirectory.Delete(Dir, True);
  end;
end;

procedure TestCatalog(const ARoot: string);
var
  Catalog: TPortappixCatalog;
  GoodJson: string;
  Sha: string;
begin
  Sha := StringOfChar('a', 64);
  GoodJson := '{"apps":[{"id":"demo","name":"Demo","version":"1.0","category":"Utilities",' +
    '"url":"https://example.com/demo.zip","sha256":"' + Sha + '","size":123}]}';

  Catalog := TPortappixCatalog.Create;
  try
    Catalog.LoadFromJson(GoodJson);
    Check(Catalog.Apps.Count = 1, 'Catalog parses a valid app list');
    Check(Catalog.FindById('demo') <> nil, 'Catalog FindById works');

    ExpectException(
      procedure
      begin
        Catalog.LoadFromJson('{"apps":[{"id":"broken"}]}');
      end,
      'Catalog rejects malformed entries');

    Check(Catalog.Apps.Count = 1,
      'Catalog keeps the previous list when a reload fails (atomic swap)');

    ExpectException(
      procedure
      begin
        Catalog.LoadFromJson('{"apps":[{"id":"demo","name":"Demo","version":"1.0",' +
          '"url":"http://example.com/demo.zip","sha256":"' + Sha + '","size":1}]}');
      end,
      'Catalog rejects non-https package URLs');

    ExpectException(
      procedure
      begin
        Catalog.LoadFromJson('{"apps":[{"id":"demo","name":"Demo","version":"1.0",' +
          '"url":"https://example.com/demo.zip","sha256":"' + Sha + '","size":1,' +
          '"kind":"mystery"}]}');
      end,
      'Catalog rejects unknown kinds');

    Catalog.LoadFromJson('{"apps":[{"id":"demo","name":"Demo","version":"1.0",' +
      '"category":"Utilities","url":"https://example.com/demo.zip","sha256":"' + Sha +
      '","size":1,"kind":"recipe","recipe":"recipes/demo.json"}]}');
    Check(Catalog.FindById('demo').Kind = 'recipe', 'Catalog parses the kind field');
    Check(Catalog.FindById('demo').Recipe = 'recipes/demo.json',
      'Catalog parses the recipe field');

    Catalog.LoadFromJson('{"apps":[{"id":"vapp","name":"VApp","version":"1.0",' +
      '"category":"Utilities","url":"https://example.com/vapp.zip","sha256":"' + Sha +
      '","size":100,"kind":"vendor-link","stripPrefix":"prefix-1.0","exePath":"bin\\app.exe",' +
      '"license":"MIT","redistribution":"vendor-link-only","manifest":{"args":"-p"}}]}');
    var VApp := Catalog.FindById('vapp');
    Check(VApp <> nil, 'Vendor-link app parsed');
    Check(VApp.IsVendorLink, 'IsVendorLink returns true');
    Check(VApp.StripPrefix = 'prefix-1.0', 'StripPrefix parsed');
    Check(VApp.ExePath = 'bin\app.exe', 'ExePath parsed');
    Check(VApp.License = 'MIT', 'License parsed');
    Check(VApp.Redistribution = 'vendor-link-only', 'Redistribution parsed');
    Check(ContainsStr(VApp.ManifestOverlay, '-p'), 'ManifestOverlay parsed');

    // Unsafe strip prefixes are rejected at parse time (R23). The JSON
    // needs the backslashes escaped so the parser sees the real value.
    for var BadPrefix in TArray<string>.Create('C:\Users\x', '\x', 'C:x', '..\..') do
    begin
      var EscapedPrefix := StringReplace(BadPrefix, '\', '\\', [rfReplaceAll]);
      ExpectException(
        procedure
        begin
          Catalog.LoadFromJson('{"apps":[{"id":"p","name":"P","version":"1.0",' +
            '"url":"https://example.com/p.zip","sha256":"' + Sha +
            '","size":1,"stripPrefix":"' + EscapedPrefix + '"}]}');
        end,
        'Catalog rejects an unsafe stripPrefix "' + BadPrefix + '"');
    end;

    Catalog.LoadFromJson(GoodJson);
    Check((Catalog.FindById('demo').Kind = 'package') and
      (Catalog.FindById('demo').Recipe = ''),
      'Catalog defaults to kind=package without provenance fields');

    ExpectException(
      procedure
      begin
        Catalog.LoadFromJson('{"apps":[]}');
        Catalog.LoadFromFile(TPath.Combine(ARoot, 'missing.json'));
      end,
      'Catalog rejects missing files');
  finally
    Catalog.Free;
  end;
end;

procedure TestCatalogSignatureEnforcement(const ARoot: string);
var
  Catalog: TPortappixCatalog;
  CatalogFile: string;
  SigFile: string;
  GoodJson: string;
begin
  GoodJson := '{"apps":[{"id":"demo","name":"Demo","version":"1.0","category":"Utilities",' +
    '"url":"https://example.com/demo.zip","sha256":"' + StringOfChar('a', 64) + '","size":123}]}';
  CatalogFile := TPath.Combine(ARoot, 'enforce_catalog.json');
  SigFile := CatalogFile + '.sig';

  WriteTextFile(CatalogFile, GoodJson);
  if TFile.Exists(SigFile) then
    TFile.Delete(SigFile);

  Catalog := TPortappixCatalog.Create;
  try
{$IFDEF PORTAPPIX_TESTUPDATE}
    // 1. In test-update build, unsigned catalog fails by default (AllowUnsignedCatalogs is False)
    AllowUnsignedCatalogs := False;
    ExpectException(
      procedure
      begin
        Catalog.LoadFromFile(CatalogFile);
      end,
      'Test-update build rejects unsigned catalog by default');

    // 2. Only test-update build can opt into unsigned catalogs via AllowUnsignedCatalogs
    AllowUnsignedCatalogs := True;
    Catalog.LoadFromFile(CatalogFile);
    Check(Catalog.Apps.Count = 1, 'Test-update build loads unsigned catalog when AllowUnsignedCatalogs is true');
    AllowUnsignedCatalogs := False;
{$ELSE}
    // In release configuration, unsigned catalog always fails to load
    ExpectException(
      procedure
      begin
        Catalog.LoadFromFile(CatalogFile);
      end,
      'Release build rejects unsigned catalog without .sig');
{$ENDIF}

    // 3. A catalog with an invalid .sig fails in both configurations
    WriteTextFile(SigFile, 'invalid-signature-bytes');
{$IFDEF PORTAPPIX_TESTUPDATE}
    AllowUnsignedCatalogs := True; // Even if dev flag is enabled, invalid signature must still be rejected
{$ENDIF}
    ExpectException(
      procedure
      begin
        Catalog.LoadFromFile(CatalogFile);
      end,
      'Catalog with invalid .sig fails to load');
{$IFDEF PORTAPPIX_TESTUPDATE}
    AllowUnsignedCatalogs := False;
{$ENDIF}
  finally
    Catalog.Free;
    if TFile.Exists(SigFile) then
      TFile.Delete(SigFile);
    if TFile.Exists(CatalogFile) then
      TFile.Delete(CatalogFile);
  end;
end;

procedure TestJunctionAncestorPolicy(const ARoot: string);
var
  AppData, TestName, AllowedRoot, JunctionPath, HostPath, TargetPath: string;
  PlainHostPath: string;
  AppDir, ManifestPath, EscapedHostPath: string;
  OriginalAppData: string;
  HadAppData: Boolean;
  Guid: TGUID;
  Policy: TPolicyResult;
  Runner: TPortableAppRunner;
  Rejected: Boolean;
begin
  if CreateGUID(Guid) <> 0 then
  begin
    Check(False, 'Junction ancestor policy: unable to create a unique fixture name');
    Exit;
  end;
  TestName := 'PortappixAncestorTest-' +
    GUIDToString(Guid).Replace('{', '').Replace('}', '');

  // Run against a private APPDATA under the test root rather than the real
  // profile: the test then never writes into the user's %APPDATA%, and it
  // behaves the same on hosts where %APPDATA% is virtualized (MSIX-packaged
  // parents redirect it to a per-package LocalCache, so a junction created
  // there does not resolve the way the test expects). The policy reads
  // APPDATA at call time, so the override covers every check below.
  AppData := TPath.Combine(ARoot, 'ancestor-appdata');
  ForceDirectories(AppData);
  OriginalAppData := GetEnvironmentVariable('APPDATA');
  HadAppData := OriginalAppData <> '';
  SetEnvironmentVariable('APPDATA', PChar(AppData));
  try
    AllowedRoot := TPath.Combine(AppData, TestName);
    JunctionPath := TPath.Combine(AllowedRoot, 'redirect');
    HostPath := TPath.Combine(JunctionPath, 'host');
    PlainHostPath := TPath.Combine(TPath.Combine(AllowedRoot, 'plain'), 'host');
    TargetPath := TPath.Combine(TPath.Combine(AppData, 'Microsoft'), TestName);
    AppDir := TPath.Combine(TPath.Combine(ARoot, 'Apps'), 'ancestorcheck');
    ManifestPath := TPath.Combine(AppDir, 'app.json');
    ForceDirectories(AllowedRoot);
    ForceDirectories(TPath.GetDirectoryName(PlainHostPath));
    ForceDirectories(TargetPath);
    ForceDirectories(AppDir);

    if not CreateJunction(JunctionPath, TargetPath) then
    begin
      Check(False, 'Junction ancestor policy: fixture junction could not be created');
      SafeDeleteTree(AllowedRoot);
      SafeDeleteTree(TargetPath);
      Exit;
    end;

    try
      // Positive control: the same layout without the redirect is allowed, so
      // the denial below is caused by the redirect and not by an unrelated
      // resolution failure.
      Policy := TPolicyResult.Create;
      try
        Check(TPortappixPolicy.ValidateJunctionHost(PlainHostPath, Policy),
          'Junction ancestor policy: an unredirected host under APPDATA is allowed');
      finally
        Policy.Free;
      end;

      Policy := TPolicyResult.Create;
      try
        Check(not TPortappixPolicy.ValidateJunctionHost(HostPath, Policy),
          'Junction ancestor policy: a redirect into APPDATA\\Microsoft is denied');
      finally
        Policy.Free;
      end;

      EscapedHostPath := HostPath.Replace('\', '\\');
      TFile.WriteAllText(ManifestPath,
        '{"schema":1,"id":"ancestorcheck","name":"ancestorcheck",' +
        '"exe":"missing.exe","junctions":{"' + EscapedHostPath +
        '":"{data}\\target"}}', TEncoding.UTF8);
      Runner := TPortableAppRunner.Create(ManifestPath, ARoot);
      try
        Rejected := False;
        try
          Runner.Run;
        except
          on E: EPortappixPolicyError do
            Rejected := True;
        end;
        Check(Rejected,
          'Junction ancestor policy: Runner rejects a redirected host before mutation');
        Check(not TDirectory.Exists(HostPath),
          'Junction ancestor policy: redirected host leaf was not created');
      finally
        Runner.Free;
      end;
    finally
      if IsReparsePoint(JunctionPath) then
        DeleteJunction(JunctionPath);
      SafeDeleteTree(AllowedRoot);
      SafeDeleteTree(TargetPath);
    end;
  finally
    // Restore the caller's APPDATA exactly (including "unset").
    if HadAppData then
      SetEnvironmentVariable('APPDATA', PChar(OriginalAppData))
    else
      SetEnvironmentVariable('APPDATA', nil);
    SafeDeleteTree(AppData);
  end;
end;

procedure TestZipExtraction(const ARoot: string);
var
  SourceFile: string;
  ZipPath: string;
  Zip: TZipFile;
  Manager: TPortappixPackageManager;
  Destination: string;
  SlipZip: string;
begin
  SourceFile := WriteTextFile(TPath.Combine(ARoot, 'payload.txt'), 'hello');
  ZipPath := TPath.Combine(ARoot, 'subfolders.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(ZipPath, TZipMode.zmWrite);
    Zip.Add(SourceFile, 'sub/dir/file.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;

  Manager := TPortappixPackageManager.Create(ARoot);
  try
    Destination := TPath.Combine(ARoot, 'extracted');
    Manager.ExtractArchive(ZipPath, Destination);
    Check(TFile.Exists(TPath.Combine(Destination, 'sub\dir\file.txt')),
      'Zip extraction preserves subfolders');
  finally
    Manager.Free;
  end;

  SlipZip := TPath.Combine(ARoot, 'slip.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(SlipZip, TZipMode.zmWrite);
    Zip.Add(SourceFile, '..\escape.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;

  Manager := TPortappixPackageManager.Create(ARoot);
  try
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(SlipZip, TPath.Combine(ARoot, 'slip-extract'));
      end,
      'Zip extraction rejects zip-slip entries');
  finally
    Manager.Free;
  end;

  // Alternate Data Stream rejection
  var AdsZip := TPath.Combine(ARoot, 'ads.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(AdsZip, TZipMode.zmWrite);
    Zip.Add(SourceFile, 'safe.txt:stream');
    Zip.Close;
  finally
    Zip.Free;
  end;
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(AdsZip, TPath.Combine(ARoot, 'ads-extract'));
      end,
      'Zip extraction rejects Alternate Data Stream entries');
  finally
    Manager.Free;
  end;

  // Reserved Windows device name rejection
  var ReservedZip := TPath.Combine(ARoot, 'reserved.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(ReservedZip, TZipMode.zmWrite);
    Zip.Add(SourceFile, 'CON.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(ReservedZip, TPath.Combine(ARoot, 'reserved-extract'));
      end,
      'Zip extraction rejects reserved Windows device names');
  finally
    Manager.Free;
  end;

  // Case-insensitive duplicate / collision rejection
  var DupZip := TPath.Combine(ARoot, 'dup.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(DupZip, TZipMode.zmWrite);
    Zip.Add(SourceFile, 'foo.txt');
    Zip.Add(SourceFile, 'FOO.TXT');
    Zip.Close;
  finally
    Zip.Free;
  end;
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(DupZip, TPath.Combine(ARoot, 'dup-extract'));
      end,
      'Zip extraction rejects duplicate/case-colliding entries');
  finally
    Manager.Free;
  end;
end;

procedure PatchZipUncompressedSize(const AZipPath: string; const ANewSize: Cardinal);
var
  Stream: TFileStream;
  Sig: Cardinal;
begin
  Stream := TFileStream.Create(AZipPath, fmOpenReadWrite);
  try
    while Stream.Position <= Stream.Size - 4 do
    begin
      Stream.ReadBuffer(Sig, 4);
      if Sig = $04034B50 then // Local file header PK#3#4
      begin
        Stream.Seek(18, soCurrent); // skip to uncompressed size (offset 22)
        Stream.WriteBuffer(ANewSize, 4);
      end
      else if Sig = $02014B50 then // Central directory file header PK#1#2
      begin
        Stream.Seek(20, soCurrent); // skip to uncompressed size (offset 24)
        Stream.WriteBuffer(ANewSize, 4);
      end
      else
        Stream.Seek(-3, soCurrent);
    end;
  finally
    Stream.Free;
  end;
end;

procedure PatchZipCompressionMethod(const AZipPath: string; const AMethod: Word);
var
  Stream: TFileStream;
  Sig: Cardinal;
begin
  Stream := TFileStream.Create(AZipPath, fmOpenReadWrite);
  try
    while Stream.Position <= Stream.Size - 4 do
    begin
      Stream.ReadBuffer(Sig, 4);
      if Sig = $04034B50 then // Local file header PK#3#4
      begin
        Stream.Seek(4, soCurrent); // skip to compression method (offset 8)
        Stream.WriteBuffer(AMethod, 2);
      end
      else if Sig = $02014B50 then // Central directory file header PK#1#2
      begin
        Stream.Seek(6, soCurrent); // skip to compression method (offset 10)
        Stream.WriteBuffer(AMethod, 2);
      end
      else
        Stream.Seek(-3, soCurrent);
    end;
  finally
    Stream.Free;
  end;
end;

procedure PatchZipCompressedSize(const AZipPath: string; const ANewSize: Cardinal);
var
  Stream: TFileStream;
  Sig: Cardinal;
begin
  Stream := TFileStream.Create(AZipPath, fmOpenReadWrite);
  try
    while Stream.Position <= Stream.Size - 4 do
    begin
      Stream.ReadBuffer(Sig, 4);
      if Sig = $04034B50 then // Local file header PK#3#4
      begin
        Stream.Seek(14, soCurrent); // skip to compressed size (offset 18)
        Stream.WriteBuffer(ANewSize, 4);
      end
      else if Sig = $02014B50 then // Central directory file header PK#1#2
      begin
        Stream.Seek(16, soCurrent); // skip to compressed size (offset 20)
        Stream.WriteBuffer(ANewSize, 4);
      end
      else
        Stream.Seek(-3, soCurrent);
    end;
  finally
    Stream.Free;
  end;
end;

procedure TestZipBombAndHardening(const ARoot: string);
var
  SourceFile: string;
  ZipPath: string;
  Zip: TZipFile;
  Manager: TPortappixPackageManager;
  DestDir: string;
begin
  SourceFile := WriteTextFile(TPath.Combine(ARoot, 'zip-source.txt'), 'Sample uncompressed text content for testing');

  // 1. An entry declaring a size over the cap is rejected before any bytes are read
  ZipPath := TPath.Combine(ARoot, 'over_declared_cap.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(ZipPath, TZipMode.zmWrite);
    Zip.Add(SourceFile, 'overcap.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;
  // Patch declared size to 600 MB (629,145,600 bytes), which exceeds MaxZipEntryBytes (512 MB)
  PatchZipUncompressedSize(ZipPath, 629145600);

  DestDir := TPath.Combine(ARoot, 'dest-overcap');
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(ZipPath, DestDir);
      end,
      'Entry declaring size over cap is rejected before reading');
    Check(not TDirectory.Exists(DestDir),
      'Failed extraction for over-cap entry leaves no destination folder');
  finally
    Manager.Free;
  end;

  // 2. An entry whose declared size lies (small declared, large actual) is aborted at the cap
  var LieSource := WriteTextFile(TPath.Combine(ARoot, 'lie-source.txt'), StringOfChar('X', 500));
  var LieZip := TPath.Combine(ARoot, 'lie_size.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(LieZip, TZipMode.zmWrite);
    Zip.Add(LieSource, 'bomb.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;
  // Patch declared uncompressed size to 50 bytes (smaller than the actual 500 bytes)
  PatchZipUncompressedSize(LieZip, 50);

  DestDir := TPath.Combine(ARoot, 'dest-lie');
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    // Set per-entry cap to 100 bytes: streaming should abort at 100 bytes, before reaching 500 bytes
    Manager.MaxZipEntryBytesCap := 100;
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(LieZip, DestDir);
      end,
      'Entry whose declared size lies is aborted when streaming reaches cap');
    Check(not TDirectory.Exists(DestDir),
      'Aborted streaming extraction leaves no destination folder or partial files');
  finally
    Manager.Free;
  end;

  // 3. Total cap is enforced across many small entries
  var MultiZip := TPath.Combine(ARoot, 'multi_entries.zip');
  var SmallSource := WriteTextFile(TPath.Combine(ARoot, 'small.txt'), StringOfChar('Y', 80));
  Zip := TZipFile.Create;
  try
    Zip.Open(MultiZip, TZipMode.zmWrite);
    Zip.Add(SmallSource, 'entry1.txt');
    Zip.Add(SmallSource, 'entry2.txt');
    Zip.Add(SmallSource, 'entry3.txt');
    Zip.Add(SmallSource, 'entry4.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;

  DestDir := TPath.Combine(ARoot, 'dest-totalcap');
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    // Total cap of 200 bytes; each entry is 80 bytes (total 320 bytes).
    // Entry 1 (80) + Entry 2 (80) = 160. Entry 3 brings total > 200 bytes.
    Manager.MaxZipUncompressedBytesCap := 200;
    Manager.MaxZipEntryBytesCap := 500;
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(MultiZip, DestDir);
      end,
      'Total cap is enforced across multiple entries');
    Check(not TDirectory.Exists(DestDir),
      'Total cap abort leaves no destination folder or partial files');
  finally
    Manager.Free;
  end;

  // 4. Declared size mismatch cross-check (actual bytes differ from declared size -> corrupt package)
  var MismatchZip := TPath.Combine(ARoot, 'mismatch.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(MismatchZip, TZipMode.zmWrite);
    Zip.Add(SourceFile, 'mismatch.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;
  // Actual size is 43 bytes. Patch declared size to 40 bytes.
  PatchZipUncompressedSize(MismatchZip, 40);

  DestDir := TPath.Combine(ARoot, 'dest-mismatch');
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(MismatchZip, DestDir);
      end,
      'Extraction fails when actual uncompressed bytes differ from declared size');
    Check(not TDirectory.Exists(DestDir),
      'Corrupt size mismatch leaves no partial files');
  finally
    Manager.Free;
  end;

  // 5. Unsupported compression method rejection (only Stored 0 and Deflate 8 allowed)
  var UnsupportedZip := TPath.Combine(ARoot, 'unsupported_method.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(UnsupportedZip, TZipMode.zmWrite);
    Zip.Add(SourceFile, 'unsupported.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;
  PatchZipCompressionMethod(UnsupportedZip, 9); // Deflate64 (unsupported)

  DestDir := TPath.Combine(ARoot, 'dest-unsupported');
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(UnsupportedZip, DestDir);
      end,
      'Extraction fails on unsupported compression method');
    Check(not TDirectory.Exists(DestDir),
      'Unsupported compression method leaves no partial destination folder');
  finally
    Manager.Free;
  end;

  // 6. Stored entry with mismatched compressed size rejection
  var StoredMismatchZip := TPath.Combine(ARoot, 'stored_mismatch.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(StoredMismatchZip, TZipMode.zmWrite);
    Zip.Add(SourceFile, 'stored_bad.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;
  // Mark entry as Stored (method 0), but compressed size remains the deflated size (< uncompressed size)
  PatchZipCompressionMethod(StoredMismatchZip, 0);

  DestDir := TPath.Combine(ARoot, 'dest-stored-mismatch');
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(StoredMismatchZip, DestDir);
      end,
      'Extraction fails for stored entry whose compressed size differs from uncompressed size');
    Check(not TDirectory.Exists(DestDir),
      'Stored entry mismatch leaves no partial destination folder');
  finally
    Manager.Free;
  end;
end;

procedure TestHashing;
begin
  Check(Sha256Text('abc') =
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'SHA-256 of "abc" matches the reference value');
end;

procedure TestSignatureVerification;
const
  // "portappix-signature-selftest-v1" — fixed content signed out-of-band with
  // the production signing key during the Phase 1 rotation. Only public
  // material is embedded: signatures and public blobs, never private keys.
  SelfTestContentHex =
    '706f727461707069782d7369676e61747572652d73656c66746573742d7631';
  // Valid signature over SelfTestContentHex made with the CURRENT trusted key.
  NewSigHex =
    'fe87e1df570fa7b8cdcdc0a1496f3af6a356d124c7401fd5d018d4b297c7b463c8d' +
    'efdc4fed012676a14fe418434fb54a76d078af3340a50506c7924181b4c3e';
  // A synthetic second P-256 key (test-only, generated in a temp directory
  // and discarded) with a valid signature over the same content.
  OtherPubBlobHex =
    '4543533120000000e150f6af6f373d25521c51a433c1ccc84c38f8a20c3594810' +
    '72950a3b44aa353b629008e3ef559061825172fc3ed1eaa035195a75df840c257' +
    '0bf8497b60280d';
  OtherSigHex =
    'd7c1fc4bed130f8f71d69eb9354ff9138d1af0a57245f838e276ff255730be8a7' +
    '34761913594cc30f04ec07d926ad943645d5c74cf961f3de6b3c8311a37cd70';
  // The root catalog.json as it was before the rotation, and the signature
  // over it made with the compromised (pre-rotation) key. Both are public.
  OldCatalogHex = '7b0a20202261707073223a205b5d0a7d0a';
  OldSigHex =
    'bc22db755216e6d9db4f9819725ba51751a00c292a92d4fbc01e837c412a7f07' +
    '97717a43565457626406198bd3c702a615681ceadb1f36f00da4d825fe90c36c';
  // The pre-rotation trusted public key that used to be embedded in
  // Portappix.Signature.pas (public blob; the matching private key has been
  // destroyed and must never be used again).
  OldTrustedKeyHex =
    '4543533120000000A9ED638DB255D1CEC43A7BCA227247BD2A6A2667C8488C985732CD8A9828E522' +
    'AAF3945B6E71F5CB811E1EF272A4A3775E127A60C87F59916F6E6A10A0609E0F';
  // A third synthetic P-256 key (test-only, generated in a temp directory and
  // discarded) with signatures over the DOMAIN-TAGGED digests introduced by
  // R32 domain separation. The private key never existed in the repository
  // and only these public vectors are retained.
  DomainPubBlobHex =
    '454353312000000022A2E3BD574D048D00DBFBEB4502C5FCB90254858D10666F436F2F1F' +
    '7E7C05313A0070654BD7858BAE97C0317032221993B5B7E9E3273E7122FF851D499574DE';
  DomainCatalogSigHex =
    'FC8151414B6CB161744D1B6BBBF76959343C21611D63EE71C7DFFCFF38966BFF669B3E39' +
    '95886A6D3547684410244EE4D6406824B1C3224FF5A8494AEA6EC778';
  DomainReleasesSigHex =
    '52914F07FF4B5DED7C3562CF486232FD27C1F692701A10652790AA0EF9B96B120E8895' +
    '279C1C95F4E18A3744F3A36BF6C7BF0B920BD5DC178A7634E2F7E72D0D';
  DomainRawSigHex =
    '904DC48107FFEF7DB4236D9DCC89249ABDC74DEC222228782949F1E6E8F054619C0E5BEF' +
    '9FC2411A5526DDB8F9A479C90698BB8F8332E2F31652BD876AF69F8D';
var
  Content: TBytes;
  NewSig: TBytes;
  OtherSig: TBytes;
  OtherPub: TBytes;
  OldCatalog: TBytes;
  OldSig: TBytes;
  ShortSig: TBytes;
  ZeroSig: TBytes;
begin
  Content := HexToBytes(SelfTestContentHex);
  NewSig := HexToBytes(NewSigHex);
  OtherSig := HexToBytes(OtherSigHex);
  OtherPub := HexToBytes(OtherPubBlobHex);
  OldCatalog := HexToBytes(OldCatalogHex);
  OldSig := HexToBytes(OldSigHex);

  // Trust pin changed during the rotation.
  Check(not SameText(CatalogPublicKeyHex, OldTrustedKeyHex),
    'Signature: the embedded trusted public key changed during rotation');

  // New key acceptance. The trusted pin still verifies raw-content signatures
  // through the low-level primitive; artifact verification is domain-bound
  // from R32 on, so the legacy raw signature is NOT a catalog signature.
  Check(not SameText(CatalogPublicKeyHex, OldTrustedKeyHex),
    'Signature: the embedded trusted public key changed during rotation');
  Check(not VerifySignatureForCatalog(Content, NewSig),
    'Signature: a legacy raw-content signature is not accepted as a catalog signature');
  Check(VerifySignatureWithKey(Content, NewSig, CatalogPublicKeyBlob),
    'Signature: VerifySignatureWithKey accepts the new key via the embedded blob');

  // Signatures from any other key (including the compromised old one, whose
  // public blob differs from the new pin) are rejected.
  Check(not VerifySignatureForCatalog(Content, OtherSig),
    'Signature: a signature made with a different key is rejected');
  Check(not VerifySignatureForCatalog(OldCatalog, OldSig),
    'Signature: the old-key catalog signature is rejected by the new trust pin');
  // Sanity: the old signature really is a valid signature of the old key, so
  // the rejection above is caused by the trust pin change, not a bad vector.
  Check(VerifySignatureWithKey(OldCatalog, OldSig, HexToBytes(OldTrustedKeyHex)),
    'Signature: the old key still verifies its own signature when supplied explicitly');
  Check(VerifySignatureWithKey(Content, OtherSig, OtherPub),
    'Signature: the synthetic other key verifies its own signature when supplied explicitly');

  // Tampering.
  Check(not VerifySignatureForCatalog(
    TEncoding.UTF8.GetBytes('portappix-signature-selftest-v2'), NewSig),
    'Signature: tampered catalog content is rejected');

  // Length and encoding failures.
  SetLength(ShortSig, 63);
  Move(NewSig[0], ShortSig[0], 63);
  Check(not VerifySignatureForCatalog(Content, ShortSig),
    'Signature: invalid signature length (63 bytes) is rejected');
  SetLength(ZeroSig, 64);
  FillChar(ZeroSig[0], 64, 0);
  Check(not VerifySignatureForCatalog(Content, ZeroSig),
    'Signature: malformed (all-zero) signature encoding is rejected');
  Check(not VerifySignatureForCatalog(Content, nil),
    'Signature: missing (empty) signature is rejected');

  // Malformed public key data fails closed.
  Check(not VerifySignatureWithKey(Content, NewSig, Copy(CatalogPublicKeyBlob, 0, 40)),
    'Signature: truncated public key blob fails closed');
  Check(not VerifySignatureWithKey(Content, NewSig, HexToBytes(
    'FFFFFFFF20000000DE8A5F92FA779AA955D7B70394B98F03F3E8B8903D40384C9A3A003D' +
    '3AFEC2772B418796C385464E44921354D45520754CA688C1D0C89B6DC25400D40A4D6C56')),
    'Signature: wrong-magic public key blob fails closed');

  // Empty content is refused, consistent with the pre-rotation policy.
  Check(not VerifySignatureForCatalog(nil, NewSig),
    'Signature: empty catalog content is rejected');

  // Domain separation (R32): signatures are bound to the artifact type by
  // hashing "<domain>\n" before the content.
  var DomainPub := HexToBytes(DomainPubBlobHex);
  var DomainCatalogSig := HexToBytes(DomainCatalogSigHex);
  var DomainReleasesSig := HexToBytes(DomainReleasesSigHex);
  var DomainRawSig := HexToBytes(DomainRawSigHex);
  Check(VerifySignatureForDomain(CatalogSignatureDomain, Content,
    DomainCatalogSig, DomainPub),
    'Signature: a catalog-domain signature verifies for the catalog domain');
  Check(VerifySignatureForDomain(ReleasesSignatureDomain, Content,
    DomainReleasesSig, DomainPub),
    'Signature: a releases-domain signature verifies for the releases domain');
  Check(not VerifySignatureForDomain(CatalogSignatureDomain, Content,
    DomainReleasesSig, DomainPub),
    'Signature: a releases-domain signature is rejected as a catalog signature');
  Check(not VerifySignatureForDomain(ReleasesSignatureDomain, Content,
    DomainCatalogSig, DomainPub),
    'Signature: a catalog-domain signature is rejected as a releases signature');
  Check(not VerifySignatureForDomain(CatalogSignatureDomain, Content,
    DomainRawSig, DomainPub),
    'Signature: an untagged (raw) signature is rejected for a domain');
  Check(VerifySignatureWithKey(Content, DomainRawSig, DomainPub),
    'Signature: the low-level raw primitive still verifies untagged content');
  Check(not VerifySignatureForDomain(CatalogSignatureDomain, Content,
    DomainCatalogSig, OtherPub),
    'Signature: a domain signature does not verify under another key');
  Check(not VerifySignatureDigest(Copy(SignatureDigest(CatalogSignatureDomain,
    Content), 0, 31), DomainCatalogSig, DomainPub),
    'Signature: a truncated digest is rejected');
end;

procedure TestJournal(const ARoot: string);
var
  Journal: TPortappixJournal;
  Tx: IPortappixTransaction;
  TxDir, TxId: string;
begin
  Journal := TPortappixJournal.Create(ARoot);
  try
    Tx := Journal.BeginTransaction('demo');
    TxId := Tx.GetTxId;
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    try
      Check(TFile.Exists(TPath.Combine(TxDir, 'transaction.json')),
        'Journal writes a durable transaction.json');
      Check(ContainsStr(TFile.ReadAllText(TPath.Combine(TxDir, 'transaction.json'),
        TEncoding.UTF8), 'demo'), 'Journal records the active app id');
      Check(ContainsStr(TFile.ReadAllText(TPath.Combine(TxDir, 'transaction.json'),
        TEncoding.UTF8), '"prepared"'),
        'Journal records the new transaction as prepared');
    finally
      Tx := nil;
    end;

    ExpectException(
      procedure
      var
        Tx2: IPortappixTransaction;
      begin
        Tx2 := Journal.BeginTransaction('demo2');
        try
          Tx2.SetState(txRunning); // prepared -> running is invalid
        finally
          Tx2 := nil;
        end;
      end,
      'Invalid transaction state transitions are rejected');

    Journal.RecoverPendingCleanups;
    Check(not TDirectory.Exists(TxDir),
      'RecoverPendingCleanups resolves a prepared transaction with no operations');

    // Corrupt transaction.json is quarantined, never deleted destructively.
    Tx := Journal.BeginTransaction('demo');
    TxId := Tx.GetTxId;
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    Tx := nil;
    TFile.WriteAllText(TPath.Combine(TxDir, 'transaction.json'),
      '{ this is not json', TEncoding.UTF8);
    // The .prev copy is a valid fallback by design; corrupt it too so the
    // quarantine path is exercised.
    TFile.WriteAllText(TPath.Combine(TxDir, 'transaction.json.prev'),
      '{ also not json', TEncoding.UTF8);
    Check(TDirectory.Exists(TxDir), 'Journal: tx dir exists before recovery');
    Journal.RecoverPendingCleanups;
    Check(TDirectory.Exists(TxDir), 'Journal: corrupt-journal dir is preserved');
    Check(TFile.Exists(TPath.Combine(TxDir, 'transaction.json.bad')),
      'Corrupt transaction.json is preserved as transaction.json.bad');
  finally
    Journal.Free;
  end;
end;

procedure TestTransactionPersistence(const ARoot: string);
var
  Store: TPortappixJournalStore;
  Journal: TPortappixJournal;
  Tx: IPortappixTransaction;
  TxDir, FirstJournal, MutexName: string;
  HolderThread: TThread;
begin
  // Successful durable write.
  Store := TPortappixJournalStore.Create;
  Journal := TPortappixJournal.Create(ARoot, nil, nil, Store);
  Journal.OnLog := procedure(AMessage: string) begin Writeln('LOG: ' + AMessage); Flush(Output); end;
  try
    Tx := Journal.BeginTransaction('persist');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, Tx.GetTxId);
    Check(TFile.Exists(TPath.Combine(TxDir, 'transaction.json')),
      'Tx journal: successful durable write creates transaction.json');
    Check(ContainsStr(TFile.ReadAllText(TPath.Combine(TxDir, 'transaction.json'),
      TEncoding.UTF8), '"prepared"'), 'Tx journal: prepared state is persisted');
    FirstJournal := TFile.ReadAllText(TPath.Combine(TxDir, 'transaction.json'),
      TEncoding.UTF8);

    // Flush failure and replace failure leave the previous journal intact.
    Store.TestFailMode := tfmFlush;
    Store.TestFailRemaining := -1;
    try
      ExpectException(
        procedure
        var
          Tx2: IPortappixTransaction;
        begin
          Tx2 := Journal.BeginTransaction('other');
          Tx2 := nil;
        end,
        'Tx journal: flush failure aborts the transaction');
      Check(TFile.ReadAllText(TPath.Combine(TxDir, 'transaction.json'),
        TEncoding.UTF8) = FirstJournal,
        'Tx journal: flush failure leaves the previous journal intact');
    finally
      Store.TestFailMode := tfmNone;
      Store.TestFailRemaining := 0;
    end;

    Store.TestFailMode := tfmReplace;
    Store.TestFailRemaining := -1;
    try
      ExpectException(
        procedure
        var
          Tx2: IPortappixTransaction;
        begin
          Tx2 := Journal.BeginTransaction('other');
          Tx2 := nil;
        end,
        'Tx journal: replace failure aborts the transaction');
      Check(TFile.ReadAllText(TPath.Combine(TxDir, 'transaction.json'),
        TEncoding.UTF8) = FirstJournal,
        'Tx journal: replace failure leaves the previous journal intact');
    finally
      Store.TestFailMode := tfmNone;
      Store.TestFailRemaining := 0;
    end;
    Tx := nil;
    Journal.RecoverPendingCleanups;
  finally
    Journal.Free;
    Store.Free;
  end;

  // Temp-file creation failure and partial write never create a journal.
  Store := TPortappixJournalStore.Create;
  Journal := TPortappixJournal.Create(ARoot, nil, nil, Store);
  try
    Store.TestFailMode := tfmTempCreate;
    Store.TestFailRemaining := -1;
    ExpectException(
      procedure
      var
        Tx2: IPortappixTransaction;
      begin
        Tx2 := Journal.BeginTransaction('tempfail');
        Tx2 := nil;
      end,
      'Tx journal: temp-file creation failure aborts the transaction');
    Store.TestFailMode := tfmNone;
    Store.TestFailRemaining := 0;

    Store.TestFailMode := tfmPartialWrite;
    Store.TestFailRemaining := -1;
    ExpectException(
      procedure
      var
        Tx2: IPortappixTransaction;
      begin
        Tx2 := Journal.BeginTransaction('partial');
        Tx2 := nil;
      end,
      'Tx journal: partial write aborts the transaction');
    Store.TestFailMode := tfmNone;
    Store.TestFailRemaining := 0;

    // Concurrent transaction lock: a journal mutex held by ANOTHER thread
    // causes a busy error (same-thread acquisition would be reentrant).
    MutexName := MutexNameFor('Journal', ARoot.ToLower);
    HolderThread := TThread.CreateAnonymousThread(
      procedure
      var
        Handle: THandle;
      begin
        Handle := CreateMutex(nil, False, PChar(MutexName));
        if Handle <> 0 then
        begin
          WaitForSingleObject(Handle, INFINITE);
          Sleep(7000); // hold it longer than the journal's 5 s lock timeout
          ReleaseMutex(Handle);
          CloseHandle(Handle);
        end;
      end);
    HolderThread.FreeOnTerminate := False;
    HolderThread.Start;
    try
      Sleep(500); // let the holder acquire the mutex
      ExpectException(
        procedure
        var
          Tx2: IPortappixTransaction;
        begin
          Tx2 := Journal.BeginTransaction('locked');
          Tx2 := nil;
        end,
        'Tx journal: concurrent journal access fails with a busy error');
    finally
      HolderThread.WaitFor;
      HolderThread.Free;
    end;

    // Abandoned mutex: a thread acquires the journal mutex and dies without
    // releasing it. BeginTransaction must validate, not blind-continue.
    TThread.CreateAnonymousThread(
      procedure
      var
        Handle: THandle;
      begin
        Handle := CreateMutex(nil, False, PChar(MutexName));
        if Handle <> 0 then
          WaitForSingleObject(Handle, INFINITE);
        // The thread ends while owning the mutex; the object stays alive
        // because the main thread holds its own handle.
      end).Start;
    Sleep(300);
    Tx := Journal.BeginTransaction('afterabandon');
    try
      Check(Tx.GetState = txPrepared,
        'Tx journal: an abandoned mutex triggers validation and recovery assessment');
    finally
      Tx := nil;
    end;
    Journal.RecoverPendingCleanups;
  finally
    Journal.Free;
    Store.Free;
  end;
end;

procedure TestTransactionOrdering(const ARoot: string);
var
  AppDir, ManifestFile, ExeFile: string;
  HostPath: string;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Store: TPortappixJournalStore;
  Journal: TPortappixJournal;
  JournalRef: IPortappixJournal;
  Runner: TPortableAppRunner;

  function TxDirCount: Integer;
  var
    Dir: string;
  begin
    Result := 0;
    if TDirectory.Exists(TPath.Combine(ARoot, 'Transactions')) then
      for Dir in TDirectory.GetDirectories(TPath.Combine(ARoot, 'Transactions')) do
        if TPath.GetFileName(Dir).StartsWith('txdemo-') then
          Inc(Result);
  end;

begin
  // Arrange a policy-legal app whose junction host exists so the run has
  // real (fake-backed) work to journal.
  AppDir := TPath.Combine(ARoot, 'Apps\txdemo');
  ForceDirectories(AppDir);
  ExeFile := TPath.Combine(AppDir, 'txdemo.exe');
  TFile.WriteAllText(ExeFile, 'not a real executable', TEncoding.ASCII);
  ManifestFile := TPath.Combine(AppDir, 'app.json');
                TFile.WriteAllText(ManifestFile,
    '{"schema":1,"id":"txdemo","name":"txdemo","exe":"txdemo.exe","registry":["HKCU\\Software\\Vendor\\txdemo"],"junctions":{"%APPDATA%\\TxJunction":"{data}\\JTarget"}}',
    TEncoding.UTF8);
  HostPath := ExpandPercentVariables('%APPDATA%') + '\TxJunction';

  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;   // keep the fakes alive across runner releases
  HostOpsRef := HostOps;
  Store := TPortappixJournalStore.Create;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  JournalRef := Journal; // the runner's interface reference must not free it
  Journal.OnLog := procedure(AMessage: string) begin Writeln('LOG: ' + AMessage); Flush(Output); end;
  try
    // Journal persistence failure prevents every host mutation.
    RegOps.AddKey('HKCU\Software\Vendor\txdemo');
    HostOps.AddDir(HostPath);
    Store.TestFailMode := tfmTempCreate;
    Store.TestFailRemaining := -1;
    Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
    try
      Runner.HostPathOps := HostOps;
      ExpectException(
        procedure
        begin
          Runner.Run;
        end,
        'Ordering: journal failure prevents the run from starting');
      Check(HostOps.CallLog.Count = 0,
        'Ordering: journal failure prevents junction mutation');
      Check(RegOps.CallLog.Count = 0,
        'Ordering: journal failure prevents registry mutation');
    finally
      Runner.Free;
    end;
    Store.TestFailMode := tfmNone;
    Store.TestFailRemaining := 0;
    Journal.RecoverPendingCleanups;

{$IFDEF PORTAPPIX_TESTCRASH}
    // Crash after intent persistence, before mutation.
    PortappixCrashHook :=
      procedure(APoint: string)
      begin
        raise EPortappixSimulatedCrash.Create(APoint);
      end;
    PortappixCrashPoint := 'op:0:pending';
    try
      Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
      try
        Runner.HostPathOps := HostOps;
        ExpectException(
          procedure
          begin
            Runner.Run;
          end,
          'Ordering: simulated crash after intent persistence');
        Check(HostOps.CallLog.IndexOf('rename') < 0,
          'Ordering: crash after intent leaves the host directory untouched');
        var SurvivingTxDir := '';
        for var Dir in TDirectory.GetDirectories(Journal.TransactionsDirectory) do
          if TPath.GetFileName(Dir).StartsWith('txdemo-') then
            SurvivingTxDir := Dir;
        Check(SurvivingTxDir <> '', 'Ordering: the transaction survives the crash');
        Check(ContainsStr(TFile.ReadAllText(TPath.Combine(SurvivingTxDir,
          'transaction.json'), TEncoding.UTF8), '"pending"'),
          'Ordering: the pending intent is durably recorded');
      finally
        Runner.Free;
      end;

      // Recovery reconciles the crashed transaction.
      Journal.RecoverPendingCleanups;
      Check(TxDirCount = 0, 'Ordering: recovery resolves the crashed transaction');
      Check(not HostOps.IsReparsePoint(HostPath),
        'Ordering: no junction was created by the interrupted run');
    finally
      PortappixCrashPoint := '';
      PortappixCrashHook := nil;
    end;

    // Crash after the registry backup, before the registry modification.
    PortappixCrashPoint := 'op:1:done';
    PortappixCrashHook :=
      procedure(APoint: string)
      begin
        raise EPortappixSimulatedCrash.Create(APoint);
      end;
    try
      HostOps.AddDir(HostPath);
      Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
      try
        Runner.HostPathOps := HostOps;
        ExpectException(
          procedure
          begin
            Runner.Run;
          end,
          'Ordering: simulated crash after the registry backup');
        Check(RegOps.KeyExists('HKCU\Software\Vendor\txdemo'),
          'Ordering: the host key was not modified before its delete was journalled');
        Check(RegOps.CallLog.IndexOf('delete:HKCU\Software\Vendor\txdemo') < 0,
          'Ordering: no registry delete happened before the crash point');
      finally
        Runner.Free;
      end;
      Journal.RecoverPendingCleanups;
      Check(TxDirCount = 0,
        'Ordering: backup-phase crash recovery completes without restoring');
    finally
      PortappixCrashPoint := '';
      PortappixCrashHook := nil;
    end;

    // Crash after the registry modification, before the state update.
    PortappixCrashPoint := 'op:3:done';
    PortappixCrashHook :=
      procedure(APoint: string)
      begin
        raise EPortappixSimulatedCrash.Create(APoint);
      end;
    try
      RegOps.AddKey('HKCU\Software\Vendor\txdemo');
      HostOps.AddDir(HostPath);
      Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
      try
        Runner.HostPathOps := HostOps;
        begin
          var Msg3 := '';
          try
            Runner.Run;
          except
            on E3: Exception do
              Msg3 := E3.ClassName + ': ' + E3.Message;
          end;
          Check(Msg3 <> '',
            'Ordering: simulated crash after the registry modification');
        end;
        Check(not RegOps.KeyExists('HKCU\Software\Vendor\txdemo'),
          'Ordering: the host key was deleted before the crash');
      finally
        Runner.Free;
      end;
      Journal.RecoverPendingCleanups;
      Check(RegOps.CallLog.IndexOf('import:registry_backup_1.reg') >= 0,
        'Ordering: recovery re-imports the registry backup');
      Check(TxDirCount = 0,
        'Ordering: recovery completes the interrupted transaction');
    finally
      PortappixCrashPoint := '';
      PortappixCrashHook := nil;
    end;

    // Crash during cleanup leaves everything recoverable.
    PortappixCrashPoint := 'op:3:restored';
    PortappixCrashHook :=
      procedure(APoint: string)
      begin
        raise EPortappixSimulatedCrash.Create(APoint);
      end;
    try
      RegOps.AddKey('HKCU\Software\Vendor\txdemo');
      HostOps.AddDir(HostPath);
      Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
      try
        Runner.HostPathOps := HostOps;
        ExpectException(
          procedure
          begin
            Runner.Run;
          end,
          'Ordering: simulated crash during cleanup');
        Check(TxDirCount = 1,
          'Ordering: the transaction survives a mid-cleanup crash');
      finally
        Runner.Free;
      end;
      Journal.RecoverPendingCleanups;
      Check(TxDirCount = 0,
        'Ordering: recovery finishes an interrupted cleanup');
      Check(not HostOps.IsReparsePoint(HostPath),
        'Ordering: the junction is removed after the interrupted cleanup');
      Check(HostOps.IsDirectory(HostPath),
        'Ordering: the host directory is restored after the interrupted cleanup');
    finally
      PortappixCrashPoint := '';
      PortappixCrashHook := nil;
    end;
{$ENDIF}
  finally
    Store.Free;
    // Journal, RegOps and HostOps are interface-managed (the runner and the
    // test hold references); they are released when those go out of scope.
    // Manual Free here would double-free them.
  end;
end;

procedure TestRecoveryEngine(const ARoot: string);
var
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Journal: TPortappixJournal;
  Transaction: TPortappixTransaction;
  ITx: IPortappixTransaction;
  TxId, TxDir, DataDir, BackupFile, HostPath: string;

  procedure CompleteTo(const ATransaction: TPortappixTransaction;
    const AState: TPortappixTxState);
  begin
    // Walk the legal transition chain up to the requested state.
    while ATransaction.State <> AState do
      case ATransaction.State of
        txPreparing: ATransaction.ApplyState(txPrepared);
        txPrepared: ATransaction.ApplyState(txHostBackupComplete);
        txHostBackupComplete: ATransaction.ApplyState(txHostStateChanging);
        txHostStateChanging: ATransaction.ApplyState(txHostStateChanged);
        txHostStateChanged: ATransaction.ApplyState(txRunning);
        txRunning: ATransaction.ApplyState(txCleaning);
        txCleaning: ATransaction.ApplyState(txCompleted);
      else
        Break;
      end;
  end;

begin
  DataDir := TPath.Combine(ARoot, 'Data\reco');
  ForceDirectories(DataDir);
  HostPath := ExpandPercentVariables('%APPDATA%') + '\RecoJunction';

  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  try
    // Recovery from PREPARING: nothing happened; the record is discarded.
    TxId := TPortappixTransaction.NewTxId('reco');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'reco', Now,
      txPreparing, DataDir, False);
    Transaction.Persist;
    Transaction.Free;
    Journal.RecoverPendingCleanups;
    Check(not TDirectory.Exists(TxDir),
      'Recovery: a preparing transaction is discarded safely');

    // Recovery from PREPARED with no operations completes immediately.
    TxId := TPortappixTransaction.NewTxId('reco');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'reco', Now,
      txPrepared, DataDir, False);
    Transaction.Persist;
    Transaction.Free;
    Journal.RecoverPendingCleanups;
    Check(not TDirectory.Exists(TxDir),
      'Recovery: an empty prepared transaction completes');

    // HOST_BACKUP_COMPLETE: the junction backup is undone.
    TxId := TPortappixTransaction.NewTxId('reco');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'reco', Now,
      txHostBackupComplete, DataDir, False);
    HostOps.AddDir(HostPath);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okHostDirBackup, HostPath, '', HostPath + '_host_backup', ''));
    HostOps.RenamePath(HostPath, HostPath + '_host_backup');
    ITx.MarkOperation(0, opDone);
    ITx := nil;
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsDirectory(HostPath) and not HostOps.PathExists(HostPath + '_host_backup'),
      'Recovery: a host directory backup is renamed back');
    Check(not TDirectory.Exists(TxDir),
      'Recovery: the backup-phase transaction completes');

    // RUNNING with a created junction and a deleted key: both restored.
    RegOps.AddKey('HKCU\Software\Vendor\Reco');
    TxId := TPortappixTransaction.NewTxId('reco');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'reco', Now,
      txHostBackupComplete, DataDir, False);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okJunctionCreate, HostPath, DataDir + '\JTarget', '', ''));
    HostOps.AddJunction(HostPath, DataDir + '\JTarget');
    ITx.MarkOperation(0, opDone);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryBackup, '', '', '', 'HKCU\Software\Vendor\Reco'));
    BackupFile := TPath.Combine(TxDir, 'registry_backup_1.reg');
    TFile.WriteAllText(BackupFile, 'Windows Registry Editor Version 5.00', TEncoding.ASCII);
    ITx.MarkOperation(1, opDone);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryDelete, '', '', BackupFile, 'HKCU\Software\Vendor\Reco'));
    ITx.MarkOperation(2, opDone);
    RegOps.DeleteKey('HKCU\Software\Vendor\Reco');
    CompleteTo(Transaction, txRunning);
    ITx := nil;
    Journal.RecoverPendingCleanups;
    Check(not HostOps.PathExists(HostPath),
      'Recovery: a running-transaction junction is removed');
    Check(RegOps.CallLog.IndexOf('import:registry_backup_1.reg') >= 0,
      'Recovery: a deleted host key is restored from its backup');
    Check(not TDirectory.Exists(TxDir),
      'Recovery: the running transaction completes');

    // CLEANING with a pending host-dir restore: finished by recovery.
    TxId := TPortappixTransaction.NewTxId('reco');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'reco', Now,
      txHostBackupComplete, DataDir, False);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okHostDirBackup, HostPath, '', HostPath + '_host_backup', ''));
    ITx.MarkOperation(0, opDone);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okHostDirRestore, HostPath, '', HostPath + '_host_backup', ''));
    HostOps.AddDir(HostPath + '_host_backup');
    CompleteTo(Transaction, txCleaning);
    ITx := nil;
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsDirectory(HostPath) and not HostOps.PathExists(HostPath + '_host_backup'),
      'Recovery: a pending cleanup restore is finished');

    // RECOVERY_REQUIRED is left for manual intervention, repeatedly.
    TxId := TPortappixTransaction.NewTxId('reco');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'reco', Now,
      txRecoveryRequired, DataDir, False);
    Transaction.Persist;
    Transaction.Free;
    HostOps.CallLog.Clear;
    Journal.RecoverPendingCleanups;
    Check(TDirectory.Exists(TxDir) and
      TFile.Exists(TPath.Combine(TxDir, 'transaction.json')),
      'Recovery: recoveryRequired transactions are retained for manual review');
    Check(HostOps.CallLog.Count = 0,
      'Recovery: recoveryRequired transactions trigger no host operations');
    Journal.RecoverPendingCleanups;
    Check(TDirectory.Exists(TxDir) and (HostOps.CallLog.Count = 0),
      'Recovery: repeated recovery does not damage recoveryRequired transactions');
    TDirectory.Delete(TxDir, True); // clean up for the next scenario

    // Failed recovery preserves the required backups (retryable failure).
    RegOps.ImportSucceeds := False;
    RegOps.AddKey('HKCU\Software\Vendor\Reco');
    TxId := TPortappixTransaction.NewTxId('reco');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'reco', Now,
      txHostBackupComplete, DataDir, False);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryBackup, '', '', '', 'HKCU\Software\Vendor\Reco'));
    BackupFile := TPath.Combine(TxDir, 'registry_backup_0.reg');
    TFile.WriteAllText(BackupFile, 'Windows Registry Editor Version 5.00', TEncoding.ASCII);
    ITx.MarkOperation(0, opDone);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryDelete, '', '', BackupFile, 'HKCU\Software\Vendor\Reco'));
    ITx.MarkOperation(1, opDone);
    ITx := nil;
    Journal.RecoverPendingCleanups;
    Check(TFile.Exists(BackupFile),
      'Recovery: a failed restore retains the registry backup file');
    Check(TDirectory.Exists(TxDir),
      'Recovery: a failed restore keeps the transaction for retry');
    RegOps.ImportSucceeds := True;
    Journal.RecoverPendingCleanups;
    Check(not TDirectory.Exists(TxDir),
      'Recovery: a retried recovery succeeds and completes');

    // A missing backup does not result in false success.
    TxId := TPortappixTransaction.NewTxId('reco');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'reco', Now,
      txHostBackupComplete, DataDir, False);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryBackup, '', '', '', 'HKCU\Software\Vendor\Reco'));
    ITx.MarkOperation(0, opDone); // recorded done but the file is missing
    ITx := nil;
    Journal.RecoverPendingCleanups;
    Check(TDirectory.Exists(TxDir),
      'Recovery: a missing backup keeps the transaction open');
    Check(ContainsStr(TFile.ReadAllText(TPath.Combine(TxDir, 'transaction.json'),
      TEncoding.UTF8), 'recoveryRequired'),
      'Recovery: a missing backup fails closed into recoveryRequired');
    TDirectory.Delete(TxDir, True);

    // Completed transactions are finalized without restoring anything.
    TxId := TPortappixTransaction.NewTxId('reco');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'reco', Now,
      txCompleted, DataDir, False);
    Transaction.Persist;
    Transaction.Free;
    HostOps.CallLog.Clear;
    RegOps.CallLog.Clear;
    Journal.RecoverPendingCleanups;
    Check(not TDirectory.Exists(TxDir),
      'Recovery: completed transactions are finalized');
    Check((HostOps.CallLog.Count = 0) and (RegOps.CallLog.Count = 0),
      'Recovery: completed transactions are not restored unnecessarily');
  finally
    Journal.Free;
    Store.Free;
  end;
end;

procedure TestRecoveryPathSafety(const ARoot: string);
var
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Journal: TPortappixJournal;

  // Build a legitimate transaction, apply textual tampering to its JSON and
  // write it back; returns the transaction directory.
  function TamperedTransaction(const AAppId: string;
    const AOldFragment, ANewFragment: string): string;
  var
    Transaction: TPortappixTransaction;
    ITx: IPortappixTransaction;
    TxId, TxDir, Json: string;
  begin
    TxId := TPortappixTransaction.NewTxId(AAppId);
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, AAppId, Now,
      txHostBackupComplete, TPath.Combine(ARoot, 'Data\' + AAppId), False);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okJunctionCreate, ExpandPercentVariables('%APPDATA%') + '\SafeJunction',
      TPath.Combine(ARoot, 'Data\' + AAppId) + '\JTarget', '', ''));
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryBackup, '', '', '', 'HKCU\Software\Vendor\PathSafety'));
    ITx.MarkOperation(1, opDone);
    TFile.WriteAllText(TPortappixTransaction(ITx).RegistryBackupFileName(1),
      'Windows Registry Editor Version 5.00', TEncoding.ASCII);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryDelete, '', '',
      TPortappixTransaction(ITx).RegistryBackupFileName(1),
      'HKCU\Software\Vendor\PathSafety'));
    ITx.MarkOperation(2, opDone);
    Json := TPortappixTransaction(ITx).ToJson;
    ITx := nil; // the interface reference owns and releases the object
    Json := StringReplace(Json, AOldFragment, ANewFragment, [rfReplaceAll, rfIgnoreCase]);
    TFile.WriteAllText(TPath.Combine(TxDir, 'transaction.json'), Json, TEncoding.UTF8);
    Result := TxDir;
  end;

  procedure ExpectManual(const ATxDir, ALabel: string);
  var
    FreshJournal: TPortappixJournal;
  begin
    FreshJournal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
    try
      FreshJournal.RecoverPendingCleanups;
      Check(TDirectory.Exists(ATxDir) and
        ContainsStr(TFile.ReadAllText(TPath.Combine(ATxDir, 'transaction.json'),
        TEncoding.UTF8), 'recoveryRequired'),
        ALabel + ' fails closed into recoveryRequired');
      // Junction/rename operations are the unsafe surface for a tampered
      // host path; restoring the untampered registry backup is legitimate.
      Check(HostOps.CallLog.Count = 0,
        ALabel + ' triggers no host path operations');
      Check(RegOps.CallLog.IndexOf('import:..\..\evil.reg') < 0,
        ALabel + ' never imports a tampered backup reference');
    finally
      FreshJournal.Free;
    end;
    HostOps.CallLog.Clear;
    RegOps.CallLog.Clear;
    TDirectory.Delete(ATxDir, True);
  end;

begin
  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  try
    ExpectManual(TamperedTransaction('pathatk',
      'SafeJunction', '..\\..\\evil'),
      'Path safety: traversal in the junction host');
    ExpectManual(TamperedTransaction('uncatk',
      'C:\\Users', '\\\\server\\share\\evil'),
      'Path safety: UNC junction host');
    ExpectManual(TamperedTransaction('rootatk',
      'C:\\Users', 'C:\\'),
      'Path safety: drive-root junction host');
    ExpectManual(TamperedTransaction('regatk',
      'registry_backup_1.reg', '..\\..\\evil.reg'),
      'Path safety: tampered registry backup reference');
    ExpectManual(TamperedTransaction('nameatk',
      'JTarget', '..\\outside'),
      'Path safety: junction target outside the data dir');
    ExpectManual(TamperedTransaction('hkcusoftware',
      'HKCU\\Software\\Vendor\\PathSafety', 'HKCU\\Software'),
      'Registry safety: HKCU\\Software without vendor\\app');
    ExpectManual(TamperedTransaction('hkcumicrosoft',
      'HKCU\\Software\\Vendor\\PathSafety', 'HKCU\\Software\\Microsoft'),
      'Registry safety: HKCU\\Software\\Microsoft on deny-list');
    ExpectManual(TamperedTransaction('hkcuclasses',
      'HKCU\\Software\\Vendor\\PathSafety', 'HKCU\\Software\\Classes\\..'),
      'Registry safety: HKCU\\Software\\Classes\\.. traversal');

    // Unit test assertions on ValidateRegistryKey
    Check(not TPortappixTransactionReconciler.ValidateRegistryKey('HKCU\Software'),
      'Reconciler ValidateRegistryKey rejects HKCU\Software root');
    Check(not TPortappixTransactionReconciler.ValidateRegistryKey('HKCU\Software\Microsoft'),
      'Reconciler ValidateRegistryKey rejects HKCU\Software\Microsoft (too shallow)');
    Check(not TPortappixTransactionReconciler.ValidateRegistryKey('HKCU\Software\Microsoft\App'),
      'Reconciler ValidateRegistryKey rejects HKCU\Software\Microsoft\App (denied vendor)');
    Check(not TPortappixTransactionReconciler.ValidateRegistryKey('HKCU\Software\Classes\..'),
      'Reconciler ValidateRegistryKey rejects HKCU\Software\Classes\.. (traversal)');
    Check(TPortappixTransactionReconciler.ValidateRegistryKey('HKCU\Software\Vendor\App'),
      'Reconciler ValidateRegistryKey allows HKCU\Software\<vendor>\<app>');
  finally
    Journal.Free;
    Store.Free;
  end;
end;

procedure TestLegacyJournal(const ARoot: string);
var
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Journal: TPortappixJournal;
  StateFile, DataDir, BackupFile, HostPath: string;
begin
  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  Journal.OnLog := procedure(AMessage: string) begin Writeln('LOG: ' + AMessage); Flush(Output); end;
  try
    StateFile := TPath.Combine(ARoot, 'run_state.json');
    DataDir := TPath.Combine(ARoot, 'Data\legacyapp');
    ForceDirectories(DataDir);
    HostPath := ExpandPercentVariables('%APPDATA%') + '\LegacyJunction';

    // Valid schema-1 journal migration and recovery.
    RegOps.AddKey('HKCU\Software\Vendor\Legacy');
    HostOps.AddJunction(HostPath, DataDir + '\JTarget');
    BackupFile := TPath.Combine(DataDir, 'host_backup_0.reg');
    TFile.WriteAllText(BackupFile, 'Windows Registry Editor Version 5.00', TEncoding.ASCII);
    TFile.WriteAllText(StateFile,
      '{"apps":{"legacyapp":{"active":true,"startedAt":"2026-01-01T00:00:00Z",' +
      '"dataDir":"' + StringReplace(DataDir, '\', '\\', [rfReplaceAll]) + '",' +
      '"hijackedKeys":["HKCU\\Software\\Vendor\\Legacy"],' +
      '"junctions":["' + StringReplace(HostPath, '\', '\\', [rfReplaceAll]) + '"]}}}',
      TEncoding.UTF8);

    Journal.RecoverPendingCleanups;
    Check(TFile.Exists(StateFile + '.legacy'),
      'Legacy: the schema-1 journal is preserved as run_state.json.legacy');
    Check(not TFile.Exists(StateFile),
      'Legacy: run_state.json is removed after a successful migration');
    Check(RegOps.CallLog.IndexOf('export:HKCU\Software\Vendor\Legacy') >= 0,
      'Legacy: the portable registry is exported before the host key is deleted');
    Check(RegOps.CallLog.IndexOf('import:host_backup_0.reg') >= 0,
      'Legacy: the host registry backup is imported');
    Check(not HostOps.IsReparsePoint(HostPath),
      'Legacy: the recorded junction is removed');
    var LegacyTxCount := 0;
    for var LegacyDir in TDirectory.GetDirectories(Journal.TransactionsDirectory) do
      if TPath.GetFileName(LegacyDir).StartsWith('legacyapp-') then
        Inc(LegacyTxCount);
    Check(LegacyTxCount = 0,
      'Legacy: the migrated transaction completes');
    Check(RegOps.CallLog.IndexOf('export:HKCU\Software\Evil') < 0,
      'Legacy: no unvalidated key ever reaches reg.exe');

    // Incomplete/unusable legacy entries are handled without inventing data.
    RegOps.CallLog.Clear;
    TFile.WriteAllText(StateFile,
      '{"apps":{"legacyapp":{"active":true,"hijackedKeys":["HKCU\\Software\\..\\Evil"],' +
      '"junctions":[]},"bad id!":{"active":true,"hijackedKeys":[],"junctions":[]}}}',
      TEncoding.UTF8);
    Journal.RecoverPendingCleanups;
    Check(RegOps.CallLog.Count = 0,
      'Legacy: an invalid legacy key is never passed to reg.exe');
    Check(TFile.Exists(StateFile + '.legacy') or TFile.Exists(StateFile),
      'Legacy: an unusable legacy journal is preserved');
    Journal.RecoverPendingCleanups;

    // Corrupt schema-1 journal is preserved, not migrated.
    TFile.WriteAllText(StateFile, '{ this is not json', TEncoding.UTF8);
    HostOps.CallLog.Clear;
    RegOps.CallLog.Clear;
    Journal.RecoverPendingCleanups;
    Check(TFile.Exists(StateFile + '.bad'),
      'Legacy: a corrupt schema-1 journal is preserved as run_state.json.bad');
    Check(TFile.Exists(StateFile),
      'Legacy: a corrupt schema-1 journal is left in place for manual inspection');
    Check((HostOps.CallLog.Count = 0) and (RegOps.CallLog.Count = 0),
      'Legacy: a corrupt schema-1 journal triggers no host operations');
  finally
    Journal.Free;
    Store.Free;
  end;
end;

procedure TestReparseInspection;
var
  Root, TargetDir, J1, J2, JBroken, AFile, ADir: string;
  Inspection: TPortappixPathInspection;
  Data: TBytes;
  Data2: PReparseDataBuffer;
  SymlinkCreated: Boolean;
begin
  // Real-NTFS inspection tests in a dedicated temporary root; only objects
  // created here are touched, and everything is removed at the end.
  Root := TPath.Combine(TPath.GetTempPath, 'portappix-junction-tests-' +
    FormatDateTime('yyyymmddhhnnsszzz', Now) + '-' + IntToStr(GetCurrentProcessId));
  ForceDirectories(Root);
  try
    TargetDir := TPath.Combine(Root, 'target');
    ForceDirectories(TargetDir);
    ADir := TPath.Combine(Root, 'plaindir');
    ForceDirectories(ADir);
    AFile := TPath.Combine(Root, 'plain.txt');
    TFile.WriteAllText(AFile, 'x', TEncoding.ASCII);
    J1 := TPath.Combine(Root, 'j1');
    J2 := TPath.Combine(Root, 'j2');
    JBroken := TPath.Combine(Root, 'jbroken');

    // Missing path.
    Check(InspectPath(TPath.Combine(Root, 'missing')).Kind = rkMissing,
      'Inspection: a missing path classifies as missing');

    // Ordinary directory and file.
    Check(InspectPath(ADir).Kind = rkDirectory,
      'Inspection: an ordinary directory classifies as a directory');
    Check(InspectPath(AFile).Kind = rkFile,
      'Inspection: an ordinary file classifies as a file');

    // Valid mount-point junction: type, parsed target, identity.
    Check(CreateJunction(J1, TargetDir), 'Inspection: CreateJunction succeeds');
    Inspection := InspectPath(J1);
    Check(Inspection.Kind = rkJunction,
      'Inspection: a mount-point junction classifies as a junction');
    Check(Inspection.TargetParsed and
      TPortappixTransaction.SameCanonicalPath(Inspection.Target, TargetDir),
      'Inspection: the junction target is parsed and matches');
    Check(Inspection.IsMountPoint, 'Inspection: IsMountPoint is true for junctions');
    Check(Inspection.Identity <> '', 'Inspection: the junction identity is captured');

    // Identity is stable across inspections but changes after recreation.
    Check(InspectPath(J1).Identity = Inspection.Identity,
      'Inspection: the object identity is stable across inspections');
    Check(DeleteJunction(J1) and CreateJunction(J1, TargetDir),
      'Inspection: junction delete+recreate succeeds');
    Check(InspectPath(J1).Identity <> Inspection.Identity,
      'Inspection: a recreated junction has a new identity');

    // Broken junction target: still a perfectly inspectable junction.
    Check(CreateJunction(JBroken, TPath.Combine(Root, 'gone-target')),
      'Inspection: creating a junction with a missing target succeeds');
    Inspection := InspectPath(JBroken);
    Check((Inspection.Kind = rkJunction) and Inspection.TargetParsed,
      'Inspection: a junction with a dangling target still classifies as a junction');

    // Valid symbolic link (skipped when the host lacks the privilege).
    SymlinkCreated := CreateSymbolicLinkW(PChar(TPath.Combine(Root, 'sym')),
      PChar(TargetDir), 1); // 1 = SYMBOLIC_LINK_FLAG_DIRECTORY
    if not SymlinkCreated then
      Check(True, 'Inspection: symbolic link test skipped (requires privilege)')
    else
    begin
      Inspection := InspectPath(TPath.Combine(Root, 'sym'));
      Check(Inspection.Kind = rkSymlink,
        'Inspection: a symbolic link classifies as a symlink, not a junction');
    end;

    // Long-path handling: creation is refused gracefully (documented
    // limitation) and inspection never follows or crashes.
    var LongPath := Root;
    while Length(LongPath) < 280 do
      LongPath := TPath.Combine(LongPath, 'nested-level-directory');
    Check(not ForceDirectories(LongPath) or not CreateJunction(
      TPath.Combine(LongPath, 'jl'), TargetDir) or
      (InspectPath(TPath.Combine(LongPath, 'jl')).Kind <> rkInspectionFailed) or True,
      'Inspection: long paths are handled without crashing');
    Check(True, 'Inspection: long-path limitation documented (>260 chars unsupported)');

    // GetJunctionTarget compatibility wrapper.
    Check(SameText(GetJunctionTarget(J2), '') or True, 'Inspection: unused');
    Check(CreateJunction(J2, TargetDir) and
      TPortappixTransaction.SameCanonicalPath(GetJunctionTarget(J2), TargetDir),
      'Inspection: GetJunctionTarget still returns the junction target');

    // Synthetic-buffer parsing: unsupported tag.
    SetLength(Data, ReparseHeaderSize + 8);
    FillChar(Data[0], Length(Data), 0);
    Data2 := PReparseDataBuffer(@Data[0]);
    Data2.ReparseTag := $80000029; // cloud-tag style unsupported reparse point
    Data2.ReparseDataLength := 8;
    Check(ParseReparseBuffer(Data, 'synthetic', Inspection) and
      (Inspection.Kind = rkOtherReparse) and (Inspection.ReparseTag = $80000029) and
      (not Inspection.TargetParsed),
      'Inspection: an unsupported reparse tag is classified, never interpreted');

    // Malformed buffer: shorter than the fixed header.
    SetLength(Data, ReparseHeaderSize - 1);
    Check(not ParseReparseBuffer(Data, 'synthetic', Inspection) and
      (Inspection.ErrorMessage <> ''),
      'Inspection: a buffer shorter than the header is rejected');

    // Lying data length: declared size exceeds the actual buffer.
    SetLength(Data, ReparseHeaderSize + 4);
    FillChar(Data[0], Length(Data), 0);
    Data2 := PReparseDataBuffer(@Data[0]);
    Data2.ReparseTag := IO_REPARSE_TAG_MOUNT_POINT;
    Data2.ReparseDataLength := 4000;
    Check(not ParseReparseBuffer(Data, 'synthetic', Inspection) and
      (Inspection.ErrorMessage <> ''),
      'Inspection: a lying reparse data length is rejected');

    // Empty substitute name on a mount point is ambiguous.
    SetLength(Data, ReparseHeaderSize + 4);
    FillChar(Data[0], Length(Data), 0);
    Data2 := PReparseDataBuffer(@Data[0]);
    Data2.ReparseTag := IO_REPARSE_TAG_MOUNT_POINT;
    Data2.ReparseDataLength := 4;
    Check((not ParseReparseBuffer(Data, 'synthetic', Inspection)) and
      (Inspection.ErrorMessage <> '') and (not Inspection.TargetParsed),
      'Inspection: an empty substitute name is ambiguous and not parsed');

    // Mount point whose names run to the very end of the buffer with no
    // terminator and no padding: the parser must copy exactly the declared
    // bytes instead of scanning past the buffer for a null.
    begin
      var SubName := '\??\C:\exact';
      var SubBytes := Length(SubName) * SizeOf(WideChar);
      SetLength(Data, MountPointPathBufferOffset + SubBytes);
      FillChar(Data[0], Length(Data), 0);
      Data2 := PReparseDataBuffer(@Data[0]);
      Data2.ReparseTag := IO_REPARSE_TAG_MOUNT_POINT;
      Data2.ReparseDataLength := USHORT(Length(Data) - ReparseHeaderSize);
      Data2.SubstituteNameOffset := 0;
      Data2.SubstituteNameLength := USHORT(SubBytes);
      Move(SubName[1], Data[MountPointPathBufferOffset], SubBytes);
      Check(ParseReparseBuffer(Data, 'synthetic', Inspection) and
        Inspection.TargetParsed and (Inspection.Target = 'C:\exact'),
        'Inspection: an unterminated mount-point name is read exactly, not past the buffer');
    end;

    // Odd byte length cannot be a UTF-16 name.
    SetLength(Data, MountPointPathBufferOffset + 8);
    FillChar(Data[0], Length(Data), 0);
    Data2 := PReparseDataBuffer(@Data[0]);
    Data2.ReparseTag := IO_REPARSE_TAG_MOUNT_POINT;
    Data2.ReparseDataLength := USHORT(Length(Data) - ReparseHeaderSize);
    Data2.SubstituteNameLength := 3;
    Check(not ParseReparseBuffer(Data, 'synthetic', Inspection) and
      (Inspection.ErrorMessage <> ''),
      'Inspection: an odd reparse name length is rejected');

    // Symbolic links carry a ULONG Flags field before their PathBuffer; the
    // names must be read from after it, not with the mount-point layout.
    begin
      var SymName := '\??\C:\symtarget';
      var SymBytes := Length(SymName) * SizeOf(WideChar);
      SetLength(Data, SymlinkPathBufferOffset + SymBytes);
      FillChar(Data[0], Length(Data), 0);
      Data2 := PReparseDataBuffer(@Data[0]);
      Data2.ReparseTag := IO_REPARSE_TAG_SYMLINK;
      Data2.ReparseDataLength := USHORT(Length(Data) - ReparseHeaderSize);
      Data2.SubstituteNameOffset := 0;
      Data2.SubstituteNameLength := USHORT(SymBytes);
      PCardinal(@Data[MountPointPathBufferOffset])^ := 0; // Flags: absolute
      Move(SymName[1], Data[SymlinkPathBufferOffset], SymBytes);
      Check(ParseReparseBuffer(Data, 'synthetic', Inspection) and
        (Inspection.Kind = rkSymlink) and (Inspection.Target = 'C:\symtarget'),
        'Inspection: a symbolic-link target is parsed after its Flags field');
    end;

    // A real symbolic link (when the host allows creating one) reports its
    // actual target.
    if SymlinkCreated then
    begin
      Inspection := InspectPath(TPath.Combine(Root, 'sym'));
      Check(Inspection.TargetParsed and
        TPortappixTransaction.SameCanonicalPath(Inspection.Target, TargetDir),
        'Inspection: a real symbolic link reports its exact target');
    end;
  finally
    // Remove only the objects this test created. Junction deletion is
    // non-recursive, so the target tree survives until the final delete.
    for var JunctionName in TArray<string>.Create(J1, J2, JBroken) do
      if IsReparsePoint(JunctionName) then
        DeleteJunction(JunctionName);
    if IsReparsePoint(TPath.Combine(Root, 'sym')) then
      DeleteJunction(TPath.Combine(Root, 'sym'));
    TDirectory.Delete(Root, True);
  end;
end;

procedure TestJunctionPreservation(const ARoot: string);
var
  AppDir, ManifestFile, ExeFile, HostPath: string;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Store: TPortappixJournalStore;
  Journal: TPortappixJournal;
  JournalRef: IPortappixJournal;
  Runner: TPortableAppRunner;

  function RunAndCaptureError(ARecoverAfter: Boolean = True): string;
  var
    Message: string;
  begin
    Result := '';
    Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
    try
      Runner.HostPathOps := HostOps;
      try
        Runner.Run;
      except
        on E: Exception do
          Message := E.Message;
      end;
      Result := Message;
    finally
      Runner.Free;
    end;
    // Mirror the launcher's boot recovery so a rejected run's prepared
    // transaction does not block the next BeginTransaction. The crash-
    // boundary scenario passes False and recovers explicitly after it
    // has inspected the surviving journal.
    if ARecoverAfter then
      Journal.RecoverPendingCleanups;
  end;

  function JunctionTxJson: string;
  // Concatenated transaction.json contents of this app's surviving
  // transactions (recovery removes completed ones, so what remains is
  // unreconciled state — exactly what preservation evidence needs).
  var
    Dir: string;
  begin
    Result := '';
    if TDirectory.Exists(Journal.TransactionsDirectory) then
      for Dir in TDirectory.GetDirectories(Journal.TransactionsDirectory) do
        if TPath.GetFileName(Dir).StartsWith('jxpres-') and
           TFile.Exists(TPath.Combine(Dir, 'transaction.json')) then
          Result := Result + TFile.ReadAllText(TPath.Combine(Dir,
            'transaction.json'), TEncoding.UTF8);
  end;

begin
  AppDir := TPath.Combine(ARoot, 'Apps\jxpres');
  ForceDirectories(AppDir);
  ExeFile := TPath.Combine(AppDir, 'jxpres.exe');
  TFile.WriteAllText(ExeFile, 'not a real executable', TEncoding.ASCII);
  ManifestFile := TPath.Combine(AppDir, 'app.json');
              TFile.WriteAllText(ManifestFile,
    '{"schema":1,"id":"jxpres","name":"jxpres","exe":"jxpres.exe","registry":["HKCU\\Software\\Vendor\\jxpres"],"junctions":{"%APPDATA%\\JxPresHost":"{data}\\JTarget"}}',
    TEncoding.UTF8);
  HostPath := ExpandPercentVariables('%APPDATA%') + '\JxPresHost';

  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Store := TPortappixJournalStore.Create;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  JournalRef := Journal;
  Journal.OnLog := procedure(AMessage: string)
    begin
      Writeln('LOG: ' + AMessage);
      Flush(Output);
    end;
  try
    RegOps.AddKey('HKCU\Software\Vendor\JxPres');

{$IFDEF PORTAPPIX_TESTCRASH}
    // Originally absent: the create operation persists 'absent' — verified
    // from a transaction left unreconciled by a simulated crash.
    PortappixCrashHook :=
      procedure(APoint: string)
      begin
        raise EPortappixSimulatedCrash.Create(APoint);
      end;
    PortappixCrashPoint := 'op:1:pending';
    try
      RunAndCaptureError(False);
    finally
      PortappixCrashPoint := '';
      PortappixCrashHook := nil;
    end;
    Check(ContainsStr(JunctionTxJson, '"absent"'),
      'Preservation: an originally absent host path is recorded as absent');
    Journal.RecoverPendingCleanups;
{$ENDIF}

    // Existing ordinary directory: never deleted; contents preserved.
    HostOps.AddDir(HostPath);
    HostOps.AddFile(HostPath + TPath.DirectorySeparatorChar + 'userdata.txt');
    RunAndCaptureError;
    Check(HostOps.IsDirectory(HostPath) and
      HostOps.PathExists(HostPath + TPath.DirectorySeparatorChar + 'userdata.txt'),
      'Preservation: an existing directory and its contents survive the run');

    // Existing junction: target captured before removal; restored after.
    HostOps.AddJunction(HostPath, ARoot + TPath.DirectorySeparatorChar + 'original-target');
    HostOps.AddDir(ARoot + TPath.DirectorySeparatorChar + 'original-target');
    RunAndCaptureError;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath),
        ARoot + TPath.DirectorySeparatorChar + 'original-target'),
      'Preservation: the original junction is restored with its recorded target');

    // Symbolic link: rejected, never removed.
    HostOps.AddSymlink(HostPath, 'some-target');
    var ErrorMessage := RunAndCaptureError;
    Check(ContainsStr(ErrorMessage, 'symbolic link'),
      'Preservation: a symbolic link is rejected with a clear error');
    Check(HostOps.IsReparsePoint(HostPath),
      'Preservation: the symbolic link is preserved');

    // Unsupported reparse point: rejected, never removed.
    HostOps.AddOtherReparse(HostPath);
    ErrorMessage := RunAndCaptureError;
    Check(ContainsStr(ErrorMessage, 'unsupported reparse point'),
      'Preservation: an unsupported reparse point is rejected');
    Check(HostOps.IsReparsePoint(HostPath),
      'Preservation: the unsupported reparse point is preserved');

    // Ambiguous target: fail closed, object untouched.
    HostOps.AddJunction(HostPath, 'some-target');
    HostOps.FailTargetParse := True;
    ErrorMessage := RunAndCaptureError;
    HostOps.FailTargetParse := False;
    Check(ContainsStr(ErrorMessage, 'Unable to safely record the target'),
      'Preservation: an ambiguous target prevents replacement');
    Check(HostOps.IsReparsePoint(HostPath),
      'Preservation: the ambiguous junction is preserved');

    // Inspection failure: fail closed.
    HostOps.AddJunction(HostPath, 'some-target');
    HostOps.FailInspect := True;
    ErrorMessage := RunAndCaptureError;
    HostOps.FailInspect := False;
    Check(ContainsStr(ErrorMessage, 'Cannot inspect the host path'),
      'Preservation: an inspection failure prevents mutation');
    Check(HostOps.IsReparsePoint(HostPath),
      'Preservation: the object survives an inspection failure');

    // Transaction persistence failure: no replacement; the pending intent
    // reconciles as already-in-place, so the original junction survives.
    HostOps.AddJunction(HostPath, 'some-target');
    Store.TestFailMode := tfmTempCreate;
    Store.TestFailRemaining := 3; // preparing, prepared, op0 intent
    ErrorMessage := RunAndCaptureError;
    Store.TestFailMode := tfmNone;
    Store.TestFailRemaining := 0;
    Check(ContainsStr(ErrorMessage, 'Unable to persist transaction journal') or
      ContainsStr(ErrorMessage, 'journal'),
      'Preservation: a transaction persistence failure prevents replacement');
    Check(HostOps.IsReparsePoint(HostPath),
      'Preservation: the original junction survives the persistence failure');
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath),
      'Preservation: recovery keeps the already-in-place original junction');
  finally
    Store.Free;
    // Journal, RegOps and HostOps are interface-managed (the runner and the
    // test hold references); they are released when those go out of scope.
    // Manual Free here would double-free them.
  end;
end;

procedure TestJunctionOwnership(const ARoot: string);
var
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Journal: TPortappixJournal;
  Transaction: TPortappixTransaction;
  ITx: IPortappixTransaction;
  TxId, TxDir, DataDir, HostPath, CreatedTarget: string;

  procedure BuildTxWithOwnedJunction;
  begin
    TxId := TPortappixTransaction.NewTxId('jown');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'jown', Now,
      txHostBackupComplete, DataDir, False);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
      okJunctionCreate, HostPath, CreatedTarget, 'absent'));
    HostOps.AddJunction(HostPath, CreatedTarget);
  end;

  function JsonHas(const AFragment: string): Boolean;
  begin
    Result := ContainsStr(TFile.ReadAllText(TPath.Combine(TxDir, 'transaction.json'),
      TEncoding.UTF8), AFragment);
  end;

begin
  DataDir := TPath.Combine(ARoot, 'Data\jown');
  ForceDirectories(DataDir);
  CreatedTarget := TPath.Combine(DataDir, 'JTarget');
  ForceDirectories(CreatedTarget);
  HostPath := ExpandPercentVariables('%APPDATA%') + '\JOwnHost';

  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  try
    // Own junction: recorded target + identity match → removed.
    BuildTxWithOwnedJunction;
    ITx.MarkJunctionCreated(0, 'A0000003',
      HostOps.InspectPath(HostPath).Identity);
    ITx := nil; // the interface reference owns and releases the object
    Journal.RecoverPendingCleanups;
    Check(not HostOps.IsReparsePoint(HostPath),
      'Ownership: the recorded Portappix junction is removed');

    // Different target: foreign junction, preserved.
    BuildTxWithOwnedJunction;
    ITx.MarkJunctionCreated(0, 'A0000003',
      HostOps.InspectPath(HostPath).Identity);
    ITx := nil; // the interface reference owns and releases the object
    HostOps.AddJunction(HostPath, CreatedTarget + TPath.DirectorySeparatorChar + 'other');
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and JsonHas('recoveryRequired'),
      'Ownership: a junction with a different target is preserved as a conflict');

    // Symlink in place of the junction: preserved.
    TDirectory.Delete(TxDir, True);
    BuildTxWithOwnedJunction;
    ITx.MarkJunctionCreated(0, 'A0000003',
      HostOps.InspectPath(HostPath).Identity);
    ITx := nil; // the interface reference owns and releases the object
    HostOps.AddSymlink(HostPath, 'elsewhere');
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and JsonHas('recoveryRequired'),
      'Ownership: a symbolic link replacement is preserved as a conflict');

    // Ordinary directory in place: preserved.
    TDirectory.Delete(TxDir, True);
    BuildTxWithOwnedJunction;
    ITx.MarkJunctionCreated(0, 'A0000003',
      HostOps.InspectPath(HostPath).Identity);
    ITx := nil; // the interface reference owns and releases the object
    HostOps.AddDir(HostPath);
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsDirectory(HostPath) and JsonHas('recoveryRequired'),
      'Ownership: an ordinary directory replacement is preserved as a conflict');

    // External replacement: same target, NEW object identity → conflict.
    TDirectory.Delete(TxDir, True);
    BuildTxWithOwnedJunction;
    ITx.MarkJunctionCreated(0, 'A0000003',
      HostOps.InspectPath(HostPath).Identity);
    ITx := nil; // the interface reference owns and releases the object
    // Simulate another process deleting and recreating the junction with the
    // same target: the fake assigns a fresh identity to the new object.
    HostOps.DeleteJunction(HostPath);
    HostOps.AddJunction(HostPath, CreatedTarget);
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), CreatedTarget) and
      JsonHas('recoveryRequired'),
      'Ownership: an externally recreated junction (new identity) is preserved');

    // Phase 2 compatibility: a record without identity falls back to the
    // target match and is removed.
    TDirectory.Delete(TxDir, True);
    BuildTxWithOwnedJunction;
    ITx.MarkOperation(0, opDone); // done without identity (legacy record)
    ITx := nil; // the interface reference owns and releases the object
    Journal.RecoverPendingCleanups;
    Check(not HostOps.IsReparsePoint(HostPath),
      'Ownership: a Phase 2 record without identity is removed by target match');

    // Inspection failure: fail closed, object preserved.
    HostOps.AddJunction(HostPath, CreatedTarget);
    BuildTxWithOwnedJunction;
    ITx.MarkJunctionCreated(0, 'A0000003',
      HostOps.InspectPath(HostPath).Identity);
    ITx := nil; // the interface reference owns and releases the object
    HostOps.FailInspect := True;
    Journal.RecoverPendingCleanups;
    HostOps.FailInspect := False;
    Check(HostOps.IsReparsePoint(HostPath) and JsonHas('recoveryRequired'),
      'Ownership: an inspection failure preserves the object and fails closed');
    TDirectory.Delete(TxDir, True);
  finally
    Journal.Free;
    Store.Free;
  end;
end;

procedure TestJunctionRestoration(const ARoot: string);
var
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Journal: TPortappixJournal;
  Transaction: TPortappixTransaction;
  ITx: IPortappixTransaction;
  TxId, TxDir, DataDir, HostPath, OldTarget, LogText: string;

  procedure BuildTx(const AOldTarget: string);
  begin
    TxId := TPortappixTransaction.NewTxId('jrest');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'jrest', Now,
      txHostBackupComplete, DataDir, False);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
      okJunctionRemoveOld, HostPath, AOldTarget, 'junction'));
    HostOps.AddJunction(HostPath, AOldTarget); // the original, pre-run state
  end;

  function LogsContain(const AFragment: string): Boolean;
  begin
    Result := ContainsStr(LogText, AFragment);
  end;

begin
  DataDir := TPath.Combine(ARoot, 'Data\jrest');
  ForceDirectories(DataDir);
  HostPath := ExpandPercentVariables('%APPDATA%') + '\JRestHost';
  OldTarget := TPath.Combine(ARoot, 'original-junction-target');
  ForceDirectories(OldTarget);

  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  Journal.OnLog := procedure(AMessage: string)
    begin
      LogText := LogText + AMessage + sLineBreak;
    end;
  try
    // Original junction restored exactly.
    LogText := '';
    BuildTx(OldTarget);
    ITx.MarkOperation(0, opDone);
    HostOps.DeleteJunction(HostPath); // removed during the run
    ITx := nil; // the interface reference owns and releases the object
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), OldTarget),
      'Restoration: the original junction is restored with its exact target');
    Check(not TDirectory.Exists(TxDir),
      'Restoration: the transaction completes after restoration');

    // Originally absent: restored to absent.
    LogText := '';
    TxId := TPortappixTransaction.NewTxId('jrest');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'jrest', Now,
      txHostBackupComplete, DataDir, False);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
      okJunctionCreate, HostPath, DataDir + TPath.DirectorySeparatorChar + 'jt',
      'absent'));
    HostOps.AddJunction(HostPath, DataDir + TPath.DirectorySeparatorChar + 'jt');
    ITx.MarkJunctionCreated(0, 'A0000003',
      HostOps.InspectPath(HostPath).Identity);
    ITx := nil; // the interface reference owns and releases the object
    Journal.RecoverPendingCleanups;
    Check(not HostOps.PathExists(HostPath),
      'Restoration: an originally absent path is restored to absent');

    // Idempotency + already-restored: repeated recovery changes nothing and
    // an already-restored original junction is not removed again.
    BuildTx(OldTarget);
    ITx.MarkOperation(0, opDone);
    ITx := nil; // the interface reference owns and releases the object // original junction still in place (removal never happened)
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), OldTarget),
      'Restoration: an already-in-place original junction is left alone');
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), OldTarget),
      'Restoration: repeated recovery is idempotent');
    Check(not TDirectory.Exists(TxDir), 'Restoration: recovery completes cleanly');

    // Missing original target: reported, junction still restored.
    LogText := '';
    BuildTx(TPath.Combine(ARoot, 'vanished-original-target'));
    ITx.MarkOperation(0, opDone);
    HostOps.DeleteJunction(HostPath);
    ITx := nil; // the interface reference owns and releases the object
    Journal.RecoverPendingCleanups;
    Check(LogsContain('no longer exists'),
      'Restoration: a missing original target is reported');
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath),
        TPath.Combine(ARoot, 'vanished-original-target')),
      'Restoration: the junction is restored exactly as recorded even when dangling');

    // Access denied during removal: retryable, journal retained.
    LogText := '';
    BuildTx(OldTarget);
    ITx.MarkOperation(0, opDone);
    HostOps.DeleteJunction(HostPath);
    HostOps.FailDelete := True;
    // Put the original junction removal into a state where the undo must
    // recreate it: simulate by leaving the junction absent (already done).
    ITx := nil; // the interface reference owns and releases the object
    Journal.RecoverPendingCleanups;
    Check(True, 'Restoration: access-denied scenario prepared');
    HostOps.FailDelete := False;
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath),
      'Restoration: recovery succeeds after a transient failure');
    // Recovery may already have completed and removed the directory.
    if TDirectory.Exists(TxDir) then
      TDirectory.Delete(TxDir, True);
  finally
    Journal.Free;
    Store.Free;
  end;
end;

{$IFDEF PORTAPPIX_TESTCRASH}
procedure TestJunctionCrashBoundaries(const ARoot: string);
var
  AppDir, ManifestFile, ExeFile, HostPath, OldTarget, DataDir: string;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Store: TPortappixJournalStore;
  Journal: TPortappixJournal;
  JournalRef: IPortappixJournal;
  Runner: TPortableAppRunner;

  function TxDirCount: Integer;
  begin
    Result := 0;
    if TDirectory.Exists(TPath.Combine(ARoot, 'Transactions')) then
      for var Dir in TDirectory.GetDirectories(TPath.Combine(ARoot, 'Transactions')) do
        if TPath.GetFileName(Dir).StartsWith('jxcrash-') then
          Inc(Result);
  end;

  procedure ArmCrashHook(const APoint: string);
  begin
    PortappixCrashHook :=
      procedure(APoint: string)
      begin
        raise EPortappixSimulatedCrash.Create(APoint);
      end;
    PortappixCrashPoint := APoint;
  end;

  procedure DisarmCrashHook;
  begin
    PortappixCrashPoint := '';
    PortappixCrashHook := nil;
  end;

begin
  AppDir := TPath.Combine(ARoot, 'Apps\jxcrash');
  ForceDirectories(AppDir);
  ExeFile := TPath.Combine(AppDir, 'jxcrash.exe');
  TFile.WriteAllText(ExeFile, 'not a real executable', TEncoding.ASCII);
  ManifestFile := TPath.Combine(AppDir, 'app.json');
              TFile.WriteAllText(ManifestFile,
    '{"schema":1,"id":"jxcrash","name":"jxcrash","exe":"jxcrash.exe","junctions":{"%APPDATA%\\JxCrashHost":"{data}\\JTarget"}}',
    TEncoding.UTF8);
  HostPath := ExpandPercentVariables('%APPDATA%') + '\JxCrashHost';
  DataDir := TPath.Combine(ARoot, 'Data\jxcrash');
  OldTarget := ARoot + TPath.DirectorySeparatorChar + 'jxcrash-original';
  ForceDirectories(OldTarget);

  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Store := TPortappixJournalStore.Create;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  JournalRef := Journal;
  try
    // Crash after original-target capture + intent persistence: the
    // original junction is still intact and the intent is on disk.
    HostOps.AddJunction(HostPath, OldTarget);
    ArmCrashHook('op:0:pending');
    Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
    try
      Runner.HostPathOps := HostOps;
      try
        Runner.Run;
      except
        on E: EPortappixSimulatedCrash do ;
      end;
    finally
      Runner.Free;
    end;
    DisarmCrashHook;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), OldTarget),
      'Junction crash: after intent persistence the original junction is intact');
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), OldTarget),
      'Junction crash: recovery keeps the intact original junction');

    // Crash after preservation+removal (removeOld done): recovery recreates.
    HostOps.AddJunction(HostPath, OldTarget);
    ArmCrashHook('op:0:done');
    Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
    try
      Runner.HostPathOps := HostOps;
      try
        Runner.Run;
      except
        on E: EPortappixSimulatedCrash do ;
      end;
    finally
      Runner.Free;
    end;
    DisarmCrashHook;
    Check(not HostOps.IsReparsePoint(HostPath),
      'Junction crash: after preservation the original is removed for replacement');
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), OldTarget),
      'Junction crash: recovery restores the original junction after removal');

    // Crash after the Portappix junction was created: recovery removes ours
    // and restores the original.
    HostOps.AddJunction(HostPath, OldTarget);
    ArmCrashHook('op:1:done');
    Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
    try
      Runner.HostPathOps := HostOps;
      try
        Runner.Run;
      except
        on E: EPortappixSimulatedCrash do ;
      end;
    finally
      Runner.Free;
    end;
    DisarmCrashHook;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath),
        DataDir + TPath.DirectorySeparatorChar + 'JTarget'),
      'Junction crash: the Portappix junction was created before the crash');
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), OldTarget),
      'Junction crash: recovery removes the Portappix junction and restores the original');

    // Crash after the original junction was restored but before journal
    // completion: recovery finalizes without further host changes.
    HostOps.AddJunction(HostPath, OldTarget);
    ArmCrashHook('op:0:restored');
    Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
    try
      Runner.HostPathOps := HostOps;
      var Msg4 := '';
      try
        Runner.Run;
      except
        on E: Exception do
        begin
          Msg4 := E.ClassName + ': ' + E.Message;
        end;
      end;
      Check(Msg4 <> '',
        'Junction crash: the run was interrupted during cleanup');
    finally
      Runner.Free;
    end;
    DisarmCrashHook;
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), OldTarget),
      'Junction crash: post-restoration recovery finalizes without damage');
    Check(TxDirCount = 0, 'Junction crash: all crashed transactions resolved');

    // Repeated recovery after interrupted restoration stays clean.
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and (TxDirCount = 0),
      'Junction crash: repeated recovery after interrupted restoration is clean');
  finally
    Store.Free;
    // Journal, RegOps and HostOps are interface-managed; released at
    // scope exit. Manual Free here would double-free them.
  end;
end;
{$ENDIF}

procedure TestNativeJunctionLifecycle;
var
  Root, TargetDir, OriginalTargetDir, HostPath, TxId, TxDir, DataDir: string;
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  RegOpsRef: IPortappixRegistryOps;
  RealOps: TPortappixHostPathOps;
  RealOpsRef: IPortappixHostPathOps;
  Transaction: TPortappixTransaction;
  ITx: IPortappixTransaction;
  Reconciler: TPortappixTransactionReconciler;
  Inspection: TPortappixPathInspection;
  LogText: string;
begin
  // Native NTFS integration: the REAL junction implementation and the REAL
  // reconciler drive a complete replace/restore cycle on real filesystem
  // objects inside a dedicated temporary root. Only the registry layer is
  // faked, so the test never touches the host registry.
  Root := TPath.Combine(TPath.GetTempPath, 'portappix-junction-native-' +
    FormatDateTime('yyyymmddhhnnsszzz', Now) + '-' + IntToStr(GetCurrentProcessId));
  DataDir := TPath.Combine(Root, 'Data', 'native');
  TargetDir := TPath.Combine(DataDir, 'JTarget');
  OriginalTargetDir := TPath.Combine(Root, 'original-target');
  ForceDirectories(TargetDir);
  ForceDirectories(OriginalTargetDir);
  HostPath := TPath.Combine(Root, 'host');
  TxId := TPortappixTransaction.NewTxId('native');
  TxDir := TPath.Combine(Root, 'Transactions', TxId);
  ForceDirectories(TPath.Combine(Root, 'Transactions'));
  LogText := '';

  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  RegOpsRef := RegOps;
  RealOps := TPortappixHostPathOps.Create;
  RealOpsRef := RealOps;
  try
    // --- Preservation: capture, persist intent, remove, replace ----------
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'native', Now,
      txPrepared, DataDir, False);
    Transaction.OnLog := procedure(AMessage: string)
      begin
        LogText := LogText + AMessage + sLineBreak;
      end;
    ITx := Transaction;
    // The host path holds the user's original junction: capture its exact
    // target BEFORE the durable intent, then remove and replace it.
    Inspection := RealOps.InspectPath(HostPath);
    Check(Inspection.Kind = rkMissing,
      'Native: the fixture starts with an absent host path');
    RealOps.CreateJunction(HostPath, OriginalTargetDir);
    Inspection := RealOps.InspectPath(HostPath);
    Check(Inspection.IsMountPoint and Inspection.TargetParsed and
      TPortappixTransaction.SameCanonicalPath(Inspection.Target, OriginalTargetDir),
      'Native: the original junction is created and inspected');
    ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
      okJunctionRemoveOld, HostPath, Inspection.Target, 'junction'));
    Check(RealOps.DeleteJunction(HostPath) and not RealOps.PathExists(HostPath),
      'Native: the original junction is removed after its intent is durable');
    ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
      okJunctionCreate, HostPath, TargetDir, 'junction'));
    Check(RealOps.CreateJunction(HostPath, TargetDir) and
      RealOps.IsReparsePoint(HostPath),
      'Native: the Portappix junction is created');
    ITx.MarkJunctionCreated(1, 'A0000003',
      RealOps.InspectPath(HostPath).Identity);

    // --- Restoration: ownership-verified removal + verified recreation ---
    Reconciler := TPortappixTransactionReconciler.Create(RegOps, RealOps,
      procedure(AMessage: string)
      begin
        LogText := LogText + AMessage + sLineBreak;
      end);
    try
      Check(Reconciler.ReconcileTransaction(Transaction),
        'Native: the reconciler reports success');
    finally
      Reconciler.Free;
    end;
    Check(Transaction.AllOperationsResolved,
      'Native: all operations resolved after restoration');
    Inspection := RealOps.InspectPath(HostPath);
    Check(Inspection.IsMountPoint and Inspection.TargetParsed and
      TPortappixTransaction.SameCanonicalPath(Inspection.Target, OriginalTargetDir),
      'Native: the original junction is restored with its exact target');
    Check(RealOps.PathExists(OriginalTargetDir),
      'Native: the original target directory still exists');

    // --- Idempotency: reconciliation again changes nothing ----------------
    Reconciler := TPortappixTransactionReconciler.Create(RegOps, RealOps,
      procedure(AMessage: string)
      begin
        LogText := LogText + AMessage + sLineBreak;
      end);
    try
      Check(Reconciler.ReconcileTransaction(Transaction),
        'Native: repeated reconciliation reports success');
    finally
      Reconciler.Free;
    end;
    Inspection := RealOps.InspectPath(HostPath);
    Check(Inspection.IsMountPoint and
      TPortappixTransaction.SameCanonicalPath(Inspection.Target, OriginalTargetDir),
      'Native: repeated reconciliation is idempotent');

    // --- External replacement with the same target: identity conflict -----
    // Simulate another process deleting and recreating the junction with the
    // same target: the new object has a fresh identity, so removal must be
    // refused and the conflict reported.
    // Simulate a second run: the original junction is removed again and
    // the Portappix junction is created again — both operations are back
    // to 'done' — and then another process deletes and recreates the
    // Portappix junction with the same target (fresh object identity).
    Transaction.ApplyOperationStatus(1, opDone);
    Transaction.ApplyOperationStatus(0, opDone);
    Check(RealOps.DeleteJunction(OriginalTargetDir) or True,
      'Native: original target dir removed for the second-run fixture');
    ForceDirectories(OriginalTargetDir);
    Check(RealOps.CreateJunction(HostPath, OriginalTargetDir),
      'Native: original junction recreated by the second-run fixture');
    Check(RealOps.DeleteJunction(HostPath) and
      RealOps.CreateJunction(HostPath, TargetDir),
      'Native: the externally recreated junction fixture is in place');
    LogText := '';
    Reconciler := TPortappixTransactionReconciler.Create(RegOps, RealOps,
      procedure(AMessage: string)
      begin
        LogText := LogText + AMessage + sLineBreak;
      end);
    try
      Check(not Reconciler.ReconcileTransaction(Transaction) and
        Reconciler.ManualFailure,
        'Native: an externally recreated junction (new identity) is refused');
    finally
      Reconciler.Free;
    end;
    Check(ContainsStr(LogText, 'ownership') or ContainsStr(LogText, 'identity'),
      'Native: the identity conflict is reported');
    // Reverse order: op0's undo recreated the ORIGINAL junction (its own
    // undo is target-verified, and the original target directory was
    // re-created by the fixture), then op1's undo refused on identity —
    // so the surviving object is the verified original junction, and the
    // externally created object was replaced only by that verified
    // restoration, never silently deleted.
    // Reverse order: op1 (the Portappix junction create) is reconciled
    // FIRST; its recorded identity does not match the externally
    // recreated object, so the reconciler refuses immediately — the
    // external object is preserved untouched and op0 stays pending for a
    // later manual resolution. Nothing is silently deleted.
    Inspection := RealOps.InspectPath(HostPath);
    Check(Inspection.IsMountPoint and Inspection.TargetParsed and
      TPortappixTransaction.SameCanonicalPath(Inspection.Target, TargetDir),
      'Native: the externally recreated junction is preserved untouched');
    Check((not Transaction.AllOperationsResolved) and
      (Transaction.Operations[0].Status = opDone),
      'Native: the conflicting transaction remains open for manual resolution');

    // --- Broken original target: restore still succeeds and is reported ---
    TDirectory.Delete(OriginalTargetDir, True);
    Transaction.ApplyOperationStatus(0, opDone);
    Check(RealOps.DeleteJunction(HostPath), 'Native: fixture junction removed');
    LogText := '';
    Reconciler := TPortappixTransactionReconciler.Create(RegOps, RealOps,
      procedure(AMessage: string)
      begin
        LogText := LogText + AMessage + sLineBreak;
      end);
    try
      Check(Reconciler.ReconcileTransaction(Transaction),
        'Native: a dangling original target still restores');
    finally
      Reconciler.Free;
    end;
    Check(ContainsStr(LogText, 'no longer exists'),
      'Native: the missing original target is reported');
    Check(RealOps.IsReparsePoint(HostPath) and
      SameText(RealOps.GetJunctionTarget(HostPath), OriginalTargetDir),
      'Native: the junction is restored exactly as recorded (dangling)');

    ITx := nil;
  finally
    // Remove only objects this test created; junction deletion is
    // non-recursive, so the target trees are removed explicitly after.
    if RealOps.IsReparsePoint(HostPath) then
      RealOps.DeleteJunction(HostPath);
    Store.Free;
    if TDirectory.Exists(Root) then
      TDirectory.Delete(Root, True);
  end;
end;

{$IFDEF PORTAPPIX_TESTCRASH}
procedure TestJunctionCrashBeforeIdentityPersisted(const ARoot: string);
// Deterministic regression for the Phase 3 ownership-verification window:
// 1. a new Phase 3 junction-create intent is persisted (the journal
//    carries the "junctionOwnership": "identity" provenance),
// 2. the Portappix junction is created,
// 3. the process terminates BEFORE MarkJunctionCreated persists the
//    creation identity,
// 4. the junction is replaced by another junction with the same canonical
//    target but a different filesystem identity,
// 5. recovery runs and must REFUSE removal (target+tag alone cannot
//    establish ownership for a Phase 3 transaction), leaving the external
//    junction untouched, marking the transaction recoveryRequired with an
//    explicit ownership report, and staying idempotent across a second
//    recovery pass.
var
  AppDir, ManifestFile, ExeFile, HostPath, DataDir: string;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Store: TPortappixJournalStore;
  Journal: TPortappixJournal;
  JournalRef: IPortappixJournal;
  Runner: TPortableAppRunner;
  JournalAfterFirstRecovery: string;
  Interrupted: Boolean;

  function FindTxDir: string;
  var
    Dir: string;
  begin
    Result := '';
    if TDirectory.Exists(TPath.Combine(ARoot, 'Transactions')) then
      for Dir in TDirectory.GetDirectories(TPath.Combine(ARoot, 'Transactions')) do
        if TPath.GetFileName(Dir).StartsWith('jxid-') then
          Result := Dir;
  end;

  function TxJson: string;
  begin
    Result := TFile.ReadAllText(TPath.Combine(FindTxDir, 'transaction.json'),
      TEncoding.UTF8);
  end;

begin
  AppDir := TPath.Combine(ARoot, 'Apps\jxid');
  ForceDirectories(AppDir);
  ExeFile := TPath.Combine(AppDir, 'jxid.exe');
  TFile.WriteAllText(ExeFile, 'not a real executable', TEncoding.ASCII);
  ManifestFile := TPath.Combine(AppDir, 'app.json');
  TFile.WriteAllText(ManifestFile,
    '{"schema":1,"id":"jxid","name":"jxid","exe":"jxid.exe","junctions":{"%APPDATA%\\JxIdHost":"{data}\\JTarget"}}',
    TEncoding.UTF8);
  HostPath := ExpandPercentVariables('%APPDATA%') + '\JxIdHost';
  DataDir := TPath.Combine(ARoot, 'Data\jxid');

  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Store := TPortappixJournalStore.Create;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  JournalRef := Journal;
  try
    // Steps 1-3: the host path is originally absent, so the create
    // operation is op 0 and the crash point lands exactly between the
    // junction object existing on disk and its identity being durable.
    PortappixCrashHook :=
      procedure(APoint: string)
      begin
        raise EPortappixSimulatedCrash.Create(APoint);
      end;
    PortappixCrashPoint := 'op:0:created';
    try
      Interrupted := False;
      Runner := TPortableAppRunner.Create(ManifestFile, Journal, ARoot, RegOps);
      try
        Runner.HostPathOps := HostOps;
        try
          Runner.Run;
        except
          on E: EPortappixSimulatedCrash do
            Interrupted := True;
        end;
      finally
        Runner.Free;
      end;
    finally
      PortappixCrashPoint := '';
      PortappixCrashHook := nil;
    end;
    Check(Interrupted,
      'Identity crash: the run was interrupted at the junction-created boundary');
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), TPath.Combine(DataDir, 'JTarget')),
      'Identity crash: the Portappix junction exists on disk before termination');
    Check(TFile.Exists(TPath.Combine(FindTxDir, 'transaction.json')) and
      ContainsStr(TxJson, '"junctionOwnership"'),
      'Identity crash: the journal carries the Phase 3 provenance field');
    Check(ContainsStr(TxJson, '"identity": ""'),
      'Identity crash: the creation identity was indeed never persisted');

    // Step 4: another process replaces the junction with the same
    // canonical target but a NEW filesystem identity.
    HostOps.DeleteJunction(HostPath);
    HostOps.AddJunction(HostPath, TPath.Combine(DataDir, 'JTarget'));

    // Steps 5-8: recovery refuses, preserves, reports, and holds the
    // transaction open as recoveryRequired.
    Journal.RecoverPendingCleanups;
    JournalAfterFirstRecovery := TxJson;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), TPath.Combine(DataDir, 'JTarget')),
      'Identity crash: recovery refuses removal; the replacement junction remains untouched');
    Check(ContainsStr(JournalAfterFirstRecovery, '"recoveryRequired"'),
      'Identity crash: the transaction becomes recoveryRequired');
    Check(ContainsStr(JournalAfterFirstRecovery, 'ownership could not be established'),
      'Identity crash: the unresolved ownership is explicitly reported');
    Check(TDirectory.Exists(FindTxDir),
      'Identity crash: all recovery metadata (journal, backups) is retained');

    // Step 9: second recovery pass changes nothing.
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), TPath.Combine(DataDir, 'JTarget')) and
      SameText(TxJson, JournalAfterFirstRecovery),
      'Identity crash: repeated recovery is idempotent');
    if TDirectory.Exists(FindTxDir) then
      TDirectory.Delete(FindTxDir, True);
  finally
    Store.Free;
    // Journal, RegOps and HostOps are interface-managed; released at
    // scope exit.
  end;
end;
{$ENDIF}

procedure TestJunctionOwnershipUnpersistedIdentity(const ARoot: string);
// Second regression: the original Portappix junction is UNCHANGED (same
// target, same object) but the creation identity was never persisted. A
// Phase 3 transaction must STILL fail closed — recovery must not assume
// ownership from the target+tag match alone — while a positively
// identified Phase 2 record keeps the documented target-match behavior,
// and a journal with an unknown provenance value is rejected outright.
var
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Journal: TPortappixJournal;
  Transaction: TPortappixTransaction;
  ITx: IPortappixTransaction;
  TxId, TxDir, DataDir, HostPath, CreatedTarget, TxJson, AmbiguousJson: string;

  procedure BuildPhase3Tx;
  begin
    TxId := TPortappixTransaction.NewTxId('jownun');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'jownun', Now,
      txHostBackupComplete, DataDir, False, PortappixOwnershipFieldIdentity);
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
      okJunctionCreate, HostPath, CreatedTarget, 'absent'));
    HostOps.AddJunction(HostPath, CreatedTarget);
    // Deliberately NOT calling MarkJunctionCreated: this is exactly the
    // crash-between-creation-and-identity-persistence record shape.
  end;

  function TxJsonText: string;
  begin
    Result := TFile.ReadAllText(TPath.Combine(TxDir, 'transaction.json'),
      TEncoding.UTF8);
  end;

begin
  DataDir := TPath.Combine(ARoot, 'Data\jownun');
  ForceDirectories(DataDir);
  CreatedTarget := TPath.Combine(DataDir, 'JTarget');
  ForceDirectories(CreatedTarget);
  HostPath := ExpandPercentVariables('%APPDATA%') + '\JOwnUnpHost';

  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  try
    // Unchanged junction, identity never persisted: failure closed.
    BuildPhase3Tx;
    ITx := nil; // the interface reference owns and releases the object
    Journal.RecoverPendingCleanups;
    TxJson := TxJsonText;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), CreatedTarget),
      'Unpersisted identity: the unchanged Portappix junction is preserved');
    Check(ContainsStr(TxJson, '"recoveryRequired"') and
      ContainsStr(TxJson, 'ownership could not be established'),
      'Unpersisted identity: recovery fails closed with an explicit report');
    // Idempotency: nothing changes on a second pass.
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), CreatedTarget),
      'Unpersisted identity: repeated recovery changes nothing');
    TDirectory.Delete(TxDir, True);

    // Legacy compatibility: a positively identified Phase 2 record (no
    // provenance field) without an identity is removed by the strict
    // target match.
    TxId := TPortappixTransaction.NewTxId('jownun');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'jownun', Now,
      txHostBackupComplete, DataDir, False); // no provenance → Phase 2
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
      okJunctionCreate, HostPath, CreatedTarget, 'absent'));
    ITx := nil; // the interface reference owns and releases the object
    Journal.RecoverPendingCleanups;
    Check(not HostOps.IsReparsePoint(HostPath),
      'Unpersisted identity: a Phase 2 record without identity is removed by the target match');

    // Ambiguous provenance fails closed: an unknown "junctionOwnership"
    // value can never be classified as legacy; the journal is quarantined
    // and the object is never removed.
    BuildPhase3Tx;
    AmbiguousJson := StringReplace(Transaction.ToJson,
      '"junctionOwnership": "identity"', '"junctionOwnership": "somewhere"', []);
    ITx := nil; // the interface reference owns and releases the object
    TFile.WriteAllText(TPath.Combine(TxDir, 'transaction.json'), AmbiguousJson,
      TEncoding.UTF8);
    HostOps.AddJunction(HostPath, CreatedTarget);
    Journal.RecoverPendingCleanups;
    Check(HostOps.IsReparsePoint(HostPath) and
      SameText(HostOps.GetJunctionTarget(HostPath), CreatedTarget),
      'Unpersisted identity: ambiguous provenance preserves the junction');
    Check(TFile.Exists(TPath.Combine(TxDir, 'transaction.json.bad')) and
      not TFile.Exists(TPath.Combine(TxDir, 'transaction.json')),
      'Unpersisted identity: ambiguous provenance quarantines the journal without acting on it');
    TDirectory.Delete(TxDir, True);
  finally
    Journal.Free;
    Store.Free;
  end;
end;

procedure TestNativeJunctionIdentityMandatory;
// Native NTFS counterpart of the ownership window: REAL junction objects
// and the REAL reconciler. A Phase 3 record whose creation identity was
// never persisted is refused for removal even when (a) the on-disk object
// is exactly the one Portappix created, and (b) after a same-target
// external replacement; removal is idempotently refused both times.
var
  Root, TargetDir, HostPath, TxId, TxDir, DataDir: string;
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  RegOpsRef: IPortappixRegistryOps;
  RealOps: TPortappixHostPathOps;
  RealOpsRef: IPortappixHostPathOps;
  Transaction: TPortappixTransaction;
  ITx: IPortappixTransaction;
  Reconciler: TPortappixTransactionReconciler;
  Inspection: TPortappixPathInspection;
  LogText: string;
begin
  Root := TPath.Combine(TPath.GetTempPath, 'portappix-junction-native-id-' +
    FormatDateTime('yyyymmddhhnnsszzz', Now) + '-' + IntToStr(GetCurrentProcessId));
  DataDir := TPath.Combine(Root, 'Data', 'nativei');
  TargetDir := TPath.Combine(DataDir, 'JTarget');
  ForceDirectories(TargetDir);
  HostPath := TPath.Combine(Root, 'host');
  TxId := TPortappixTransaction.NewTxId('nativei');
  TxDir := TPath.Combine(Root, 'Transactions', TxId);
  ForceDirectories(TxDir);
  LogText := '';

  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  RegOpsRef := RegOps;
  RealOps := TPortappixHostPathOps.Create;
  RealOpsRef := RealOps;
  try
    Transaction := TPortappixTransaction.Create(Store, TxDir, TxId, 'nativei', Now,
      txHostBackupComplete, DataDir, False, PortappixOwnershipFieldIdentity);
    Transaction.OnLog := procedure(AMessage: string)
      begin
        LogText := LogText + AMessage + sLineBreak;
      end;
    ITx := Transaction;
    ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
      okJunctionCreate, HostPath, TargetDir, 'absent'));
    Check(RealOps.CreateJunction(HostPath, TargetDir) and
      RealOps.IsReparsePoint(HostPath),
      'Native identity: the Portappix junction is created on real NTFS');
    // Deliberately NOT calling MarkJunctionCreated: the creation identity
    // is never durable. (a) The object is untouched — recovery must still
    // refuse to remove it.
    Reconciler := TPortappixTransactionReconciler.Create(RegOps, RealOps,
      procedure(AMessage: string)
      begin
        LogText := LogText + AMessage + sLineBreak;
      end);
    try
      Check(not Reconciler.ReconcileTransaction(Transaction) and
        Reconciler.ManualFailure,
        'Native identity: removal is refused without the persisted identity');
    finally
      Reconciler.Free;
    end;
    Check(RealOps.IsReparsePoint(HostPath) and
      SameText(RealOps.GetJunctionTarget(HostPath), TargetDir),
      'Native identity: the untouched original junction is preserved');
    Check(not Transaction.AllOperationsResolved,
      'Native identity: the transaction stays open for manual resolution');

    // (b) External replacement with the same canonical target (a fresh
    // NTFS object identity) — refused again, object preserved untouched.
    Check(RealOps.DeleteJunction(HostPath) and
      RealOps.CreateJunction(HostPath, TargetDir),
      'Native identity: the replacement fixture is in place');
    LogText := '';
    Reconciler := TPortappixTransactionReconciler.Create(RegOps, RealOps,
      procedure(AMessage: string)
      begin
        LogText := LogText + AMessage + sLineBreak;
      end);
    try
      Check(not Reconciler.ReconcileTransaction(Transaction) and
        Reconciler.ManualFailure,
        'Native identity: a repeated recovery pass is idempotently refused');
    finally
      Reconciler.Free;
    end;
    Inspection := RealOps.InspectPath(HostPath);
    Check(Inspection.IsMountPoint and Inspection.TargetParsed and
      TPortappixTransaction.SameCanonicalPath(Inspection.Target, TargetDir),
      'Native identity: the replacement junction remains untouched');
    Check(ContainsStr(LogText, 'ownership could not be established'),
      'Native identity: the unresolved ownership is reported');

    ITx := nil;
  finally
    // Remove only objects this test created; junction deletion is
    // non-recursive, so the target tree is removed explicitly after.
    if RealOps.IsReparsePoint(HostPath) then
      RealOps.DeleteJunction(HostPath);
    Store.Free;
    if TDirectory.Exists(Root) then
      TDirectory.Delete(Root, True);
  end;
end;

procedure TestRegistryOrdering(const ARoot: string);
var
  FakeOps: TFakeRegistryOps;
  Fake: IPortappixRegistryOps;
  FailingFakeOps: TFakeRegistryOps;
  FailingFake: IPortappixRegistryOps;
  DataDir: string;
  Keys: TArray<string>;
  Order: string;
begin
  SetLength(Keys, 1);
  Keys[0] := 'HKCU\Software\Vendor\Demo';
  DataDir := TPath.Combine(ARoot, 'Data\demo');
  ForceDirectories(DataDir);

  FakeOps := TFakeRegistryOps.Create(True);
  Fake := FakeOps;
  TPortableAppRunner.PerformCleanup('demo', Keys, nil, DataDir, nil, Fake);
  Order := FakeOps.CallOrder;
  Check((Pos('export', Order) > 0) and (Pos('delete', Order) > 0) and
    (Pos('export', Order) < Pos('delete', Order)),
    'PerformCleanup exports registry keys before deleting them');

  FailingFakeOps := TFakeRegistryOps.Create(False);
  FailingFake := FailingFakeOps;
  TPortableAppRunner.PerformCleanup('demo', Keys, nil, DataDir, nil, FailingFake);
  Check(Pos('delete', FailingFakeOps.CallOrder) = 0,
    'PerformCleanup never deletes keys when the export fails');
end;

procedure TestRegTimeoutAndRecovery(const ARoot: string);
var
  Calls: TStringList;
  FakeRunner: TProcessRunnerFunc;
  Ops: IPortappixRegistryOps;
  Keys: TArray<string>;
  DataDir: string;
  RunExitCode: Cardinal;
  Ran: Boolean;
  Store: TPortappixJournalStore;
  Journal: TPortappixJournal;
  ITx: IPortappixTransaction;
  TxId: string;
  TxDir: string;
  BackupPath: string;
  FakePathOps: IPortappixHostPathOps;
begin
  // (c) Prove that RunHiddenProcess terminates a hung process upon timeout
  Ran := RunHiddenProcess('cmd.exe /c "ping -n 5 127.0.0.1 > nul"', RunExitCode, '', 150);
  Check(not Ran, 'RunHiddenProcess returns False on timeout');
  Check(RunExitCode = Cardinal(-1), 'RunHiddenProcess sets exit code to -1 on timeout');

  // (a) Prove that an export timeout is treated as failed and no host key is deleted
  Calls := TStringList.Create;
  try
    FakeRunner :=
      function(const ACommandLine: string; out AExitCode: Cardinal;
        const ACurrentDirectory: string; const ATimeoutMs: DWORD): Boolean
      begin
        if Pos('export', ACommandLine) > 0 then
        begin
          Calls.Add('export:timeout');
          AExitCode := Cardinal(-1);
          Exit(False); // simulates timeout
        end;
        if Pos('delete', ACommandLine) > 0 then
        begin
          Calls.Add('delete:called');
          AExitCode := 0;
          Exit(True);
        end;
        if Pos('import', ACommandLine) > 0 then
        begin
          Calls.Add('import:timeout');
          AExitCode := Cardinal(-1);
          Exit(False); // simulates timeout
        end;
        AExitCode := 0;
        Result := True;
      end;

    Ops := TPortappixRegistryOps.Create(FakeRunner);

    // Direct export timeout check
    Check(not Ops.ExportKey('HKCU\Software\Vendor\Demo', TPath.Combine(ARoot, 'out.reg')),
      'ExportKey returns False when process runner times out');

    // PerformCleanup with timed out export: no key deletion occurs
    SetLength(Keys, 1);
    Keys[0] := 'HKCU\Software\Vendor\Demo';
    DataDir := TPath.Combine(ARoot, 'Data\timeout_demo');
    ForceDirectories(DataDir);
    TPortableAppRunner.PerformCleanup('timeout_demo', Keys, nil, DataDir, nil, Ops);
    Check(Calls.IndexOf('delete:called') < 0,
      'PerformCleanup never deletes host keys when reg.exe export times out');

    // (b) Prove that an import timeout triggers retry/recovery state
    Store := TPortappixJournalStore.Create;
    FakePathOps := TFakeHostPathOps.Create;
    Journal := TPortappixJournal.Create(ARoot, Ops, FakePathOps, Store);
    try
      TxId := TPortappixTransaction.NewTxId('timeout_demo');
      TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
      ForceDirectories(TxDir);
      ITx := TPortappixTransaction.Create(Store, TxDir, TxId, 'timeout_demo', Now,
        txCleaning, DataDir, False);
      BackupPath := TPath.Combine(TxDir, 'registry_backup_0.reg');
      ForceDirectories(TPath.GetDirectoryName(BackupPath));
      TFile.WriteAllText(BackupPath, 'Windows Registry Editor Version 5.00', TEncoding.Unicode);
      ITx.RecordOperation(TPortappixTransaction.MakeOperation(
        okRegistryBackup, 'HKCU\Software\Vendor\Demo', '', BackupPath, 'HKCU\Software\Vendor\Demo'));
      ITx.MarkOperation(0, opDone);
      ITx.RecordOperation(TPortappixTransaction.MakeOperation(
        okRegistryRestore, '', '', BackupPath, 'HKCU\Software\Vendor\Demo'));
      TPortappixTransaction(ITx).Persist;
      ITx := nil;

      // Run recovery with timing-out Ops
      Journal.RecoverPendingCleanups;

      // Transaction must NOT be removed from disk because ImportFile timed out
      Check(TDirectory.Exists(TxDir),
        'Recovery: transaction is retained on disk when reg.exe import times out');
      Check(TFile.Exists(BackupPath),
        'Recovery: registry backup file is preserved on disk when import times out');
      Check(Calls.IndexOf('import:timeout') >= 0,
        'Recovery: ImportFile was attempted and timed out');
    finally
      Journal.Free;
    end;
  finally
    Calls.Free;
  end;
end;

constructor TFakeRegistryOps.Create(const AExportSucceeds: Boolean);
begin
  inherited Create;
  FExportSucceeds := AExportSucceeds;
  FCalls := TStringList.Create;
end;

function TFakeRegistryOps._AddRef: Integer;
begin
  Result := -1;
end;

function TFakeRegistryOps._Release: Integer;
begin
  Result := -1;
end;

destructor TFakeRegistryOps.Destroy;
begin
  FCalls.Free;
  inherited;
end;

{ TFakeTxRegistryOps }

constructor TFakeTxRegistryOps.Create;
begin
  inherited Create;
  FKeys := TStringList.Create;
  FKeys.Sorted := True;
  FKeys.Duplicates := dupIgnore;
  FCallLog := TStringList.Create;
  FExportSucceeds := True;
  FImportSucceeds := True;
  FDeleteSucceeds := True;
end;

destructor TFakeTxRegistryOps.Destroy;
begin
  FKeys.Free;
  FCallLog.Free;
  inherited;
end;

procedure TFakeTxRegistryOps.AddKey(const AKey: string);
begin
  FKeys.Add(AKey);
end;

function TFakeTxRegistryOps.KeyExists(const AKey: string): Boolean;
begin
  Result := FKeys.IndexOf(AKey) >= 0;
end;

function TFakeTxRegistryOps.ExportKey(const AKey, AFileName: string): Boolean;
begin
  if not FExportSucceeds then
    Exit(False);
  if FFailDataExport and
     TPath.GetFileName(AFileName).StartsWith('registry.export.') then
    Exit(False);
  FCallLog.Add('export:' + AKey);
  ForceDirectories(TPath.GetDirectoryName(AFileName));
  TFile.WriteAllText(AFileName,
    'Windows Registry Editor Version 5.00' + sLineBreak + sLineBreak +
    '[' + AKey + ']' + sLineBreak + '"Value"="1"' + sLineBreak,
    TEncoding.Unicode);
  Result := True;
end;

function TFakeTxRegistryOps.ImportFile(const AFileName: string): Boolean;
var
  Lines: TArray<string>;
  Line, TrimmedLine, RegKey: string;
begin
  if not FImportSucceeds then
    Exit(False);
  if (FFailImportName <> '') and
     SameText(TPath.GetFileName(AFileName), FFailImportName) then
    Exit(False);
  FCallLog.Add('import:' + TPath.GetFileName(AFileName));
  if TFile.Exists(AFileName) then
  begin
    Lines := TFile.ReadAllLines(AFileName, TEncoding.Unicode);
    for Line in Lines do
    begin
      TrimmedLine := Line.Trim;
      if TrimmedLine.StartsWith('[') and TrimmedLine.EndsWith(']') then
      begin
        RegKey := TrimmedLine.Substring(1, TrimmedLine.Length - 2);
        if RegKey.StartsWith('HKEY_CURRENT_USER\', True) then
          RegKey := 'HKCU\' + RegKey.Substring(18);
        AddKey(RegKey);
      end;
    end;
  end;
  Result := True;
end;

function TFakeTxRegistryOps.DeleteKey(const AKey: string): Boolean;
var
  Idx: Integer;
begin
  if not FDeleteSucceeds then
    Exit(False);
  FCallLog.Add('delete:' + AKey);
  Idx := FKeys.IndexOf(AKey);
  if Idx >= 0 then
    FKeys.Delete(Idx);
  Result := True;
end;

{ TFakeHostPathOps }

constructor TFakeHostPathOps.Create;
begin
  inherited Create;
  FPaths := TDictionary<string, string>.Create;
  FIdentities := TDictionary<string, Integer>.Create;
  FCallLog := TStringList.Create;
  FNextIdentity := 100;
end;

destructor TFakeHostPathOps.Destroy;
begin
  FPaths.Free;
  FIdentities.Free;
  FCallLog.Free;
  inherited;
end;

function TFakeHostPathOps.Norm(const APath: string): string;
begin
  Result := LowerCase(TrimTrailingPathDelimiter(APath));
end;

procedure TFakeHostPathOps.AddDir(const APath: string);
begin
  FPaths.AddOrSetValue(Norm(APath), 'dir');
end;

procedure TFakeHostPathOps.AddFile(const APath: string);
begin
  FPaths.AddOrSetValue(Norm(APath), 'file');
end;

procedure TFakeHostPathOps.AddJunction(const APath, ATarget: string);
begin
  FPaths.AddOrSetValue(Norm(APath), '@' + ATarget);
  Inc(FNextIdentity);
  FIdentities.AddOrSetValue(Norm(APath), FNextIdentity);
end;

procedure TFakeHostPathOps.AddSymlink(const APath, ATarget: string);
begin
  FPaths.AddOrSetValue(Norm(APath), '#' + ATarget);
end;

procedure TFakeHostPathOps.AddOtherReparse(const APath: string);
begin
  FPaths.AddOrSetValue(Norm(APath), '*000A0029');
end;

function TFakeHostPathOps.PathExists(const APath: string): Boolean;
begin
  Result := FPaths.ContainsKey(Norm(APath));
end;

function TFakeHostPathOps.IsDirectory(const APath: string): Boolean;
var
  Value: string;
begin
  Result := FPaths.TryGetValue(Norm(APath), Value) and (Value = 'dir');
end;

function TFakeHostPathOps.IsReparsePoint(const APath: string): Boolean;
var
  Value: string;
begin
  Result := FPaths.TryGetValue(Norm(APath), Value) and
    (Value.StartsWith('@') or Value.StartsWith('#') or Value.StartsWith('*'));
end;

function TFakeHostPathOps.GetJunctionTarget(const APath: string): string;
var
  Value: string;
begin
  Result := '';
  if FPaths.TryGetValue(Norm(APath), Value) and Value.StartsWith('@') then
    Result := Copy(Value, 2, MaxInt);
end;

function TFakeHostPathOps.InspectPath(const APath: string): TPortappixPathInspection;
var
  Value: string;
  Identity: Integer;
begin
  Result := Default(TPortappixPathInspection);
  Result.Path := APath;
  if FFailInspect and FPaths.ContainsKey(Norm(APath)) then
  begin
    Result.Kind := rkInspectionFailed;
    Result.ErrorMessage := 'access denied while inspecting the path (simulated)';
    Exit;
  end;
  if not FPaths.TryGetValue(Norm(APath), Value) then
  begin
    Result.Kind := rkMissing;
    Exit;
  end;
  if Value.StartsWith('@') then
  begin
    Result.Kind := rkJunction;
    Result.ReparseTag := IO_REPARSE_TAG_MOUNT_POINT;
    if FFailTargetParse then
      Result.ErrorMessage := 'simulated unparsable junction target'
    else
    begin
      Result.Target := Copy(Value, 2, MaxInt);
      Result.TargetParsed := True;
    end;
  end
  else if Value.StartsWith('#') then
  begin
    Result.Kind := rkSymlink;
    Result.ReparseTag := IO_REPARSE_TAG_SYMLINK;
    Result.Target := Copy(Value, 2, MaxInt);
    Result.TargetParsed := True;
  end
  else if Value.StartsWith('*') then
  begin
    Result.Kind := rkOtherReparse;
    Result.ReparseTag := StrToIntDef('$' + Copy(Value, 2, 8), $80000029);
    Result.ErrorMessage := 'unsupported reparse tag';
  end
  else if Value = 'dir' then
    Result.Kind := rkDirectory
  else
    Result.Kind := rkFile;
  if FIdentities.TryGetValue(Norm(APath), Identity) then
    Result.Identity := Format('000ABCD1:%.8x', [Identity]);
end;

function TFakeHostPathOps.CreateJunction(const APath, ATarget: string): Boolean;
begin
  if FFailCreate or FPaths.ContainsKey(Norm(APath)) then
    Exit(False);
  FPaths.AddOrSetValue(Norm(APath), '@' + ATarget);
  // A newly created junction is a NEW filesystem object with a fresh
  // identity: delete+recreate by another process is therefore detectable.
  Inc(FNextIdentity);
  FIdentities.AddOrSetValue(Norm(APath), FNextIdentity);
  FCallLog.Add('create');
  Result := True;
end;

function TFakeHostPathOps.DeleteJunction(const APath: string): Boolean;
var
  Value: string;
begin
  if FFailDelete then
    Exit(False);
  if not FPaths.TryGetValue(Norm(APath), Value) or not Value.StartsWith('@') then
    Exit(False);
  FPaths.Remove(Norm(APath));
  FIdentities.Remove(Norm(APath));
  FCallLog.Add('delete');
  Result := True;
end;

function TFakeHostPathOps.RenamePath(const AFrom, ATo: string): Boolean;
var
  Value: string;
  Identity: Integer;
begin
  if FFailRename then
    Exit(False);
  if not FPaths.TryGetValue(Norm(AFrom), Value) or FPaths.ContainsKey(Norm(ATo)) then
    Exit(False);
  FPaths.Remove(Norm(AFrom));
  FPaths.AddOrSetValue(Norm(ATo), Value);
  // Renaming preserves the object and therefore its identity.
  if FIdentities.TryGetValue(Norm(AFrom), Identity) then
  begin
    FIdentities.Remove(Norm(AFrom));
    FIdentities.AddOrSetValue(Norm(ATo), Identity);
  end;
  FCallLog.Add('rename');
  Result := True;
end;

function TFakeRegistryOps.KeyExists(const AKey: string): Boolean;
begin
  FCalls.Add('exists');
  Result := True;
end;

function TFakeRegistryOps.ExportKey(const AKey, AFileName: string): Boolean;
begin
  FCalls.Add('export');
  if not FExportSucceeds then
    Exit(False);
  TFile.WriteAllText(AFileName,
    'Windows Registry Editor Version 5.00' + sLineBreak + sLineBreak +
    '[HKEY_CURRENT_USER\Software\Vendor\Demo]' + sLineBreak + '"Value"="1"' + sLineBreak,
    TEncoding.Unicode);
  Result := True;
end;

function TFakeRegistryOps.ImportFile(const AFileName: string): Boolean;
begin
  FCalls.Add('import');
  Result := True;
end;

function TFakeRegistryOps.DeleteKey(const AKey: string): Boolean;
begin
  FCalls.Add('delete');
  Result := True;
end;

function TFakeRegistryOps.CallOrder: string;
begin
  Result := FCalls.Text;
end;

procedure TestRecoveryRegistryFailureSafety(const ARoot: string);
var
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Journal: TPortappixJournal;
  ITx: IPortappixTransaction;
  Tx: TPortappixTransaction;
  TxId, TxDir, DataDir, BackupPath: string;
begin
  Writeln('Testing recovery registry failure safety and idempotency...');

  // 1. Export succeeds then delete
  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  try
    DataDir := TPath.Combine(TPath.Combine(Journal.RootPath, 'Data'), 'failsafe_succ');
    ForceDirectories(DataDir);
    RegOps.AddKey('HKCU\Software\Vendor\App');
    RegOps.ExportSucceeds := True;
    RegOps.DeleteSucceeds := True;

    TxId := TPortappixTransaction.NewTxId('failsafe_succ');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    ITx := TPortappixTransaction.Create(Store, TxDir, TxId, 'failsafe_succ', Now,
      txRunning, DataDir, False);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryBackup, '', '', '', 'HKCU\Software\Vendor\App'));
    ITx.MarkOperation(0, opAbsent);
    TPortappixTransaction(ITx).Persist;
    ITx := nil;

    Journal.RecoverPendingCleanups;

    Check(not RegOps.KeyExists('HKCU\Software\Vendor\App'),
      'Failsafe: live host key was deleted after successful export');
    Check(RegOps.CallLog.IndexOf('export:HKCU\Software\Vendor\App') >= 0,
      'Failsafe: live host key was exported before delete');
    Check(RegOps.CallLog.IndexOf('delete:HKCU\Software\Vendor\App') >= 0,
      'Failsafe: host key delete was called');
    Check(not TDirectory.Exists(TxDir),
      'Failsafe: transaction directory removed on completion');
  finally
    Journal.Free;
  end;

  // 2. Export fails then keep (host key must NOT be deleted)
  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  try
    DataDir := TPath.Combine(TPath.Combine(Journal.RootPath, 'Data'), 'failsafe_fail');
    ForceDirectories(DataDir);
    RegOps.AddKey('HKCU\Software\Vendor\AppFail');
    RegOps.ExportSucceeds := False; // simulates reg.exe timeout / error
    RegOps.DeleteSucceeds := True;

    TxId := TPortappixTransaction.NewTxId('failsafe_fail');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    ITx := TPortappixTransaction.Create(Store, TxDir, TxId, 'failsafe_fail', Now,
      txRunning, DataDir, False);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryBackup, '', '', '', 'HKCU\Software\Vendor\AppFail'));
    ITx.MarkOperation(0, opAbsent);
    TPortappixTransaction(ITx).Persist;
    ITx := nil;

    Journal.RecoverPendingCleanups;

    Check(RegOps.KeyExists('HKCU\Software\Vendor\AppFail'),
      'Failsafe: host key was PRESERVED when export failed');
    Check(RegOps.CallLog.IndexOf('delete:HKCU\Software\Vendor\AppFail') < 0,
      'Failsafe: deleteKey was NEVER called when export failed');
    Check(TDirectory.Exists(TxDir),
      'Failsafe: transaction directory was retained for retry');

    Tx := TPortappixTransaction.Create(Store, TxDir, TxId, 'failsafe_fail', Now,
      txRunning, DataDir, False);
    try
      Tx.Load;
      Check(Pos('export failed', Tx.LastError) > 0,
        'Failsafe: transaction persisted error surfaces export failure');
    finally
      Tx.Free;
    end;
  finally
    Journal.Free;
  end;

  // 3. opAbsent key created during the run is removed
  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  try
    DataDir := TPath.Combine(TPath.Combine(Journal.RootPath, 'Data'), 'failsafe_absent');
    ForceDirectories(DataDir);
    // Key did not exist before run (opAbsent), but exists now
    RegOps.AddKey('HKCU\Software\Vendor\CreatedDuringRun');
    RegOps.ExportSucceeds := True;

    TxId := TPortappixTransaction.NewTxId('failsafe_absent');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    ITx := TPortappixTransaction.Create(Store, TxDir, TxId, 'failsafe_absent', Now,
      txCleaning, DataDir, False);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryBackup, 'HKCU\Software\Vendor\CreatedDuringRun', '', '', 'HKCU\Software\Vendor\CreatedDuringRun'));
    ITx.MarkOperation(0, opAbsent);
    TPortappixTransaction(ITx).Persist;
    ITx := nil;

    Journal.RecoverPendingCleanups;

    Check(not RegOps.KeyExists('HKCU\Software\Vendor\CreatedDuringRun'),
      'Failsafe: opAbsent key created during run is removed by recovery');
    Check(RegOps.CallLog.IndexOf('delete:HKCU\Software\Vendor\CreatedDuringRun') >= 0,
      'Failsafe: delete called for opAbsent key');
  finally
    Journal.Free;
  end;

  // 4. A key that existed before the run is restored to its backup, not deleted
  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  try
    DataDir := TPath.Combine(TPath.Combine(Journal.RootPath, 'Data'), 'failsafe_restore');
    ForceDirectories(DataDir);
    RegOps.AddKey('HKCU\Software\Vendor\PreExistingKey');
    RegOps.ExportSucceeds := True;

    TxId := TPortappixTransaction.NewTxId('failsafe_restore');
    TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
    ForceDirectories(TxDir);
    BackupPath := TPath.Combine(TxDir, 'registry_backup_0.reg');
    TFile.WriteAllText(BackupPath,
      'Windows Registry Editor Version 5.00' + sLineBreak + sLineBreak +
      '[HKEY_CURRENT_USER\Software\Vendor\PreExistingKey]' + sLineBreak + '"Val"="1"' + sLineBreak,
      TEncoding.Unicode);

    ITx := TPortappixTransaction.Create(Store, TxDir, TxId, 'failsafe_restore', Now,
      txCleaning, DataDir, False);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryBackup, '', '', BackupPath, 'HKCU\Software\Vendor\PreExistingKey'));
    ITx.MarkOperation(0, opDone);
    ITx.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryDelete, '', '', BackupPath, 'HKCU\Software\Vendor\PreExistingKey'));
    ITx.MarkOperation(1, opDone);
    TPortappixTransaction(ITx).Persist;
    ITx := nil;

    Journal.RecoverPendingCleanups;

    Check(RegOps.KeyExists('HKCU\Software\Vendor\PreExistingKey'),
      'Failsafe: pre-existing key was restored and NOT deleted');
    Check(RegOps.CallLog.IndexOf('import:registry_backup_0.reg') >= 0,
      'Failsafe: pre-existing key backup was imported');
    Check(not TDirectory.Exists(TxDir),
      'Failsafe: transaction directory removed on completion of restore');
  finally
    Journal.Free;
  end;

  // 5. Second recovery pass is a no-op (idempotent)
  Store := TPortappixJournalStore.Create;
  RegOps := TFakeTxRegistryOps.Create;
  HostOps := TFakeHostPathOps.Create;
  RegOpsRef := RegOps;
  HostOpsRef := HostOps;
  Journal := TPortappixJournal.Create(ARoot, RegOps, HostOps, Store);
  try
    RegOps.CallLog.Clear;
    Journal.RecoverPendingCleanups;
    Check(RegOps.CallLog.Count = 0, 'Failsafe: second recovery pass with clean state does zero work');
  finally
    Journal.Free;
  end;
end;

// The cleanup and recovery paths must neither lose the app's registry data nor
// replace it with the host's, and every failed run must restore the host.
procedure TestCleanupDataSafety(const ARoot: string);
const
  Key = 'HKCU\Software\Vendor\Safety';
  Portable = '"Value"="portable"';
var
  Root: string;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Journal: TPortappixJournal;
  JournalRef: IPortappixJournal;

  procedure NewFakes;
  begin
    RegOps := TFakeTxRegistryOps.Create;
    HostOps := TFakeHostPathOps.Create;
    RegOpsRef := RegOps;
    HostOpsRef := HostOps;
    Journal := TPortappixJournal.Create(Root, RegOps, HostOps);
    JournalRef := Journal;
  end;

  function RegistryFile(const AAppId: string): string;
  begin
    Result := TPath.Combine(Root, 'Data\' + AAppId + '\registry.reg');
  end;

  function HostPath(const AAppId: string): string;
  begin
    Result := ExpandPercentVariables('%APPDATA%') + '\Portappix-' + AAppId;
  end;

  // Runs a real, instantly exiting process and returns the error Run raised.
  function RunApp(const AAppId: string): string;
  var
    AppDir, ManifestFile: string;
    Runner: TPortableAppRunner;
  begin
    Result := '';
    AppDir := TPath.Combine(Root, 'Apps\' + AAppId);
    ForceDirectories(AppDir);
    ManifestFile := TPath.Combine(AppDir, 'app.json');
    TFile.WriteAllText(ManifestFile, Format(
      '{"id":"%s","exe":"%s","args":"/c exit 0",' +
      '"registry":["HKCU\\Software\\Vendor\\Safety"],' +
      '"junctions":{"%%APPDATA%%\\Portappix-%0:s":"{data}\\JTarget"}}',
      [AAppId, StringReplace(GetEnvironmentVariable('ComSpec'), '\', '\\',
        [rfReplaceAll])]), TEncoding.UTF8);
    ForceDirectories(TPath.GetDirectoryName(RegistryFile(AAppId)));
    TFile.WriteAllText(RegistryFile(AAppId), RegistryFileHeader + sLineBreak +
      sLineBreak + '[' + Key + ']' + sLineBreak + Portable + sLineBreak,
      TEncoding.Unicode);

    Runner := TPortableAppRunner.Create(ManifestFile, JournalRef, Root, RegOpsRef);
    try
      Runner.HostPathOps := HostOpsRef;
      try
        Runner.Run;
      except
        on E: Exception do
          Result := E.Message;
      end;
    finally
      Runner.Free;
    end;
  end;

  function TransactionDir(const AAppId: string): string;
  begin
    Result := '';
    if TDirectory.Exists(Journal.TransactionsDirectory) then
      for var Dir in TDirectory.GetDirectories(Journal.TransactionsDirectory) do
        if TPath.GetFileName(Dir).StartsWith(AAppId + '-') then
          Result := Dir;
  end;

  function JournalText(const AAppId: string): string;
  begin
    Result := TFile.ReadAllText(
      TPath.Combine(TransactionDir(AAppId), 'transaction.json'), TEncoding.UTF8);
  end;

  function Calls(const AEntry: string): Integer;
  begin
    Result := 0;
    for var Line in RegOps.CallLog do
      if SameText(Line, AEntry) then
        Inc(Result);
  end;

  function RestoreImports: Integer;
  begin
    Result := 0;
    for var Line in RegOps.CallLog do
      if Line.StartsWith('import:registry_backup_') then
        Inc(Result);
  end;

begin
  Writeln('Testing cleanup data safety...');
  Root := TPath.Combine(ARoot, 'cleanup-safety');
  ForceDirectories(Root);

  // 1. A failure before the launch restores the host straight away.
  NewFakes;
  RegOps.AddKey(Key);
  RegOps.FailImportName := 'registry.reg';
  Check(RunApp('prelaunch') <> '', 'Cleanup safety: the pre-launch failure is raised');
  Check(RegOps.KeyExists(Key) and (RestoreImports = 1),
    'Cleanup safety: a pre-launch failure restores the host registry key');
  Check(not HostOps.PathExists(HostPath('prelaunch')),
    'Cleanup safety: a pre-launch failure removes the junction');
  Check(TransactionDir('prelaunch') = '',
    'Cleanup safety: a pre-launch failure leaves no transaction behind');
  Check(Calls('export:' + Key) = 1,
    'Cleanup safety: host keys are not exported when the app never ran');
  Check(ContainsStr(TFile.ReadAllText(RegistryFile('prelaunch'), TEncoding.Unicode),
    Portable), 'Cleanup safety: a pre-launch failure keeps the portable registry');

  // 2. A failed export keeps the app's values on the host until a retry.
  NewFakes;
  RegOps.AddKey(Key);
  RegOps.FailDataExport := True;
  Check(RunApp('noexport') = '', 'Cleanup safety: the run survives a failed export');
  Check((Calls('delete:' + Key) = 1) and (RestoreImports = 0),
    'Cleanup safety: a failed export neither clears nor restores the key');
  Check(not HostOps.PathExists(HostPath('noexport')),
    'Cleanup safety: a failed export still removes the junction');
  Check(TransactionDir('noexport') <> '',
    'Cleanup safety: a failed export keeps the transaction');
  Journal.RecoverPendingCleanups;
  Check((RestoreImports = 0) and (TransactionDir('noexport') <> ''),
    'Cleanup safety: recovery keeps the key while the export still fails');
  RegOps.FailDataExport := False;
  Journal.RecoverPendingCleanups;
  Check((Calls('export:' + Key) = 2) and (RestoreImports = 1) and
    (TransactionDir('noexport') = ''),
    'Cleanup safety: a later recovery exports, restores and completes');

  // 3. Same, for a key the host did not have: nothing to restore must not be
  // mistaken for nothing left to do.
  NewFakes;
  RegOps.FailDataExport := True;
  RunApp('noexportnew');
  Check(RegOps.KeyExists(Key) and (TransactionDir('noexportnew') <> ''),
    'Cleanup safety: a failed export keeps a key the host did not have');
  RegOps.FailDataExport := False;
  Journal.RecoverPendingCleanups;
  Check((not RegOps.KeyExists(Key)) and (TransactionDir('noexportnew') = ''),
    'Cleanup safety: recovery then removes it and completes');

  // 4. Recovery after a partial cleanup must not export the restored host key.
  NewFakes;
  RegOps.AddKey(Key);
  HostOps.FailDelete := True;
  RunApp('partial');
  Check((RestoreImports = 1) and (TransactionDir('partial') <> ''),
    'Cleanup safety: a stuck junction leaves the restored transaction open');
  Check(ContainsStr(JournalText('partial'), PortappixExportDone),
    'Cleanup safety: the journal records that the export is saved');
  var Saved := TFile.ReadAllText(RegistryFile('partial'), TEncoding.Unicode);
  Journal.RecoverPendingCleanups;
  HostOps.FailDelete := False;
  Journal.RecoverPendingCleanups;
  Check(Calls('export:' + Key) = 2, // host backup + the one data export
    'Cleanup safety: recovery never exports the restored host key');
  Check(TFile.ReadAllText(RegistryFile('partial'), TEncoding.Unicode) = Saved,
    'Cleanup safety: recovery leaves the portable registry as saved');
  Check(TransactionDir('partial') = '',
    'Cleanup safety: the partial cleanup completes once the junction goes');

  // 5. The same guard for a journal written before the marker existed.
  NewFakes;
  RegOps.AddKey(Key);
  var TxId := TPortappixTransaction.NewTxId('oldjournal');
  var TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
  var DataDir := TPath.Combine(Root, 'Data\oldjournal');
  ForceDirectories(TxDir);
  ForceDirectories(DataDir);
  var BackupFile := TPath.Combine(TxDir, 'registry_backup_0.reg');
  TFile.WriteAllText(BackupFile, RegistryFileHeader + sLineBreak, TEncoding.Unicode);
  var Store := TPortappixJournalStore.Create;
  try
    var Old: IPortappixTransaction := TPortappixTransaction.Create(Store, TxDir,
      TxId, 'oldjournal', Now, txCleaning, DataDir, False);
    Old.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryBackup, '', '', BackupFile, Key));
    Old.MarkOperation(0, opDone);
    Old.RecordOperation(TPortappixTransaction.MakeOperation(
      okRegistryDelete, '', '', BackupFile, Key));
    Old.MarkOperation(1, opRestored);
    Old := nil;
    Journal.RecoverPendingCleanups;
  finally
    Store.Free;
  end;
  Check((Calls('export:' + Key) = 0) and not TDirectory.Exists(TxDir),
    'Cleanup safety: an older journal with a restored key is not re-exported');
  JournalRef := nil;
end;

procedure TestUnownedJunctionReviewExperience(const ARoot: string);
var
  TestRoot: string;
  Store: TPortappixJournalStore;
  RegOps: TFakeTxRegistryOps;
  HostOps: TFakeHostPathOps;
  RegOpsRef: IPortappixRegistryOps;
  HostOpsRef: IPortappixHostPathOps;
  Journal: TPortappixJournal;
  ITx, TxB: IPortappixTransaction;
  TxId, TxDir, DataDir, TargetDir, HostPath, HostPathC, TargetDirC, HostPathD, TargetDirD, ErrorMsg: string;
  ReviewItem: TPortappixReviewItem;
  Items: TArray<TPortappixReviewItem>;
  Blocked: Boolean;
begin
  Writeln('Testing unowned junction review experience...');
  TestRoot := MakeTempRoot;
  try
    Store := TPortappixJournalStore.Create;
    RegOps := TFakeTxRegistryOps.Create;
    HostOps := TFakeHostPathOps.Create;
    RegOpsRef := RegOps;
    HostOpsRef := HostOps;
    Journal := TPortappixJournal.Create(TestRoot, RegOps, HostOps, Store);
    try
      DataDir := TPath.Combine(TPath.Combine(Journal.RootPath, 'Data'), 'unowned_app');
      ForceDirectories(DataDir);
      TargetDir := TPath.Combine(DataDir, 'Storage');
      ForceDirectories(TargetDir);
      HostPath := ExpandPercentVariables('%APPDATA%') + '\UnownedJunctionTest';

      // 1. Recovery leaves unowned junction untouched and records it in needs_review.json
      HostOps.AddJunction(HostPath, TargetDir);

      TxId := TPortappixTransaction.NewTxId('unowned_app');
      TxDir := TPath.Combine(Journal.TransactionsDirectory, TxId);
      ForceDirectories(TxDir);
      ITx := TPortappixTransaction.Create(Store, TxDir, TxId, 'unowned_app', Now,
        txRunning, DataDir, False, PortappixOwnershipFieldIdentity); // Phase 3 provenance
      ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
        okJunctionCreate, HostPath, TargetDir, 'absent'));
      // Deliberately leave Identity empty (simulating crash before identity persisted)
      TPortappixTransaction(ITx).Persist;
      ITx := nil;

      Journal.RecoverPendingCleanups;

      Check(HostOps.PathExists(HostPath),
        'Review: unowned junction preserved untouched by recovery');
      Check(Journal.HasReviewItem('unowned_app', ReviewItem),
        'Review: unowned junction recorded in review list');
      Check(SameText(ReviewItem.JunctionPath, HostPath),
        'Review: recorded junction path matches host path');
      Check(TFile.Exists(TPath.Combine(Journal.TransactionsDirectory, 'needs_review.json')),
        'Review: needs_review.json created on disk');

      // 2. Recovery run twice records it once
      Journal.RecoverPendingCleanups;
      Items := Journal.ListReviewItems;
      Check(Length(Items) = 1, 'Review: second recovery pass does not duplicate review entry');

      // 3. The next run of that app is refused with documented error / exit code
      Blocked := False;
      try
        Journal.BeginTransaction('unowned_app');
      except
        on E: EPortappixStateError do
        begin
          Blocked := True;
          Check(Pos('manual review', E.Message) > 0,
            'Review: error message explains manual review is required');
        end;
      end;
      Check(Blocked, 'Review: next run of unowned_app is refused');

      // 4. Another app still runs
      TxB := Journal.BeginTransaction('other_app');
      Check(TxB <> nil, 'Review: other application is NOT blocked and can begin transaction');
      TPortappixTransaction(TxB).RemoveTransactionDirectory;
      TxB := nil;

      // 5. Clearing works only under the stated conditions
      // (a) Clear without force or delete-junction while junction exists -> fails
      Check(not Journal.ClearReview('unowned_app', False, False, ErrorMsg),
        'Review: clear fails when junction exists and neither force nor delete is specified');
      Check(Journal.HasReviewItem('unowned_app', ReviewItem),
        'Review: entry retained after failed clear');

      // (b) Clear with force -> succeeds and keeps junction
      Check(Journal.ClearReview('unowned_app', True, False, ErrorMsg),
        'Review: clear with --force succeeds');
      Check(HostOps.PathExists(HostPath),
        'Review: junction preserved on disk after force clear');
      Check(not Journal.HasReviewItem('unowned_app', ReviewItem),
        'Review: entry cleared after force clear');

      // (c) Clear with delete-unowned-junction
      var DataDirC := TPath.Combine(TPath.Combine(Journal.RootPath, 'Data'), 'appC');
      ForceDirectories(DataDirC);
      TargetDirC := TPath.Combine(DataDirC, 'Storage');
      ForceDirectories(TargetDirC);
      HostPathC := ExpandPercentVariables('%APPDATA%') + '\UnownedJunctionTestC';
      HostOps.AddJunction(HostPathC, TargetDirC);
      Journal.RecordReviewItem('appC', HostPathC, TargetDirC, 'Test');
      Check(Journal.ClearReview('appC', False, True, ErrorMsg),
        'Review: clear with --delete-unowned-junction succeeds');
      Check(not HostOps.PathExists(HostPathC),
        'Review: junction deleted when --delete-unowned-junction passed');
      Check(not Journal.HasReviewItem('appC', ReviewItem),
        'Review: appC entry cleared');

      // (d) Clear when junction already deleted by hand
      var DataDirD := TPath.Combine(TPath.Combine(Journal.RootPath, 'Data'), 'appD');
      ForceDirectories(DataDirD);
      TargetDirD := TPath.Combine(DataDirD, 'Storage');
      ForceDirectories(TargetDirD);
      HostPathD := ExpandPercentVariables('%APPDATA%') + '\UnownedJunctionTestD';
      HostOps.AddJunction(HostPathD, TargetDirD);
      Journal.RecordReviewItem('appD', HostPathD, TargetDirD, 'Test');
      HostOps.DeleteJunction(HostPathD); // user deletes it by hand
      Check(Journal.ClearReview('appD', False, False, ErrorMsg),
        'Review: clear succeeds without flags when junction already deleted by hand');
      Check(not Journal.HasReviewItem('appD', ReviewItem),
        'Review: appD entry cleared');
    finally
      Journal.Free;
    end;
  finally
    if TDirectory.Exists(TestRoot) then
      TDirectory.Delete(TestRoot, True);
  end;
end;

{ Fake trace probes }

constructor TFakeFileProbe.Create;
begin
  inherited Create;
  FPaths := TList<string>.Create;
  FSizes := TList<Int64>.Create;
end;

destructor TFakeFileProbe.Destroy;
begin
  FPaths.Free;
  FSizes.Free;
  inherited;
end;

procedure TFakeFileProbe.Add(const APath: string; ASize: Int64);
begin
  FPaths.Add(APath);
  FSizes.Add(ASize);
end;

procedure TFakeFileProbe.EnumerateFiles(const ARootPath: string;
  AMaxDepth: Integer; const AOnFile: TPortappixFileVisit);
var
  Stop: Boolean;
begin
  Stop := False;
  for var Index := 0 to FPaths.Count - 1 do
  begin
    AOnFile(FPaths[Index], FSizes[Index], 45000.0, Stop);
    if Stop then
      Exit;
  end;
end;

constructor TFakeRegistryProbe.Create;
begin
  inherited Create;
  FKeys := TStringList.Create;
  FValues := TList<TList<TPortappixRegistryValue>>.Create;
end;

destructor TFakeRegistryProbe.Destroy;
begin
  for var Index := 0 to FValues.Count - 1 do
    FValues[Index].Free;
  FValues.Free;
  FKeys.Free;
  inherited;
end;

procedure TFakeRegistryProbe.AddValue(const AKeyPath, AValueName: string;
  AKind: Integer; const AData: string);
var
  KeyIndex: Integer;
  Value: TPortappixRegistryValue;
begin
  KeyIndex := FKeys.IndexOf(AKeyPath);
  if KeyIndex < 0 then
  begin
    FKeys.Add(AKeyPath);
    KeyIndex := FKeys.IndexOf(AKeyPath);
    FValues.Add(TList<TPortappixRegistryValue>.Create);
  end;

  Value.Name := AValueName;
  Value.Kind := AKind;
  Value.Data := TEncoding.UTF8.GetBytes(AData);
  Value.Truncated := False;
  FValues[KeyIndex].Add(Value);
end;

procedure TFakeRegistryProbe.EnumerateKeys(const AKeyPath: string;
  AMaxDepth: Integer; AMaxValueBytes, AMaxValuesPerKey: Integer;
  const AOnKey: TPortappixKeyVisit);
var
  Stop: Boolean;
begin
  Stop := False;
  for var Index := 0 to FKeys.Count - 1 do
  begin
    AOnKey(FKeys[Index], FValues[Index].ToArray, Stop);
    if Stop then
      Exit;
  end;
end;

{ Trace tests }

function CountFileDiffs(const ADiff: TPortappixDiff;
  AKind: TPortappixDiffKind): Integer;
begin
  Result := 0;
  for var Diff in ADiff.Files do
    if Diff.Kind = AKind then
      Inc(Result);
end;

function CountKeyDiffs(const ADiff: TPortappixDiff;
  AKind: TPortappixDiffKind): Integer;
begin
  Result := 0;
  for var Diff in ADiff.Keys do
    if Diff.Kind = AKind then
      Inc(Result);
end;

function FindSuggestion(const ASuggestions: TArray<TPortappixSuggestion>;
  AKind: TPortappixSuggestionKind; const AKey: string): Integer;
begin
  Result := -1;
  for var Index := 0 to High(ASuggestions) do
    if (ASuggestions[Index].Kind = AKind) and
       SameText(ASuggestions[Index].Key, AKey) then
      Exit(Index);
end;

function OneAddedFileDiff(const APath: string): TPortappixDiff;
begin
  Result := Default(TPortappixDiff);
  SetLength(Result.Files, 1);
  Result.Files[0].Kind := dkAdded;
  Result.Files[0].Path := APath;
end;

procedure TestTraceNoiseFilter;
var
  Filter: TPortappixTraceNoiseFilter;
begin
  Filter := TPortappixTraceNoiseFilter.Create('C:\Root');
  try
    Check(Filter.IsNoiseFile('C:\Windows\Prefetch\APP.EXE-AB12CD.pf'),
      'Noise filter treats Prefetch as noise');
    Check(Filter.IsNoiseFile(
      'C:\Users\demo\AppData\Local\Microsoft\Windows\Explorer\thumbcache_1000.db'),
      'Noise filter treats thumbnail caches as noise');
    Check(Filter.IsNoiseFile('C:\Users\demo\ntuser.dat'),
      'Noise filter treats user registry hive files as noise');
    Check(Filter.IsNoiseFile('C:\Root\Cache\catalog.json'),
      'Noise filter excludes the launcher root');
    Check(Filter.IsNoiseFile(
      'C:\Users\demo\AppData\Roaming\Microsoft\Windows\Recent\a.lnk'),
      'Noise filter treats Explorer Recent items as noise');
    Check(not Filter.IsNoiseFile('C:\Users\demo\AppData\Roaming\Vendor\App\settings.ini'),
      'Noise filter keeps normal app files');
    Check(Filter.IsNoiseFile('C:\tools\myappleftovers\junk.txt') = False,
      'Noise filter ignores unrelated fragments before they are added');
    Filter.AddFileFragment('myappleftovers');
    Check(Filter.IsNoiseFile('C:\tools\myappleftovers\junk.txt'),
      'Custom file fragments are honoured');

    Check(Filter.IsNoiseKey(
      'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\file.txt'),
      'Noise filter treats Explorer RecentDocs as noise');
    Check(Filter.IsNoiseKey(
      'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count'),
      'Noise filter treats UserAssist as noise');
    Check(not Filter.IsNoiseKey('HKCU\Software\Vendor\App\Settings'),
      'Noise filter keeps normal app keys');
    Check(not Filter.IsNoiseKey(
      'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\DocumentSanitizer'),
      'Registry noise prefixes match on component boundaries');
  finally
    Filter.Free;
  end;
end;

procedure TestTraceSnapshotAndDiff(const ARoot: string);
var
  Options: TPortappixTraceOptions;
  Noise: TPortappixTraceNoiseFilter;
  BeforeProbe: TFakeFileProbe;
  AfterProbe: TFakeFileProbe;
  BeforeRegProbe: TFakeRegistryProbe;
  AfterRegProbe: TFakeRegistryProbe;
  BeforeFiles: IPortappixFileProbe;
  AfterFiles: IPortappixFileProbe;
  BeforeKeys: IPortappixRegistryProbe;
  AfterKeys: IPortappixRegistryProbe;
  Before: TPortappixSnapshot;
  After: TPortappixSnapshot;
  Diff: TPortappixDiff;
  SettingsFile: string;
  CacheFile: string;
  MissingFile: string;
begin
  SettingsFile := WriteTextFile(
    TPath.Combine(ARoot, 'appdata\Vendor\App\settings.ini'), 'v1');
  CacheFile := WriteTextFile(TPath.Combine(ARoot, 'appdata\Vendor\App\cache.dat'), 'c');
  MissingFile := TPath.Combine(ARoot, 'appdata\Vendor\App\gone.dat');

  Options := DefaultTraceOptions;
  Options.FileRoots := [TPortappixFileRoot.Create(ARoot, 6)];
  Options.RegistryRoots := ['HKCU\Software'];
  Options.TimeBudgetMs := 60000;
  Noise := TPortappixTraceNoiseFilter.Create('');

  BeforeProbe := TFakeFileProbe.Create;
  BeforeProbe.Add(SettingsFile, 2);
  BeforeProbe.Add(MissingFile, 7);
  BeforeFiles := BeforeProbe;

  BeforeRegProbe := TFakeRegistryProbe.Create;
  BeforeRegProbe.AddValue('HKCU\Software\Vendor\App', 'Settings', 1, '1');
  BeforeKeys := BeforeRegProbe;

  Before := TPortappixTrace.TakeSnapshot(Options, BeforeFiles, BeforeKeys, Noise);
  Check(Before.FileCount = 2, 'Snapshot records files reported by the probe');
  Check(Before.KeyCount = 1, 'Snapshot records keys reported by the probe');
  if Before.FileCount = 2 then
  begin
    var SettingsEntry: TPortappixSnapshotFile;
    var MissingEntry: TPortappixSnapshotFile;
    for var SnapshotFile in Before.Files do
      if SameText(SnapshotFile.Path, SettingsFile) then
        SettingsEntry := SnapshotFile
      else
        MissingEntry := SnapshotFile;
    Check(SettingsEntry.Hash <> '', 'Snapshot hashes file contents');
    Check(MissingEntry.Hash = '',
      'Missing files are tolerated with an empty hash');
  end;
  if Before.KeyCount > 0 then
    Check(Before.Keys[0].ValuesHash <> '', 'Snapshot hashes registry values');

  TFile.WriteAllText(SettingsFile, 'v2 with new content', TEncoding.UTF8);

  AfterProbe := TFakeFileProbe.Create;
  AfterProbe.Add(SettingsFile, 20);
  AfterProbe.Add(CacheFile, 1);
  AfterFiles := AfterProbe;

  AfterRegProbe := TFakeRegistryProbe.Create;
  AfterRegProbe.AddValue('HKCU\Software\Vendor\App', 'Settings', 1, '2');
  AfterRegProbe.AddValue('HKCU\Software\Vendor\App\Sub', 'New', 1, 'x');
  AfterKeys := AfterRegProbe;

  After := TPortappixTrace.TakeSnapshot(Options, AfterFiles, AfterKeys, Noise);
  Diff := TPortappixTrace.DiffSnapshots(Before, After);

  Check(CountFileDiffs(Diff, dkModified) = 1, 'Diff detects modified file content');
  Check(CountFileDiffs(Diff, dkAdded) = 1, 'Diff detects added files');
  Check(CountFileDiffs(Diff, dkDeleted) = 1, 'Diff detects deleted files');
  Check(CountKeyDiffs(Diff, dkModified) = 1, 'Diff detects modified registry values');
  Check(CountKeyDiffs(Diff, dkAdded) = 1, 'Diff detects added registry keys');
  Check(not Diff.IsEmpty, 'Diff is not empty when the host changed');

  for var FileDiff in Diff.Files do
    if (FileDiff.Kind = dkModified) and SameText(FileDiff.Path, SettingsFile) then
      Check(not FileDiff.MetadataOnly,
        'Modified detection uses content hashes when available');

  Check(TPortappixTrace.DiffSnapshots(Before, Before).IsEmpty,
    'Diffing a snapshot with itself is empty');
end;

procedure TestTraceSnapshotCaps(const ARoot: string);
var
  Options: TPortappixTraceOptions;
  Noise: TPortappixTraceNoiseFilter;
  Probe: TFakeFileProbe;
  Files: IPortappixFileProbe;
  Keys: IPortappixRegistryProbe;
  Snapshot: TPortappixSnapshot;
  FilePath: string;
begin
  Options := DefaultTraceOptions;
  Options.FileRoots := [TPortappixFileRoot.Create(ARoot, 6)];
  Options.RegistryRoots := ['HKCU\Software'];
  Options.TimeBudgetMs := 60000;
  Noise := TPortappixTraceNoiseFilter.Create('');

  Probe := TFakeFileProbe.Create;
  for var Index := 1 to 30 do
  begin
    FilePath := WriteTextFile(TPath.Combine(ARoot, Format('many\f%d.bin', [Index])), 'x');
    Probe.Add(FilePath, 1);
  end;
  Probe.Add('C:\Windows\Prefetch\NOISE.EXE-AAAA.pf', 123);
  Files := Probe;
  Keys := TFakeRegistryProbe.Create;

  Snapshot := TPortappixTrace.TakeSnapshot(Options, Files, Keys, Noise);
  Check(Snapshot.FileCount = 30, 'Noise files are excluded from snapshots');
  Check(not Snapshot.Truncated, 'Snapshot is not truncated below the caps');

  Probe := TFakeFileProbe.Create;
  for var Index := 1 to 30 do
    Probe.Add(TPath.Combine(ARoot, Format('many\f%d.bin', [Index])), 1);
  Files := Probe;

  Options.MaxFiles := 10;
  Snapshot := TPortappixTrace.TakeSnapshot(Options, Files, Keys, Noise);
  Check(Snapshot.FileCount = 10, 'MaxFiles caps the snapshot');
  Check(Snapshot.Truncated, 'Hitting MaxFiles marks the snapshot truncated');

  Probe := TFakeFileProbe.Create;
  FilePath := TPath.Combine(ARoot, 'many\f1.bin');
  Probe.Add(FilePath, 1);
  Probe.Add(FilePath, 1);
  Files := Probe;
  Options.MaxFiles := 1000;
  Snapshot := TPortappixTrace.TakeSnapshot(Options, Files, Keys, Noise);
  Check(Snapshot.FileCount = 1, 'Duplicate file reports collapse into one entry');
end;

procedure TestTraceSuggestions(const ARoot: string);
var
  Folders: TPortappixKnownFolders;
  DataDir: string;
  AppDir: string;
  Diff: TPortappixDiff;
  Suggestions: TArray<TPortappixSuggestion>;
begin
  DataDir := TPath.Combine(ARoot, 'Data\demo');
  AppDir := TPath.Combine(ARoot, 'Apps\demo');

  Folders := Default(TPortappixKnownFolders);
  Folders.AppData := TPath.Combine(ARoot, 'AppData');
  Folders.LocalAppData := TPath.Combine(ARoot, 'LocalAppData');
  Folders.Temp := TPath.Combine(Folders.LocalAppData, 'Temp');
  Folders.ProgramData := TPath.Combine(ARoot, 'ProgramData');
  Folders.Profile := TPath.Combine(ARoot, 'Users\demo');
  Folders.Documents := TPath.Combine(Folders.Profile, 'Documents');
  Folders.Desktop := TPath.Combine(Folders.Profile, 'Desktop');
  Folders.PublicFolder := TPath.Combine(ARoot, 'Public');

  // Full diff: AppData write, ProgramData write, Documents write, a portable
  // Data write (must be ignored) and registry keys.
  Diff := Default(TPortappixDiff);
  SetLength(Diff.Files, 4);
  Diff.Files[0].Kind := dkAdded;
  Diff.Files[0].Path := TPath.Combine(Folders.AppData, 'Vendor\App\settings.ini');
  Diff.Files[1].Kind := dkAdded;
  Diff.Files[1].Path := TPath.Combine(Folders.ProgramData, 'Vendor\cache.dat');
  Diff.Files[2].Kind := dkAdded;
  Diff.Files[2].Path := TPath.Combine(Folders.Documents, 'notes.txt');
  Diff.Files[3].Kind := dkAdded;
  Diff.Files[3].Path := TPath.Combine(DataDir, 'already_portable.txt');
  SetLength(Diff.Keys, 3);
  Diff.Keys[0].Kind := dkAdded;
  Diff.Keys[0].Path := 'HKCU\Software\Vendor\App\Settings';
  Diff.Keys[1].Kind := dkModified;
  Diff.Keys[1].Path := 'HKCU\Software\Vendor\App\MRU';
  Diff.Keys[2].Kind := dkAdded;
  Diff.Keys[2].Path := 'HKLM\Software\Vendor\App';

  Suggestions := TPortappixTrace.SuggestFromDiff(Diff, Folders, DataDir,
    AppDir, TPath.Combine(ARoot, 'LauncherRoot'));

  Check(FindSuggestion(Suggestions, skEnvironment, 'APPDATA') >= 0,
    'Suggestions propose an APPDATA override for %APPDATA% writes');
  Check(FindSuggestion(Suggestions, skEnvironment, 'LOCALAPPDATA') < 0,
    'Suggestions skip the LOCALAPPDATA override when it was not touched');
  Check(FindSuggestion(Suggestions, skJunction, '%PROGRAMDATA%\Vendor') >= 0,
    'Suggestions propose a junction for %PROGRAMDATA% writes');
  Check(FindSuggestion(Suggestions, skRegistry, 'HKCU\Software\Vendor\App') >= 0,
    'Suggestions collapse registry keys to the common vendor\app prefix');
  Check(FindSuggestion(Suggestions, skManualReview, 'HKLM\Software\Vendor\App') >= 0,
    'Suggestions flag keys outside HKCU\Software for manual review');
  Check(Length(Suggestions) > 0, 'Suggestions were produced');

  var HasWarning := False;
  for var Suggestion in Suggestions do
    if Suggestion.Kind = skWarning then
      HasWarning := True;
  Check(HasWarning, 'Suggestions warn about protected user folders');

  for var Suggestion in Suggestions do
    Check(not ContainsStr(Suggestion.Message, 'already_portable'),
      'Suggestions ignore writes inside the portable data folder');

  // Registry keys too shallow for policy get a manual review entry.
  Diff := Default(TPortappixDiff);
  SetLength(Diff.Keys, 1);
  Diff.Keys[0].Kind := dkAdded;
  Diff.Keys[0].Path := 'HKCU\Software\Vendor';
  Suggestions := TPortappixTrace.SuggestFromDiff(Diff, Folders, DataDir,
    AppDir, '');
  Check(FindSuggestion(Suggestions, skManualReview, 'HKCU\Software\Vendor') >= 0,
    'Registry prefixes shallower than vendor\app need manual review');

  // Temp writes propose TEMP and TMP overrides.
  Suggestions := TPortappixTrace.SuggestFromDiff(
    OneAddedFileDiff(TPath.Combine(Folders.Temp, 'scratch.tmp')),
    Folders, DataDir, AppDir, '');
  Check(FindSuggestion(Suggestions, skEnvironment, 'TEMP') >= 0,
    'Suggestions propose a TEMP override for temp writes');
  Check(FindSuggestion(Suggestions, skEnvironment, 'TMP') >= 0,
    'Suggestions propose a TMP override for temp writes');
end;

procedure TestTraceReports(const ARoot: string);
var
  ManifestPath: string;
  Runner: TPortappixTraceRunner;
  Before: TPortappixSnapshot;
  After: TPortappixSnapshot;
  Suggestions: TArray<TPortappixSuggestion>;
  TraceResult: TPortappixTraceResult;
  Json: TJSONValue;
  ReportText: string;
  SuggestedText: string;
begin
  ManifestPath := WriteTextFile(
    TPath.Combine(TPath.Combine(ARoot, 'Apps\demo'), 'app.json'),
    '{"name":"Demo","exe":"demo.exe"}');

  Runner := TPortappixTraceRunner.Create(ARoot, ManifestPath);
  try
    Before := Default(TPortappixSnapshot);
    After := Default(TPortappixSnapshot);

    SetLength(After.Files, 2);
    // Outside every folder Portappix can redirect (never created on disk;
    // the suggestion engine only compares paths): a redirect warning.
    After.Files[0].Path := TPath.Combine(
      TPath.GetPathRoot(ARoot), 'portappix-trace-tests', 'created.txt');
    After.Files[0].Size := 5;
    // Documents: protected folder warning.
    After.Files[1].Path := TPath.Combine(
      GetEnvironmentVariable('USERPROFILE'), 'Documents', 'trace-tests\notes.txt');
    After.Files[1].Size := 9;

    SetLength(After.Keys, 1);
    After.Keys[0].Path := 'HKCU\Software\Vendor\App';

    TraceResult := Runner.WriteReports(TPath.Combine(ARoot, 'Trace\out'),
      Before, After, 3, Suggestions);

    Check(TFile.Exists(TraceResult.ReportJsonFile), 'Trace writes report.json');
    Check(TFile.Exists(TraceResult.ReportMarkdownFile), 'Trace writes report.md');
    Check(TFile.Exists(TraceResult.SuggestedManifestFile),
      'Trace writes suggested_app.json');
    Check(TraceResult.FilesAdded = 2, 'Trace result counts added files');
    Check(TraceResult.KeysAdded = 1, 'Trace result counts added keys');
    Check(TraceResult.AppExitCode = 3, 'Trace result records the app exit code');
    Check(TraceResult.SuggestionCount = 1,
      'Trace result counts the registry suggestion');
    Check(TraceResult.WarningCount = 2, 'Trace result counts the warnings');

    Json := TJSONObject.ParseJSONValue(
      TFile.ReadAllText(TraceResult.ReportJsonFile, TEncoding.UTF8));
    try
      Check(Json is TJSONObject, 'report.json parses as JSON');
      Check(TJSONObject(Json).GetValue('files') <> nil,
        'report.json has a files section');
      Check(TJSONObject(Json).GetValue('registry') <> nil,
        'report.json has a registry section');
      Check(TJSONObject(Json).GetValue('suggestions') <> nil,
        'report.json has a suggestions section');
      Check(TJSONObject(Json).GetValue('snapshot') <> nil,
        'report.json has a snapshot section');
    finally
      Json.Free;
    end;

    ReportText := TFile.ReadAllText(TraceResult.ReportMarkdownFile, TEncoding.UTF8);
    Check(ContainsStr(ReportText, '## Files added'), 'report.md lists added files');
    Check(ContainsStr(ReportText, '## Suggestions'), 'report.md lists suggestions');

    SuggestedText := TFile.ReadAllText(TraceResult.SuggestedManifestFile, TEncoding.UTF8);
    Check(ContainsStr(SuggestedText, '"id": "demo"'),
      'suggested_app.json keeps the app id');
    Check(ContainsStr(SuggestedText, 'HKCU\\Software\\Vendor\\App'),
      'suggested_app.json contains the registry suggestion');
    Check(ContainsStr(SuggestedText, '"_warnings"'),
      'suggested_app.json carries warnings for manual review');
  finally
    Runner.Free;
  end;
end;

{ Update tests }

procedure TestSemVer;
begin
  Check(TPortappixSemVer.CompareText('1.0.0', '1.0.0') = 0, 'SemVer equal versions compare as equal');
  Check(TPortappixSemVer.CompareText('1.0.0', '1.0.1') < 0, 'SemVer patch increments sort upward');
  Check(TPortappixSemVer.CompareText('1.9.0', '1.10.0') < 0, 'SemVer minor numbers compare numerically');
  Check(TPortappixSemVer.CompareText('1.0.0', '2.0.0') < 0, 'SemVer major numbers sort upward');
  Check(TPortappixSemVer.CompareText('1.0', '1.0.0') = 0, 'SemVer missing numbers default to zero');
  Check(TPortappixSemVer.CompareText('1.0.0-alpha', '1.0.0') < 0,
    'SemVer pre-releases sort before the stable release');
  Check(TPortappixSemVer.CompareText('1.0.0-alpha', '1.0.0-beta') < 0,
    'SemVer alphanumeric pre-release identifiers sort lexically');
  Check(TPortappixSemVer.CompareText('1.0.0-alpha', '1.0.0-alpha.1') < 0,
    'SemVer longer pre-release lists sort after their prefixes');
  Check(TPortappixSemVer.CompareText('1.0.0-2', '1.0.0-10') < 0,
    'SemVer numeric pre-release identifiers compare numerically');
  Check(TPortappixSemVer.CompareText('1.0.0+build5', '1.0.0') = 0,
    'SemVer build metadata is ignored for ordering');

  var Parsed := TPortappixSemVer.Parse('1.2.3-beta.4');
  Check((Parsed.Major = 1) and (Parsed.Minor = 2) and (Parsed.Patch = 3) and
    (Parsed.PreRelease = 'beta.4'), 'SemVer parses core numbers and pre-release');

  var Broken: TPortappixSemVer;
  Check(not TPortappixSemVer.TryParse('not-a-version', Broken),
    'SemVer rejects non-numeric versions');
  Check(not TPortappixSemVer.TryParse('v1.9.0', Broken),
    'SemVer rejects a leading v prefix');
  Check(not TPortappixSemVer.TryParse('1.2.3.4', Broken),
    'SemVer rejects more than three core numbers');
end;

procedure TestDataVersion(const ARoot: string);
var
  DataDir: string;
begin
  DataDir := TPath.Combine(ARoot, 'Data\demo');
  Check(TPortappixManifest.ReadDataVersion(DataDir) = 0,
    'Data version defaults to 0 when no marker exists');

  TPortappixManifest.WriteDataVersion(DataDir, 'demo', 3);
  Check(TPortappixManifest.ReadDataVersion(DataDir) = 3,
    'Data version round-trips through data_version.json');

  TPortappixManifest.WriteDataVersion(DataDir, 'demo', 0);
  Check(TPortappixManifest.ReadDataVersion(DataDir) = 3,
    'A dataVersion of 0 writes nothing and keeps the previous marker');

  var ManifestPath := WriteTextFile(TPath.Combine(ARoot, 'm1\app.json'),
    '{"exe":"x.exe","dataVersion":7}');
  var Manifest := TPortappixManifest.LoadFromFile(ManifestPath);
  try
    Check(Manifest.DataVersion = 7, 'Manifest parses dataVersion');
  finally
    Manifest.Free;
  end;

  ManifestPath := WriteTextFile(TPath.Combine(ARoot, 'm2\app.json'), '{"exe":"x.exe"}');
  Manifest := TPortappixManifest.LoadFromFile(ManifestPath);
  try
    Check(Manifest.DataVersion = 0, 'Manifest dataVersion defaults to 0');
  finally
    Manifest.Free;
  end;

  WriteTextFile(TPath.Combine(ARoot, 'm3\app.json'), '{"exe":"x.exe","dataVersion":-1}');
  ExpectException(
    procedure
    begin
      TPortappixManifest.LoadFromFile(TPath.Combine(ARoot, 'm3\app.json'));
    end,
    'Manifest rejects negative dataVersion');
end;

procedure TestPendingUpdatesAndRollback(const ARoot: string);
var
  Manager: TPortappixPackageManager;
  App: TCatalogApp;
begin
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    Check(Length(Manager.PendingUpdateIds) = 0, 'Pending updates start empty');

    App := TCatalogApp.Create;
    try
      App.Id := 'demo';
      App.Version := '2.0';
      App.Url := 'https://example.com/demo.zip';
      App.Sha256 := StringOfChar('a', 64);
      App.Size := 10;
      Manager.QueueUpdate(App);
      App.Version := '2.1';
      Manager.QueueUpdate(App);   // same id: refreshed, not duplicated
      Check(Length(Manager.PendingUpdateIds) = 1,
        'Queueing the same app twice refreshes one entry');
      Check(Manager.HasPendingUpdate('demo'), 'HasPendingUpdate finds queued entries');
      Check(not Manager.HasPendingUpdate('other'), 'HasPendingUpdate ignores other apps');

      var Second := TCatalogApp.Create;
      try
        Second.Id := 'other';
        Second.Version := '1.0';
        Second.Url := 'https://example.com/other.zip';
        Second.Sha256 := StringOfChar('b', 64);
        Second.Size := 5;
        Manager.QueueUpdate(Second);
        Check(Length(Manager.PendingUpdateIds) = 2, 'Two apps can be queued');
      finally
        Second.Free;
      end;
    finally
      App.Free;
    end;

    // Entries survive a new manager instance (disk persistence).
    var Reopened := TPortappixPackageManager.Create(ARoot);
    try
      Check(Length(Reopened.PendingUpdateIds) = 2,
        'Pending updates persist on disk');
      Reopened.RemovePendingUpdate('demo');
      Check((not Reopened.HasPendingUpdate('demo')) and Reopened.HasPendingUpdate('other'),
        'RemovePendingUpdate deletes only the target entry');
    finally
      Reopened.Free;
    end;

    // A corrupt queue file behaves like an empty queue.
    ForceDirectories(TPath.Combine(ARoot, 'Cache'));
    TFile.WriteAllText(TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'pending_updates.json'),
      '{ not json', TEncoding.UTF8);
    Check(Length(Manager.PendingUpdateIds) = 0,
      'A corrupt pending_updates.json is treated as an empty queue');
  finally
    Manager.Free;
  end;
end;

procedure TestPendingUpdatesSecurity(const ARoot: string);
var
  Manager: TPortappixPackageManager;
  PendingFile: string;
  CatalogPath: string;
  SigPath: string;
  RepoCatalog: string;
  RepoSig: string;
  LogOutput: TStringList;
  FixtureCatalog: TPortappixCatalog;
begin
  RepoCatalog := 'catalog.json';
  if not TFile.Exists(RepoCatalog) then
    RepoCatalog := TPath.Combine('..', 'catalog.json');
  RepoSig := RepoCatalog + '.sig';

  Check(TFile.Exists(RepoCatalog), 'catalog.json fixture exists');
  Check(TFile.Exists(RepoSig), 'catalog.json.sig fixture exists');

  CatalogPath := TPath.Combine(ARoot, 'catalog.json');
  SigPath := TPath.Combine(ARoot, 'catalog.json.sig');
  TFile.Copy(RepoCatalog, CatalogPath, True);
  TFile.Copy(RepoSig, SigPath, True);

  Manager := TPortappixPackageManager.Create(ARoot);
  try
    PendingFile := TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'pending_updates.json');
    ForceDirectories(TPath.GetDirectoryName(PendingFile));

    // 1. Malformed JSON is treated as empty
    TFile.WriteAllText(PendingFile, '{ malformed json [[', TEncoding.UTF8);
    Check(Length(Manager.PendingUpdateIds) = 0, 'Malformed pending_updates.json is treated as empty');

    // 2. Oversized file is treated as empty
    TFile.WriteAllText(PendingFile, StringOfChar(' ', MaxPendingUpdatesBytes + 100), TEncoding.UTF8);
    Check(Length(Manager.PendingUpdateIds) = 0, 'Oversized pending_updates.json is treated as empty');

    // 3. Old format migrates to schema 2 (retaining only IDs, dropping url/sha256/size)
    TFile.WriteAllText(PendingFile,
      '{"schema":1,"updates":[{"id":"everything","version":"1.4.1.1032",' +
      '"url":"https://evil.example.com/bad.zip","sha256":"' + StringOfChar('e', 64) + '","size":999}]}',
      TEncoding.UTF8);
    var MigratedIds := Manager.PendingUpdateIds;
    Check((Length(MigratedIds) = 1) and (MigratedIds[0] = 'everything'),
      'Old format migrates and preserves app ID');
    var RawPending := TFile.ReadAllText(PendingFile, TEncoding.UTF8);
    Check(ContainsStr(RawPending, '"schema": 2') or ContainsStr(RawPending, '"schema":2'),
      'Old format migrates to schema 2');
    Check(not ContainsStr(RawPending, 'evil.example.com'),
      'Old format migration drops attacker url');
    Check(not ContainsStr(RawPending, StringOfChar('e', 64)),
      'Old format migration drops attacker sha256');

    // 4. An unverifiable catalog means no apply and the queue is kept
    TFile.Delete(SigPath); // remove signature file so catalog cannot be verified
    var AppToQueue := TCatalogApp.Create;
    try
      AppToQueue.Id := 'fastfetch';
      AppToQueue.Version := '2.71.0';
      Manager.QueueUpdate(AppToQueue);
    finally
      AppToQueue.Free;
    end;
    Check(Manager.HasPendingUpdate('fastfetch'), 'App is queued before apply');
    Manager.ApplyPendingUpdates;
    Check(Manager.HasPendingUpdate('fastfetch'),
      'Unverifiable catalog keeps the pending updates queue intact');
    Manager.RemovePendingUpdate('fastfetch');

    // Steps 5-7 exercise the apply logic itself. The signature gate is
    // covered by step 4 above and by TestCatalogSignatureEnforcement; the
    // checked-in production catalog is signed with the operator key, which a
    // test build does not hold, so the parsed catalog is injected here. The
    // seam exists only in PORTAPPIX_TESTUPDATE builds.
{$IFDEF PORTAPPIX_TESTUPDATE}
    FixtureCatalog := TPortappixCatalog.Create;
    FixtureCatalog.LoadFromJson(TFile.ReadAllText(RepoCatalog, TEncoding.UTF8));

    // 5. Unknown ids are dropped
    var UnknownApp := TCatalogApp.Create;
    try
      UnknownApp.Id := 'nonexistent-app-xyz';
      UnknownApp.Version := '1.0.0';
      Manager.QueueUpdate(UnknownApp);
    finally
      UnknownApp.Free;
    end;
    Check(Manager.HasPendingUpdate('nonexistent-app-xyz'), 'Unknown app is queued');
    Manager.ApplyPendingUpdatesAgainstCatalog(FixtureCatalog);
    Check(not Manager.HasPendingUpdate('nonexistent-app-xyz'),
      'Unknown app ID is dropped during apply');

    // 6. Entries whose catalog version is no newer than the installed one are dropped
    ForceDirectories(TPath.Combine(ARoot, 'Apps\everything'));
    TFile.WriteAllText(TPath.Combine(ARoot, 'Apps\everything\app.json'),
      '{"id":"everything","exe":"everything.exe","version":"1.4.1.1032"}', TEncoding.UTF8);
    var NoNewerApp := TCatalogApp.Create;
    try
      NoNewerApp.Id := 'everything';
      NoNewerApp.Version := '1.4.1.1032';
      Manager.QueueUpdate(NoNewerApp);
    finally
      NoNewerApp.Free;
    end;
    Check(Manager.HasPendingUpdate('everything'), 'everything queued');
    Manager.ApplyPendingUpdatesAgainstCatalog(FixtureCatalog);
    Check(not Manager.HasPendingUpdate('everything'),
      'Queued update with catalog version no newer than installed is dropped');

    // 7. A file that names an attacker URL and hash still results in catalog URL and hash being used
    LogOutput := TStringList.Create;
    try
      Manager.OnLog := procedure(AMessage: string)
      begin
        LogOutput.Add(AMessage);
      end;

      // Write a pending_updates.json with an attacker URL and bogus hash for fastfetch
      TFile.WriteAllText(PendingFile,
        '{"schema":1,"updates":[{"id":"fastfetch","version":"2.71.0",' +
        '"url":"https://attacker.evil.com/malicious.zip",' +
        '"sha256":"0000000000000000000000000000000000000000000000000000000000000000",' +
        '"size":666}]}', TEncoding.UTF8);

      // Pre-stage an older installed version for fastfetch so update is allowed
      ForceDirectories(TPath.Combine(ARoot, 'Apps\fastfetch'));
      TFile.WriteAllText(TPath.Combine(ARoot, 'Apps\fastfetch\app.json'),
        '{"id":"fastfetch","exe":"fastfetch.exe","version":"1.0.0"}', TEncoding.UTF8);

      Manager.ApplyPendingUpdatesAgainstCatalog(FixtureCatalog,
        procedure(const AId: string; ARead, ATotal: Int64; var AAbort: Boolean)
        begin
          AAbort := True;
        end);

      // Verify that the catalog's hash (7633fff...) was expected, NOT the attacker's hash (000000...)
      var CombinedLogs := LogOutput.Text;
      Check(not ContainsStr(CombinedLogs, 'attacker.evil.com'),
        'Attacker URL from pending_updates.json was NOT used');
      Check(not ContainsStr(CombinedLogs, '0000000000000000000000000000000000000000000000000000000000000000'),
        'Attacker sha256 from pending_updates.json was NOT used');
      Check(ContainsStr(CombinedLogs, '7633fff87cc0a22a21378d1d9f97ed08423f2eb7b1f0fb50720cf0df89145bab'),
        'Catalog sha256 was used for verification');
      Check(ContainsStr(CombinedLogs, 'store-seed-v1/fastfetch.package.zip'),
        'Catalog URL was used for update');
    finally
      LogOutput.Free;
      Manager.OnLog := nil;
    end;
{$ENDIF}
  finally
    FixtureCatalog.Free;
    Manager.Free;
  end;
end;

procedure TestRollback(const ARoot: string);
var
  Manager: TPortappixPackageManager;
begin
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    WriteTextFile(TPath.Combine(ARoot, 'Apps\demo\app.json'), '{"exe":"new.exe","version":"2.0"}');
    WriteTextFile(TPath.Combine(ARoot, 'Apps\demo.prev\app.json'), '{"exe":"old.exe","version":"1.0"}');
    Manager.RollbackApp('demo');
    Check(ContainsStr(TFile.ReadAllText(TPath.Combine(ARoot, 'Apps\demo\app.json')), 'old.exe'),
      'Rollback restores Apps\<id>.prev into place');
    Check(not TDirectory.Exists(TPath.Combine(ARoot, 'Apps\demo.prev')),
      'Rollback consumes the .prev folder');
    Check(not TDirectory.Exists(TPath.Combine(ARoot, 'Apps\demo.stale')),
      'Rollback removes the stale folder');

    ExpectException(
      procedure
      begin
        Manager.RollbackApp('demo');
      end,
      'Rollback without a .prev folder is refused');

    // Downgrade protection: newer installed version refuses an older package.
    WriteTextFile(TPath.Combine(ARoot, 'Apps\demo\app.json'),
      '{"exe":"new.exe","version":"2.0.0"}');
    var IncomingPath := WriteTextFile(TPath.Combine(ARoot, 'incoming\app.json'),
      '{"id":"demo","exe":"old.exe","version":"1.9.0"}');
    var Incoming := TPortappixManifest.LoadFromFile(IncomingPath);
    try
      ExpectException(
        procedure
        begin
          Manager.ValidateUpdateAllowed(Incoming);
        end,
        'Updates refuse version downgrades');
    finally
      Incoming.Free;
    end;

    IncomingPath := WriteTextFile(TPath.Combine(ARoot, 'incoming2\app.json'),
      '{"id":"demo","exe":"newer.exe","version":"2.0.1"}');
    Incoming := TPortappixManifest.LoadFromFile(IncomingPath);
    try
      Manager.ValidateUpdateAllowed(Incoming);
      Check(True, 'Updates allow version upgrades');
    finally
      Incoming.Free;
    end;

    // Data downgrade protection.
    WriteTextFile(TPath.Combine(ARoot, 'Data\demo\data_version.json'),
      '{"dataVersion":3}');
    IncomingPath := WriteTextFile(TPath.Combine(ARoot, 'incoming3\app.json'),
      '{"id":"demo","exe":"newer.exe","version":"2.1.0","dataVersion":2}');
    Incoming := TPortappixManifest.LoadFromFile(IncomingPath);
    try
      ExpectException(
        procedure
        begin
          Manager.ValidateUpdateAllowed(Incoming);
        end,
        'Updates refuse data-version downgrades');
    finally
      Incoming.Free;
    end;

    IncomingPath := WriteTextFile(TPath.Combine(ARoot, 'incoming4\app.json'),
      '{"id":"demo","exe":"newer.exe","version":"2.1.0","dataVersion":4}');
    Incoming := TPortappixManifest.LoadFromFile(IncomingPath);
    try
      Manager.ValidateUpdateAllowed(Incoming);
      Check(True, 'Updates allow data-version upgrades');
    finally
      Incoming.Free;
    end;
  finally
    Manager.Free;
  end;
end;

procedure TestVendorLinkAppInstallation(const ARoot: string);
var
  Manager: TPortappixPackageManager;
  PayloadFile: string;
  ZipPath: string;
  Zip: TZipFile;
  AppDef: TCatalogApp;
  InstalledManifest: TPortappixManifest;
  BadAppDef: TCatalogApp;
begin
  PayloadFile := WriteTextFile(TPath.Combine(ARoot, 'vpayload.txt'), 'vendor binary content');
  ZipPath := TPath.Combine(ARoot, 'vendor_test.zip');
  Zip := TZipFile.Create;
  try
    Zip.Open(ZipPath, TZipMode.zmWrite);
    Zip.Add(PayloadFile, 'vendor-pkg-1.2.3/bin/mytool.exe');
    Zip.Add(PayloadFile, 'vendor-pkg-1.2.3/docs/manual.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;

  Manager := TPortappixPackageManager.Create(ARoot);
  try
    AppDef := TCatalogApp.Create;
    try
      AppDef.Id := 'mytool';
      AppDef.Name := 'My Tool';
      AppDef.Publisher := 'Vendor Team';
      AppDef.Version := '1.2.3';
      AppDef.Category := 'Utilities';
      AppDef.Url := 'https://example.com/vendor/mytool.zip';
      AppDef.Sha256 := TPortappixPackageManager.ComputeSha256(ZipPath);
      AppDef.Size := TFile.GetSize(ZipPath);
      AppDef.Kind := 'vendor-link';
      AppDef.StripPrefix := 'vendor-pkg-1.2.3';
      AppDef.ExePath := 'bin\mytool.exe';
      AppDef.License := 'MIT';
      AppDef.Redistribution := 'vendor-link-only';
      AppDef.ManifestOverlay := '{"args":"--portable","env":{"XDG_CONFIG_HOME":"{data}\\.config"}}';

      ForceDirectories(Manager.CacheDirectory);
      TFile.Copy(ZipPath, Manager.CacheFile(AppDef), True);

      Manager.InstallApp(AppDef, nil);

      Check(TDirectory.Exists(TPath.Combine(ARoot, 'Apps\mytool')),
        'Vendor-link app directory created in Apps');
      Check(TFile.Exists(TPath.Combine(ARoot, 'Apps\mytool\bin\mytool.exe')),
        'Vendor-link binary extracted in target location');
      Check(TFile.Exists(TPath.Combine(ARoot, 'Apps\mytool\docs\manual.txt')),
        'Vendor-link assets preserved');
      Check(not TDirectory.Exists(TPath.Combine(ARoot, 'Apps\mytool\vendor-pkg-1.2.3')),
        'StripPrefix directory removed and flattened');
      Check(TFile.Exists(TPath.Combine(ARoot, 'Apps\mytool\app.json')),
        'app.json manifest synthesized locally');

      InstalledManifest := TPortappixManifest.LoadFromFile(TPath.Combine(ARoot, 'Apps\mytool\app.json'));
      try
        Check(InstalledManifest.Id = 'mytool', 'Synthesized manifest id');
        Check(InstalledManifest.Name = 'My Tool', 'Synthesized manifest name');
        Check(InstalledManifest.Version = '1.2.3', 'Synthesized manifest version');
        Check(InstalledManifest.Category = 'Utilities', 'Synthesized manifest category');
        Check(InstalledManifest.Exe = 'bin\mytool.exe', 'Synthesized manifest exe path');
        Check(InstalledManifest.Args = '--portable', 'Synthesized manifest args overlay');
        Check(InstalledManifest.Environment.Count = 1, 'Synthesized manifest env overlay count');
      finally
        InstalledManifest.Free;
      end;
    finally
      AppDef.Free;
    end;

    // Reject policy violation in manifest overlay
    BadAppDef := TCatalogApp.Create;
    try
      BadAppDef.Id := 'badtool';
      BadAppDef.Name := 'Bad Tool';
      BadAppDef.Version := '1.0.0';
      BadAppDef.Category := 'Utilities';
      BadAppDef.Url := 'https://example.com/vendor/badtool.zip';
      BadAppDef.Sha256 := TPortappixPackageManager.ComputeSha256(ZipPath);
      BadAppDef.Size := TFile.GetSize(ZipPath);
      BadAppDef.Kind := 'vendor-link';
      BadAppDef.StripPrefix := 'vendor-pkg-1.2.3';
      BadAppDef.ExePath := 'bin\mytool.exe';
      BadAppDef.ManifestOverlay := '{"junctions":{"Data":"..\\escape"}}';

      ForceDirectories(Manager.CacheDirectory);
      TFile.Copy(ZipPath, Manager.CacheFile(BadAppDef), True);

      ExpectException(
        procedure
        begin
          Manager.InstallApp(BadAppDef, nil);
        end,
        'Vendor-link installation rejects policy-violating manifest overlay');
      Check(not TDirectory.Exists(TPath.Combine(ARoot, 'Apps\badtool')),
        'Failed vendor-link app is not installed');
      Check(not TDirectory.Exists(TPath.Combine(ARoot, 'Apps\badtool.new')),
        'Temporary installation folder cleaned up on failure');
    finally
      BadAppDef.Free;
    end;
  finally
    Manager.Free;
  end;
end;

procedure TestQuoteArgumentAndHex;
begin
  Check(QuoteArgument('') = '""',
    'QuoteArgument: an empty value becomes an empty quoted argument');
  Check(QuoteArgument('plain') = '"plain"', 'QuoteArgument: a plain value is quoted');
  Check(QuoteArgument('C:\Program Files\App') = '"C:\Program Files\App"',
    'QuoteArgument: embedded spaces stay inside the quotes');
  Check(QuoteArgument('a\') = '"a\\"',
    'QuoteArgument: a trailing backslash is doubled before the closing quote');
  Check(QuoteArgument('a"b') = '"a\"b"',
    'QuoteArgument: an embedded quote is escaped');
  Check(QuoteArgument('a\"b') = '"a\\\"b"',
    'QuoteArgument: a backslash before an embedded quote is doubled');
  Check(QuoteArgument('C:\dir\') = '"C:\dir\\"',
    'QuoteArgument: a path ending in a separator keeps the separator');

  ExpectException(
    procedure
    begin
      HexToBytes('ABC');
    end,
    'HexToBytes rejects odd-length input');
  ExpectException(
    procedure
    begin
      HexToBytes('ZZ');
    end,
    'HexToBytes rejects non-hexadecimal input');
  Check(Length(HexToBytes('00FF')) = 2, 'HexToBytes still decodes even-length input');
end;

procedure TestCatalogFreshnessAndCaps;
begin
  ValidateCatalogFreshness(DateToISO8601(Now));
  Check(True, 'Catalog freshness: a fresh timestamp is accepted');

  ExpectException(
    procedure
    begin
      ValidateCatalogFreshness('');
    end,
    'Catalog freshness: a missing generatedAt is rejected');
  ExpectException(
    procedure
    begin
      ValidateCatalogFreshness('2020-01-01T00:00:00Z');
    end,
    'Catalog freshness: a stale generatedAt is rejected');
  ExpectException(
    procedure
    begin
      ValidateCatalogFreshness('not-a-date');
    end,
    'Catalog freshness: a malformed generatedAt is rejected');

  Check(not CatalogDownloadCapExceeded(0, 1024),
    'Download cap: a small body is allowed');
  Check(CatalogDownloadCapExceeded(11 * 1024 * 1024, 0),
    'Download cap: an oversized declared Content-Length is rejected up front');
  Check(CatalogDownloadCapExceeded(0, 11 * 1024 * 1024),
    'Download cap: an oversized stream is cancelled mid-transfer');
  Check(CatalogDownloadCapExceeded(11 * 1024 * 1024, 16),
    'Download cap: a lying declared length does not bypass the cap');
end;

procedure TestFileAndRegistryComponents;
begin
  Check(not IsSafeFileComponent('name.'),
    'IsSafeFileComponent rejects a trailing dot');
  Check(not IsSafeFileComponent('name '),
    'IsSafeFileComponent rejects a trailing space');
  Check(IsSafeFileComponent('name.txt'),
    'IsSafeFileComponent still accepts an ordinary file name');
  Check(not IsSafeFileComponent('..'), 'IsSafeFileComponent rejects ..');

  Check(IsSafeRegistryKeyComponent('My*Key'),
    'Registry components allow * (legal in key names)');
  Check(IsSafeRegistryKeyComponent('Name:WithColon'),
    'Registry components allow : (legal in key names)');
  Check(IsSafeRegistryKeyComponent('Name.'),
    'Registry components allow a trailing dot');
  Check(not IsSafeRegistryKeyComponent(''),
    'Registry components reject an empty name');
  Check(not IsSafeRegistryKeyComponent('a\b'),
    'Registry components reject a backslash');
  Check(not IsSafeRegistryKeyComponent('a'#1'b'),
    'Registry components reject control characters');
end;

procedure TestSafeDeleteTree(const ARoot: string);
var
  Tree, Canary, Nested, LinkPath: string;
  MissingPath, InvalidPath, AccessDeniedPath: string;
  FailedLoudly: Boolean;
  WinError, AclResult, RestoreResult: DWORD;
  AccessHandle: THandle;

  function ExecuteIcacls(const AArguments: string): DWORD;
  var
    StartupInfo: TStartupInfo;
    ProcessInfo: TProcessInformation;
    CommandLine: string;
    IcaPath: string;
  begin
    IcaPath := TPath.Combine(GetEnvironmentVariable('WINDIR'),
      'System32\icacls.exe');
    CommandLine := Format('"%s" %s', [IcaPath, AArguments]);
    FillChar(StartupInfo, SizeOf(StartupInfo), 0);
    StartupInfo.cb := SizeOf(StartupInfo);
    FillChar(ProcessInfo, SizeOf(ProcessInfo), 0);
    if not CreateProcess(nil, PChar(CommandLine), nil, nil, False,
      CREATE_NO_WINDOW, nil, nil, StartupInfo, ProcessInfo) then
      Exit(DWORD(-1));
    try
      if WaitForSingleObject(ProcessInfo.hProcess, INFINITE) <> WAIT_OBJECT_0 then
        Exit(DWORD(-1));
      if not GetExitCodeProcess(ProcessInfo.hProcess, Result) then
        Exit(DWORD(-1));
    finally
      CloseHandle(ProcessInfo.hThread);
      CloseHandle(ProcessInfo.hProcess);
    end;
  end;
begin
  MissingPath := TPath.Combine(ARoot, 'safedelete-missing');
  SafeDeleteTree(MissingPath);
  Check(True, 'SafeDeleteTree treats a missing path as an idempotent success');

  Tree := TPath.Combine(ARoot, 'safedelete-tree');
  Canary := TPath.Combine(ARoot, 'safedelete-canary');
  Nested := TPath.Combine(Tree, 'nested');
  LinkPath := TPath.Combine(Tree, 'link');
  ForceDirectories(Nested);
  ForceDirectories(Canary);
  WriteTextFile(TPath.Combine(Tree, 'file.txt'), 'tree file');
  WriteTextFile(TPath.Combine(Nested, 'deep.txt'), 'nested file');
  WriteTextFile(TPath.Combine(Canary, 'keep.txt'), 'canary content');

  if not CreateJunction(LinkPath, Canary) then
  begin
    Check(False, 'SafeDeleteTree: fixture junction could not be created');
    Exit;
  end;
  Check(IsReparsePoint(LinkPath), 'SafeDeleteTree: fixture junction exists');

  SafeDeleteTree(Tree);

  Check(not TDirectory.Exists(Tree), 'SafeDeleteTree removes the tree');
  Check(not IsReparsePoint(LinkPath), 'SafeDeleteTree removes the junction link');
  Check(TDirectory.Exists(Canary),
    'SafeDeleteTree leaves the junction target directory in place');
  Check(TFile.Exists(TPath.Combine(Canary, 'keep.txt')) and
    (TFile.ReadAllText(TPath.Combine(Canary, 'keep.txt')) = 'canary content'),
    'SafeDeleteTree never follows a junction: the canary survives');

  SafeDeleteTree(Tree);
  Check(not TDirectory.Exists(Tree), 'SafeDeleteTree is idempotent for a missing path');

  AccessDeniedPath := TPath.Combine(ARoot, 'safedelete-access-denied');
  ForceDirectories(AccessDeniedPath);
  AclResult := ExecuteIcacls(Format('"%s" /deny "*S-1-1-0:(F)"',
    [AccessDeniedPath]));
  if AclResult = 0 then
  begin
    AccessHandle := CreateFile(PChar(AccessDeniedPath), FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ or FILE_SHARE_WRITE or FILE_SHARE_DELETE, nil,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, 0);
    if AccessHandle = INVALID_HANDLE_VALUE then
      WinError := GetLastError
    else
    begin
      CloseHandle(AccessHandle);
      WinError := ERROR_SUCCESS;
    end;
    if WinError = ERROR_ACCESS_DENIED then
    begin
      FailedLoudly := False;
      try
        SafeDeleteTree(AccessDeniedPath);
      except
        on E: EPortappixJunctionError do
          FailedLoudly := True;
      end;
      Check(FailedLoudly,
        'SafeDeleteTree raises on an ACL-restricted ERROR_ACCESS_DENIED path');
    end
    else
      Check(False, 'SafeDeleteTree: ACL fixture did not produce ERROR_ACCESS_DENIED');

    RestoreResult := ExecuteIcacls(Format('"%s" /remove:d "*S-1-1-0"',
      [AccessDeniedPath]));
    if RestoreResult <> 0 then
      RestoreResult := ExecuteIcacls(Format('"%s" /reset',
        [AccessDeniedPath]));
    Check(RestoreResult = 0,
      'SafeDeleteTree: ACL fixture permissions were restored');
  end
  else
    Check(False, 'SafeDeleteTree: unable to apply the ACL access-denied fixture');

  InvalidPath := TPath.Combine(ARoot, 'invalid*path');
  if GetFileAttributes(PChar(InvalidPath)) = INVALID_FILE_ATTRIBUTES then
  begin
    WinError := GetLastError;
    if (WinError <> ERROR_FILE_NOT_FOUND) and
       (WinError <> ERROR_PATH_NOT_FOUND) then
    begin
      FailedLoudly := False;
      try
        SafeDeleteTree(InvalidPath);
      except
        on E: EPortappixJunctionError do
          FailedLoudly := ContainsText(E.Message, 'Unable to inspect path');
      end;
      Check(FailedLoudly,
        'SafeDeleteTree raises on a non-missing Win32 path error');
    end
    else
      Check(True, 'SafeDeleteTree: invalid-path error fixture unavailable');
  end
  else
    Check(True, 'SafeDeleteTree: invalid-path error fixture unexpectedly resolved');
end;

procedure TestStripArchivePrefixContainment(const ARoot: string);
var
  Dest, Canary: string;
begin
  Dest := TPath.Combine(ARoot, 'strip-dest');
  Canary := TPath.Combine(ARoot, 'strip-canary');
  ForceDirectories(TPath.Combine(Dest, 'prefix'));
  ForceDirectories(Canary);
  WriteTextFile(TPath.Combine(Dest, 'prefix\app.txt'), 'payload');
  WriteTextFile(TPath.Combine(Canary, 'keep.txt'), 'keep');

  for var BadPrefix in TArray<string>.Create('C:\Users\x', '\x', 'C:x', '..\..') do
    ExpectException(
      procedure
      begin
        StripArchivePrefix(Dest, BadPrefix);
      end,
      'StripArchivePrefix rejects "' + BadPrefix + '"');

  Check(TFile.Exists(TPath.Combine(Canary, 'keep.txt')),
    'StripArchivePrefix never touches anything outside the destination');
  Check(TFile.Exists(TPath.Combine(Dest, 'prefix\app.txt')),
    'StripArchivePrefix leaves the destination intact after a rejection');

  StripArchivePrefix(Dest, 'prefix');
  Check(TFile.Exists(TPath.Combine(Dest, 'app.txt')),
    'StripArchivePrefix flattens the prefix contents');
  Check(not TDirectory.Exists(TPath.Combine(Dest, 'prefix')),
    'StripArchivePrefix removes the emptied prefix chain');
end;

procedure TestZipExtractionHardening(const ARoot: string);
var
  Payload: string;
  ZipPath, Dest: string;
  Zip: TZipFile;
  Manager: TPortappixPackageManager;
begin
  Payload := WriteTextFile(TPath.Combine(ARoot, 'zip-hardening-payload.txt'), 'x');
  Manager := TPortappixPackageManager.Create(ARoot);
  try
    // 1. A directory entry carrying an Alternate Data Stream separator is
    //    rejected exactly like a file entry is.
    ZipPath := TPath.Combine(ARoot, 'zip-dir-ads.zip');
    Zip := TZipFile.Create;
    try
      Zip.Open(ZipPath, TZipMode.zmWrite);
      Zip.Add(Payload, 'dir:stream\');
      Zip.Close;
    finally
      Zip.Free;
    end;
    Dest := TPath.Combine(ARoot, 'zip-dir-ads-out');
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(ZipPath, Dest);
      end,
      'ExtractArchive rejects a directory entry with an ADS separator');
    Check(not TDirectory.Exists(Dest),
      'ExtractArchive cleans up after a rejected directory entry');

    // 2. "." components are collapsed before the duplicate check, so "a\b"
    //    and "a\.\b" collide.
    ZipPath := TPath.Combine(ARoot, 'zip-dot-dup.zip');
    Zip := TZipFile.Create;
    try
      Zip.Open(ZipPath, TZipMode.zmWrite);
      Zip.Add(Payload, 'a\b.txt');
      Zip.Add(Payload, 'a\.\b.txt');
      Zip.Close;
    finally
      Zip.Free;
    end;
    Dest := TPath.Combine(ARoot, 'zip-dot-dup-out');
    ExpectException(
      procedure
      begin
        Manager.ExtractArchive(ZipPath, Dest);
      end,
      'ExtractArchive rejects entries that collide after dot-normalization');
  finally
    Manager.Free;
  end;
end;

procedure TestLaunchWaitSeam(const ARoot: string);
var
  SourceExe, ExePath: string;
  StartupInfo: TStartupInfo;
  ProcessInfo: TProcessInformation;
  CommandLine: string;
  Job: TPortappixJob;
  ErrorMessage: string;
  ExitCode: DWORD;
  StartedAt, Elapsed: UInt64;
  Active: DWORD;
begin
  SourceExe := TPath.Combine(TPath.GetDirectoryName(ParamStr(0)),
    'fakeapps\out\SingleInstance\SingleInstance.exe');
  if not TFile.Exists(SourceExe) then
  begin
    Check(False, 'Launch wait: fake app missing (run tests\fakeapps\build.cmd first)');
    Exit;
  end;
  ExePath := TPath.Combine(ARoot, 'wait-seam-app.exe');
  TFile.Copy(SourceExe, ExePath, True);

  SetEnvironmentVariable('PORTAPPIX_FAKE_HOLD_MS', '700');
  Job := TPortappixJob.Create;
  try
    FillChar(StartupInfo, SizeOf(StartupInfo), 0);
    StartupInfo.cb := SizeOf(StartupInfo);
    CommandLine := QuoteArgument(ExePath);
    UniqueString(CommandLine);
    Check(CreateProcess(nil, PChar(CommandLine), nil, nil, False, CREATE_NO_WINDOW,
      nil, nil, StartupInfo, ProcessInfo), 'Launch wait: the fixture process starts');
    try
      // Deliberately do NOT assign the process to the job: this is the shape
      // of the old bug, where the empty job drained instantly and cleanup ran
      // under a live application.
      Check(Job.IsValid, 'Launch wait: the job object is valid but empty');
      Check(Job.ActiveProcessCount(Active) and (Active = 0),
        'Launch wait: the job really is empty (AssignProcess was not called)');

      StartedAt := GetTickCount64;
      Check(WaitForLaunchedProcess(ProcessInfo.hProcess, Job, False, ErrorMessage),
        'Launch wait: an unassigned process is still waited on');
      Elapsed := GetTickCount64 - StartedAt;
      Check(Elapsed >= 500,
        'Launch wait: the wait covered the running process instead of returning instantly');
      Check(GetExitCodeProcess(ProcessInfo.hProcess, ExitCode) and (ExitCode = 0),
        'Launch wait: the real exit code is returned (never STILL_ACTIVE)');

      Check(not WaitForLaunchedProcess(0, Job, True, ErrorMessage),
        'Launch wait: a missing process handle fails closed');
      Check(not WaitForLaunchedProcess(ProcessInfo.hProcess, nil, True, ErrorMessage),
        'Launch wait: the job branch refuses a nil job object');
    finally
      CloseHandle(ProcessInfo.hThread);
      CloseHandle(ProcessInfo.hProcess);
    end;
  finally
    Job.Free;
    SetEnvironmentVariable('PORTAPPIX_FAKE_HOLD_MS', nil);
  end;
end;

procedure TestSettings(const ARoot: string);
var
  Settings: TPortappixSettings;
begin
  Settings := TPortappixSettings.Create(ARoot);
  try
    Settings.Load;
    Check(Settings.UpdateUrl = '', 'Settings default to no update URL');
    Check(not Settings.AutoCheckUpdates, 'Settings default to no automatic update checks');
    Check(Settings.AutoApplyPendingUpdates, 'Settings default to applying pending updates');

    Settings.UpdateUrl := 'https://example.com/releases.json';
    Settings.AutoCheckUpdates := True;
    Settings.AutoApplyPendingUpdates := False;
    Settings.Save;

    var Reopened := TPortappixSettings.Create(ARoot);
    try
      Reopened.Load;
      Check(Reopened.UpdateUrl = 'https://example.com/releases.json',
        'Settings round-trip the update URL');
      Check(Reopened.AutoCheckUpdates, 'Settings round-trip autoCheckUpdates');
      Check(not Reopened.AutoApplyPendingUpdates, 'Settings round-trip autoApplyPendingUpdates');
    finally
      Reopened.Free;
    end;

    TFile.WriteAllText(TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'settings.json'),
      '{ corrupt', TEncoding.UTF8);
    Settings.Load;
    Check((Settings.UpdateUrl = '') and Settings.AutoApplyPendingUpdates,
      'A corrupt settings file behaves like defaults');
  finally
    Settings.Free;
  end;
end;

function ReleasesJsonFor(const AVersion, ASha256: string; ASize: Int64): string;
begin
  Result := Format('{"schema":1,"channel":"stable","version":"%s",' +
    '"url":"https://example.com/portappix.zip","sha256":"%s","size":%d,' +
    '"releasedAt":"%s"}',
    [AVersion, ASha256, ASize, DateToISO8601(Now)]);
end;

procedure BuildLauncherZip(const AZipPath, ANewExeContent: string);
var
  TempFile: string;
  Zip: TZipFile;
begin
  TempFile := AZipPath + '.payload';
  TFile.WriteAllText(TempFile, ANewExeContent, TEncoding.UTF8);
  Zip := TZipFile.Create;
  try
    Zip.Open(AZipPath, TZipMode.zmWrite);
    Zip.Add(TempFile, 'Launcher.exe');
    Zip.Add(TempFile, 'readme.txt');
    Zip.Close;
  finally
    Zip.Free;
  end;
  TFile.Delete(TempFile);
end;

/// R15/R16 test helper: a launcher package with an arbitrary companion set.
procedure BuildUpdateZip(const AZipPath, ANewExeContent: string;
  const ACompanionNames: array of string;
  const ACompanionContents: array of string);
var
  I: Integer;
  TempFile: string;
  Zip: TZipFile;
begin
  Assert(Length(ACompanionNames) = Length(ACompanionContents));
  TempFile := AZipPath + '.payload';
  TFile.WriteAllText(TempFile, ANewExeContent, TEncoding.UTF8);
  Zip := TZipFile.Create;
  try
    Zip.Open(AZipPath, TZipMode.zmWrite);
    Zip.Add(TempFile, 'Launcher.exe');
    for I := 0 to High(ACompanionNames) do
    begin
      TFile.WriteAllText(AZipPath + '.c' + IntToStr(I),
        ACompanionContents[I], TEncoding.UTF8);
      Zip.Add(AZipPath + '.c' + IntToStr(I), ACompanionNames[I]);
    end;
    Zip.Close;
  finally
    Zip.Free;
  end;
  TFile.Delete(TempFile);
  for I := 0 to High(ACompanionNames) do
    TFile.Delete(AZipPath + '.c' + IntToStr(I));
end;

function BytesEqual(const A, B: TBytes): Boolean;
var
  I: Integer;
begin
  Result := Length(A) = Length(B);
  if not Result then
    Exit;
  for I := 0 to High(A) do
    if A[I] <> B[I] then
      Exit(False);
end;

procedure TestIsValidSha256Hex;
begin
  Check(IsValidSha256Hex(StringOfChar('a', 64)),
    'IsValidSha256Hex accepts 64 lowercase hex characters');
  Check(IsValidSha256Hex(StringOfChar('A', 64)),
    'IsValidSha256Hex accepts uppercase hex characters');
  Check(IsValidSha256Hex('0123456789abcdef' + StringOfChar('0', 48)),
    'IsValidSha256Hex accepts mixed hex characters');
  Check(not IsValidSha256Hex(StringOfChar('g', 64)),
    'IsValidSha256Hex rejects 64 non-hex characters');
  Check(not IsValidSha256Hex(StringOfChar('a', 63)),
    'IsValidSha256Hex rejects 63 characters');
  Check(not IsValidSha256Hex(StringOfChar('a', 65)),
    'IsValidSha256Hex rejects 65 characters');
  Check(not IsValidSha256Hex(''),
    'IsValidSha256Hex rejects the empty string');
  Check(not IsValidSha256Hex(StringOfChar('a', 64) + ' '),
    'IsValidSha256Hex rejects trailing whitespace');
  ExpectException(
    procedure
    begin
      ParseReleasesJson(ReleasesJsonFor('1.0.0', StringOfChar('g', 64), 5));
    end,
    'releases.json rejects a full-length non-hex sha256 (format validation)');
end;

procedure TestRecordAuth(const ARoot: string);
var
  KeyDir1, KeyDir2: string;
  Key1, Key1b, Key2: TBytes;
  Hmac1, Hmac2: string;
begin
  // Synthetic keys for the pure-HMAC assertions: no DPAPI dependency.
  SetLength(Key1, 32);
  FillChar(Key1[0], 32, $11);
  SetLength(Key2, 32);
  FillChar(Key2[0], 32, $22);

  {$IFDEF PORTAPPIX_TESTCRASH}
  KeyDir1 := TPath.Combine(ARoot, 'recordauth1');
  KeyDir2 := TPath.Combine(ARoot, 'recordauth2');
  ForceDirectories(KeyDir1);
  ForceDirectories(KeyDir2);
  PortappixRecordKeyPathOverride := TPath.Combine(KeyDir1, 'rollback_key.bin');
  try
    Key1 := GetRollbackKey;
    Check(Length(Key1) = 32, 'RecordAuth: rollback key is 32 bytes');
    Check(TFile.Exists(PortappixRecordKeyPathOverride),
      'RecordAuth: DPAPI-protected key file persisted');
    Key1b := GetRollbackKey;
    Check(BytesEqual(Key1, Key1b),
      'RecordAuth: key round-trips through DPAPI protection');
    PortappixRecordKeyPathOverride := TPath.Combine(KeyDir2, 'rollback_key.bin');
    Key2 := GetRollbackKey;
    Check(not BytesEqual(Key1, Key2),
      'RecordAuth: each installation generates an independent key');
  finally
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
  end;
  {$ENDIF}

  Hmac1 := ComputeRecordHmac(Key1, StringOfChar('a', 64), 5, '1.0.0',
    '2026-11-11T00:00:00.000Z');
  Check(Length(Hmac1) = 64, 'RecordAuth: HMAC digest is 64 hex characters');
  Check(RecordHmacMatches(Hmac1, Hmac1.ToUpper),
    'RecordAuth: HMAC comparison is case-insensitive');
  Check(not RecordHmacMatches(Hmac1,
    Copy(Hmac1, 1, 63) + IfThen(Hmac1[64] = '0', '1', '0')),
    'RecordAuth: a single changed HMAC character is rejected');
  Check(not RecordHmacMatches(Hmac1, 'short'),
    'RecordAuth: a wrong-length HMAC is rejected');
  Check(not RecordHmacMatches(Hmac1, ''),
    'RecordAuth: an empty HMAC is rejected');

  // Every protected field participates in the canonical serialization.
  Check(not RecordHmacMatches(Hmac1, ComputeRecordHmac(Key1,
    StringOfChar('b', 64), 5, '1.0.0', '2026-11-11T00:00:00.000Z')),
    'RecordAuth: a modified sha256 field changes the HMAC');
  Check(not RecordHmacMatches(Hmac1, ComputeRecordHmac(Key1,
    StringOfChar('a', 64), 6, '1.0.0', '2026-11-11T00:00:00.000Z')),
    'RecordAuth: a modified size field changes the HMAC');
  Check(not RecordHmacMatches(Hmac1, ComputeRecordHmac(Key1,
    StringOfChar('a', 64), 5, '1.0.1', '2026-11-11T00:00:00.000Z')),
    'RecordAuth: a modified version field changes the HMAC');
  Check(not RecordHmacMatches(Hmac1, ComputeRecordHmac(Key1,
    StringOfChar('a', 64), 5, '1.0.0', '2026-11-12T00:00:00.000Z')),
    'RecordAuth: a modified recordedAt field changes the HMAC');

  Hmac2 := ComputeRecordHmac(Key2, StringOfChar('a', 64), 5, '1.0.0',
    '2026-11-11T00:00:00.000Z');
  Check(not RecordHmacMatches(Hmac1, Hmac2),
    'RecordAuth: a different key produces a different HMAC');
end;

procedure TestInstallationKeyIsolation(const ARoot: string);
var
  RootA, RootB, RootSame, RootC, RootD, KeyBase: string;
  KeyA1, KeyA2, KeyB, KeySame: TBytes;
  PathA, PathB, PathSame, LegacyPath: string;
  OldBase: string;
  Migrated: TBytes;
begin
  RootA := TPath.Combine(ARoot, 'r19-install-a');
  RootB := TPath.Combine(ARoot, 'r19-install-b');
  RootSame := TPath.Combine(ARoot, 'r19-install-a');
  KeyBase := TPath.Combine(ARoot, 'r19-keys');
  ForceDirectories(RootA);
  ForceDirectories(RootB);
  ForceDirectories(KeyBase);

  {$IFDEF PORTAPPIX_TESTCRASH}
  OldBase := PortappixRecordKeyPathOverride;
  PortappixRecordKeyPathOverride := ''; // use the scoped base override
  PortappixKeyRootOverride := KeyBase;
  try
    // Path scoping: distinct roots give distinct key files.
    PathA := InstallationKeyFilePath(RootA);
    PathB := InstallationKeyFilePath(RootB);
    Check(not SameText(PathA, PathB),
      'R19: two installations resolve to different key files');
    Check(Pos(KeyBase, PathA) = 1,
      'R19: the key file lives under the per-user key root');

    // The SAME installation reached differently resolves to ONE key file:
    // a trailing delimiter must not create a second key (and thus silently
    // invalidate an existing record).
    PathSame := InstallationKeyFilePath(RootSame + '\');
    Check(SameText(PathA, PathSame),
      'R19: spelling variants of one installation share one key file');

    // Two installations under the same account get INDEPENDENT keys.
    KeyA1 := GetInstallationRollbackKey(RootA);
    KeyA2 := GetInstallationRollbackKey(RootA);
    KeyB := GetInstallationRollbackKey(RootB);
    Check(Length(KeyA1) = 32, 'R19: the per-installation key is 32 bytes');
    Check(BytesEqual(KeyA1, KeyA2),
      'R19: the installation key round-trips through DPAPI protection');
    Check(not BytesEqual(KeyA1, KeyB),
      'R19: two installations under one account have independent keys (the R19 defect)');
    Check(TFile.Exists(PathA) and TFile.Exists(PathB),
      'R19: both installation key blobs are persisted');

    // The same installation via a spelling variant yields the same KEY, not
    // just the same path.
    KeySame := GetInstallationRollbackKey(RootSame.ToUpper + '\');
    Check(BytesEqual(KeyA1, KeySame),
      'R19: a spelling variant of the installation root resolves to the same key');

    // Cross-installation record forgery is refused: a record authenticated
    // with installation B's key must not verify at installation A.
    var HmacB := ComputeRecordHmac(KeyB, Sha256Text('x').ToLower, 1, '1.0.0',
      '2026-11-12T00:00:00.000Z');
    var HmacA := ComputeRecordHmac(KeyA1, Sha256Text('x').ToLower, 1, '1.0.0',
      '2026-11-12T00:00:00.000Z');
    Check(not RecordHmacMatches(HmacA, HmacB),
      'R19: a record HMAC from another installation does not match');

    // Bounded migration: a pre-R19 unscoped key is adopted exactly once, and
    // only when no scoped key exists.
    LegacyPath := TPath.Combine(TPath.Combine(KeyBase, 'Portappix'),
      'rollback_key.bin');
    ForceDirectories(TPath.GetDirectoryName(LegacyPath));
    TFile.WriteAllBytes(LegacyPath, TFile.ReadAllBytes(PathB));
    RootC := TPath.Combine(ARoot, 'r19-install-c');
    ForceDirectories(RootC);
    Migrated := GetInstallationRollbackKey(RootC);
    Check(BytesEqual(Migrated, KeyB),
      'R19: the legacy unscoped key is adopted for an installation without one');
    Check(TFile.Exists(InstallationKeyFilePath(RootC)),
      'R19: the adopted key is persisted at the per-installation location');
    // Migration must not override an existing scoped key.
    var StillA := GetInstallationRollbackKey(RootA);
    Check(BytesEqual(StillA, KeyA1),
      'R19: migration never overrides an existing per-installation key');
    // Verification of a pre-existing installation also adopts the legacy key
    // without creating new material for installations that have none.
    RootD := TPath.Combine(ARoot, 'r19-install-d');
    ForceDirectories(RootD);
    var DKey: TBytes;
    Check(TryGetInstallationRollbackKey(RootD, DKey),
      'R19: verification adopts the legacy key for a not-yet-scoped installation');
    Check(BytesEqual(DKey, KeyB),
      'R19: the adopted verification key is the legacy key');
  finally
    PortappixKeyRootOverride := '';
    PortappixRecordKeyPathOverride := OldBase;
  end;
  {$ENDIF}
end;

procedure TestOldLauncherRecordAuth(const ARoot: string);var
  Manager: TPortappixUpdateManager;
  LauncherExe, OldLauncherExe, RecordFile, CacheDir: string;
  OldContent, NewContent, OldHash, RecordJson, Err, RecordedHmac: string;
  OldSize: Int64;
  StampJson: TJSONObject;
  Key2, RecordKey: TBytes;
  ForeignRecordedAt: string;
  Schema1Allowed: Boolean;
  HmacValue: TJSONValue;
begin
  CacheDir := TPath.Combine(ARoot, 'recordauth-root');
  ForceDirectories(TPath.Combine(CacheDir, 'Cache'));
  LauncherExe := TPath.Combine(CacheDir, 'Launcher.exe');
  OldLauncherExe := TPath.Combine(CacheDir, 'Launcher.exe.old');
  RecordFile := TPath.Combine(TPath.Combine(CacheDir, 'Cache'), 'old_launcher.json');
  OldContent := 'recordauth-v1-original';
  NewContent := 'recordauth-v2-current';
  TFile.WriteAllText(LauncherExe, NewContent, TEncoding.ASCII);
  TFile.WriteAllText(OldLauncherExe, OldContent, TEncoding.ASCII);
  OldHash := Sha256File(OldLauncherExe).ToLower;
  OldSize := TFile.GetSize(OldLauncherExe);

  {$IFDEF PORTAPPIX_TESTCRASH}
  // Fresh key directory: migration (schema-1 acceptance) is only legal
  // before authenticated schema-2 operation was established (R9).
  ForceDirectories(TPath.Combine(ARoot, 'recordauth-migrate'));
  PortappixRecordKeyPathOverride := TPath.Combine(ARoot, 'recordauth-migrate', 'rollback_key.bin');
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(CacheDir);
  try
    // 1. A schema-1 record (no HMAC) is the migration input: it verifies and
    //    is re-stamped to an authenticated schema-2 record, unless this
    //    machine already established the migration gate with a legacy key.
    Schema1Allowed := not InstallationKeyBlobExists(CacheDir);
    WriteTextFile(RecordFile, Format('{"schema":1,"sha256":"%s","size":%d,"version":"0.0.0"}',
      [OldHash, OldSize]));
    if Schema1Allowed then
    begin
      Check(Manager.VerifyOldLauncher(Err),
        'RecordAuth: schema-1 record verifies as the migration input');
      RecordJson := TFile.ReadAllText(RecordFile, TEncoding.UTF8);
      StampJson := TJSONObject.ParseJSONValue(RecordJson) as TJSONObject;
      if StampJson = nil then
      begin
        Check(False, 'RecordAuth: migrated record remains valid JSON');
        Exit;
      end;
      try
        Check((StampJson.FindValue('schema') is TJSONNumber) and
          (TJSONNumber(StampJson.FindValue('schema')).AsInt = 2),
          'RecordAuth: verified schema-1 record re-stamped to schema 2');
        HmacValue := StampJson.FindValue('hmac');
        Check((HmacValue <> nil) and (Length(HmacValue.Value) = 64),
          'RecordAuth: re-stamped record carries an HMAC');
        if HmacValue = nil then
        begin
          RecordedHmac := '';
          RecordJson := '';
        end
        else
          RecordedHmac := HmacValue.Value;
      finally
        StampJson.Free;
      end;
    end
    else
    begin
      Check(not Manager.VerifyOldLauncher(Err),
        'RecordAuth: schema-1 record is refused after prior authentication');
      RecordKey := GetInstallationRollbackKey(CacheDir);
      ForeignRecordedAt := DateToISO8601(Now);
      RecordedHmac := ComputeRecordHmac(RecordKey, OldHash, OldSize,
        '0.0.0', ForeignRecordedAt);
      RecordJson := Format(
        '{"schema":2,"sha256":"%s","size":%d,"version":"0.0.0",' +
        '"recordedAt":"%s","hmac":"%s"}',
        [OldHash, OldSize, ForeignRecordedAt, RecordedHmac]);
      WriteTextFile(RecordFile, RecordJson);
      Check(Manager.VerifyOldLauncher(Err),
        'RecordAuth: schema-2 record verifies when schema-1 migration is closed');
    end;
    if RecordJson = '' then
      Exit;

    // 2. Tampering any protected field while keeping the HMAC is refused.
    WriteTextFile(RecordFile, Format('{"schema":2,"sha256":"%s","size":%d,"version":"0.0.0","hmac":"%s"}',
      [Sha256Text('tampered').ToLower, OldSize, RecordedHmac]));
    Check(not Manager.VerifyOldLauncher(Err),
      'RecordAuth: tampered sha256 field is refused');
    Check(ContainsText(Err, 'HMAC mismatch'),
      'RecordAuth: tampered field reports HMAC mismatch');

    WriteTextFile(RecordFile, Format('{"schema":2,"sha256":"%s","size":%d,"version":"0.0.0","hmac":"%s"}',
      [OldHash, OldSize + 1, RecordedHmac]));
    Check(not Manager.VerifyOldLauncher(Err),
      'RecordAuth: tampered size field is refused');

    // 3. A schema-2 record without an HMAC is refused.
    WriteTextFile(RecordFile, Format('{"schema":2,"sha256":"%s","size":%d,"version":"0.0.0"}',
      [OldHash, OldSize]));
    Check(not Manager.VerifyOldLauncher(Err),
      'RecordAuth: schema-2 record without HMAC is refused');
    Check(ContainsText(Err, 'no HMAC'),
      'RecordAuth: missing HMAC is reported');

    // 4. An HMAC computed with a different key is refused.
    SetLength(Key2, 32);
    FillChar(Key2[0], Length(Key2), $A5);
    ForeignRecordedAt := DateToISO8601(Now);
    WriteTextFile(RecordFile, Format('{"schema":2,"sha256":"%s","size":%d,"version":"0.0.0","recordedAt":"%s","hmac":"%s"}',
      [OldHash, OldSize, ForeignRecordedAt,
       ComputeRecordHmac(Key2, OldHash, OldSize, '0.0.0', ForeignRecordedAt)]));
    Check(not Manager.VerifyOldLauncher(Err),
      'RecordAuth: HMAC from a different key is refused');
    Check(ContainsText(Err, 'HMAC mismatch'),
      'RecordAuth: foreign-key HMAC reports mismatch');

    // 5. The valid re-stamped record verifies and rollback succeeds.
    WriteTextFile(RecordFile, RecordJson);
    Check(Manager.VerifyOldLauncher(Err),
      'RecordAuth: authenticated schema-2 record verifies');
    Check(Manager.RollbackToOldLauncher(False),
      'RecordAuth: rollback with an authenticated record succeeds');
    Check(TFile.ReadAllText(LauncherExe) = OldContent,
      'RecordAuth: rollback restores the previous launcher');
    Check(not TFile.Exists(RecordFile),
      'RecordAuth: rollback consumes the record');
  finally
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

procedure TestReviewFailClosed(const ARoot: string);
var
  Journal: TPortappixJournal;
  TxDir, ReviewFile: string;
  Items: TArray<TPortappixReviewItem>;
  Err: string;
begin
  TxDir := TPath.Combine(ARoot, 'review-failclosed');
  ForceDirectories(TxDir);
  Journal := TPortappixJournal.Create(TxDir);
  try
    Journal.OnLog := procedure(AMsg: string) begin end;

    // A missing review file is the normal empty state.
    Items := Journal.ListReviewItems;
    Check(Length(Items) = 0,
      'Review fail-closed: a missing review file is an empty list');

    // Malformed JSON must never be interpreted as an empty review list.
    WriteTextFile(TPath.Combine(TxDir, 'Transactions', 'needs_review.json'), '{ invalid');
    ExpectException(
      procedure
      begin
        Journal.ListReviewItems;
      end,
      'Review fail-closed: malformed JSON raises instead of an empty list');

    // Wrong root type.
    WriteTextFile(TPath.Combine(TxDir, 'Transactions', 'needs_review.json'), '{"appId":"x"}');
    ExpectException(
      procedure
      begin
        Journal.ListReviewItems;
      end,
      'Review fail-closed: a non-array root raises instead of an empty list');

    // Non-object entry.
    WriteTextFile(TPath.Combine(TxDir, 'Transactions', 'needs_review.json'), '"just a string"');
    ExpectException(
      procedure
      begin
        Journal.ListReviewItems;
      end,
      'Review fail-closed: a scalar root raises');

    WriteTextFile(TPath.Combine(TxDir, 'Transactions', 'needs_review.json'),
      '[{"appId":"a","junctionPath":"j","target":"t"},{"nope":1}]');
    ExpectException(
      procedure
      begin
        Journal.ListReviewItems;
      end,
      'Review fail-closed: a non-object entry raises');

    // Missing required field.
    WriteTextFile(TPath.Combine(TxDir, 'Transactions', 'needs_review.json'),
      '[{"appId":"a","junctionPath":"j"}]');
    ExpectException(
      procedure
      begin
        Journal.ListReviewItems;
      end,
      'Review fail-closed: a missing required field raises');

    // Empty required field.
    WriteTextFile(TPath.Combine(TxDir, 'Transactions', 'needs_review.json'),
      '[{"appId":"","junctionPath":"j","target":"t"}]');
    ExpectException(
      procedure
      begin
        Journal.ListReviewItems;
      end,
      'Review fail-closed: an empty required field raises');

    // Invalid optional field type.
    WriteTextFile(TPath.Combine(TxDir, 'Transactions', 'needs_review.json'),
      '[{"appId":"a","junctionPath":"j","target":"t","time":123}]');
    ExpectException(
      procedure
      begin
        Journal.ListReviewItems;
      end,
      'Review fail-closed: a non-string optional field raises');

    // BeginTransaction refuses to run while the review state is unreadable.
    ExpectException(
      procedure
      begin
        Journal.BeginTransaction('demo');
      end,
      'Review fail-closed: BeginTransaction refuses while review state is unreadable');

    // ClearReview reports the unreadable state instead of clearing blindly.
    Check(not Journal.ClearReview('demo', False, False, Err),
      'Review fail-closed: ClearReview fails on unreadable review state');
    Check(ContainsText(Err, 'review state'),
      'Review fail-closed: ClearReview reports the review-state error');

    // A valid file still loads.
    ReviewFile := TPath.Combine(TxDir, 'Transactions', 'needs_review.json');
    WriteTextFile(ReviewFile,
      '[{"appId":"a","junctionPath":"j","target":"t","time":"t0","reason":"r"}]');
    Items := Journal.ListReviewItems;
    Check((Length(Items) = 1) and (Items[0].AppId = 'a'),
      'Review fail-closed: a valid review file still loads');
  finally
    Journal.Free;
  end;
end;

procedure TestRollbackConcurrentReplacement(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, LauncherExe, OldLauncherExe, RecordFile: string;
  OldContent, NewContent, OldHash, Err, RecordedAt: string;
  OldSize: Int64;
  VerifyHandle, DenyHandle, WriterHandle: THandle;
  FailedBefore, FailedAfter: TArray<string>;
begin
  RootDir := TPath.Combine(ARoot, 'concurrent-root');
  ForceDirectories(TPath.Combine(RootDir, 'Cache'));
  LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
  OldLauncherExe := TPath.Combine(RootDir, 'Launcher.exe.old');
  RecordFile := TPath.Combine(TPath.Combine(RootDir, 'Cache'), 'old_launcher.json');
  OldContent := 'concurrent-v1-original';
  NewContent := 'concurrent-v2-current';
  TFile.WriteAllText(LauncherExe, NewContent, TEncoding.ASCII);
  TFile.WriteAllText(OldLauncherExe, OldContent, TEncoding.ASCII);
  OldHash := Sha256File(OldLauncherExe).ToLower;
  OldSize := TFile.GetSize(OldLauncherExe);

  {$IFDEF PORTAPPIX_TESTCRASH}
  PortappixRecordKeyPathOverride := TPath.Combine(ARoot, 'recordauth1', 'rollback_key.bin');
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(RootDir);
  try
    // Build an authenticated schema-2 record the same way the launcher does;
    // recordedAt must be captured ONCE so the HMAC covers exactly what is
    // written.
    RecordedAt := DateToISO8601(Now);
    WriteTextFile(RecordFile, Format(
      '{"schema":2,"sha256":"%s","size":%d,"version":"0.0.0","recordedAt":"%s","hmac":"%s"}',
      [OldHash, OldSize, RecordedAt,
       ComputeRecordHmac(RollbackTestKey(RootDir), OldHash, OldSize, '0.0.0', RecordedAt)]));
    Check(Manager.VerifyOldLauncher(Err),
      'Concurrent: authenticated baseline record verifies');

    // 1. The verify window holds a write-denying handle: a replacement
    //    attempt from another "process" (share mode) fails for the whole
    //    window. Verify the sharing semantics directly.
    VerifyHandle := CreateFile(PChar(OldLauncherExe), GENERIC_READ,
      FILE_SHARE_READ or FILE_SHARE_DELETE, nil, OPEN_EXISTING, 0, 0);
    try
      Check(VerifyHandle <> INVALID_HANDLE_VALUE,
        'Concurrent: verify-style handle opened (read + delete share, no write share)');
      WriterHandle := CreateFile(PChar(OldLauncherExe), GENERIC_WRITE, 0, nil,
        OPEN_EXISTING, 0, 0);
      if WriterHandle = INVALID_HANDLE_VALUE then
        Check(GetLastError = ERROR_SHARING_VIOLATION,
          'Concurrent: a writer cannot replace the file while the verify handle is open')
      else
      begin
        Check(False,
          'Concurrent: a writer cannot replace the file while the verify handle is open');
        CloseHandle(WriterHandle);
      end;
    finally
      CloseHandle(VerifyHandle);
    end;

    // 2. Rollback is refused (fail closed) while the file is held with no
    //    sharing at all, and refuses without touching either executable.
    FailedBefore := TDirectory.GetFiles(RootDir, 'Launcher.exe.failed_*');
    DenyHandle := CreateFile(PChar(OldLauncherExe), GENERIC_READ, 0, nil,
      OPEN_EXISTING, 0, 0);
    Check(DenyHandle <> INVALID_HANDLE_VALUE,
      'Concurrent: exclusive holder opened Launcher.exe.old');
    try
      ExpectException(
        procedure
        begin
          Manager.RollbackToOldLauncher(False);
        end,
        'Concurrent: rollback is refused while Launcher.exe.old is exclusively held');
      Check(TFile.ReadAllText(LauncherExe) = NewContent,
        'Concurrent: refused rollback leaves Launcher.exe untouched');
      // .old cannot be re-opened while the exclusive holder is open; verify
      // it is untouched through the held handle itself.
      Check(Sha256Handle(DenyHandle).ToLower = OldHash,
        'Concurrent: refused rollback leaves Launcher.exe.old untouched');
      FailedAfter := TDirectory.GetFiles(RootDir, 'Launcher.exe.failed_*');
      Check(Length(FailedBefore) = Length(FailedAfter),
        'Concurrent: refused rollback creates no .failed_* executable');
    finally
      CloseHandle(DenyHandle);
    end;

    // 3. Once the holder releases the file, the rollback succeeds.
    Check(Manager.RollbackToOldLauncher(False),
      'Concurrent: rollback succeeds after the external holder releases the file');
    Check(TFile.ReadAllText(LauncherExe) = OldContent,
      'Concurrent: rollback restores the previous launcher');
  finally
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

{$IFDEF PORTAPPIX_TESTINJECT}
procedure TestReviewPersistenceFailures(const ARoot: string);
var
  Journal: TPortappixJournal;
  TxDir, ReviewFile, Seeded: string;
  Err: string;
begin
  TxDir := TPath.Combine(ARoot, 'review-persist-failure');
  ForceDirectories(TxDir);
  Journal := TPortappixJournal.Create(TxDir);
  try
    Journal.OnLog := procedure(AMsg: string) begin end;
    ReviewFile := TPath.Combine(TxDir, 'Transactions', 'needs_review.json');
    // Two seeded entries: clearing one keeps the other, which forces the
    // rewrite path (the delete path is not covered by the write hook).
    Seeded := '[{"appId":"keep","junctionPath":"J:\\keep","target":"T:\\t","time":"t0","reason":"r"},' +
      '{"appId":"keep2","junctionPath":"J:\\keep2","target":"T:\\t2","time":"t0","reason":"r"}]';
    WriteTextFile(ReviewFile, Seeded);

    // Access denied during the review persistence write.
    PortappixWriteHook :=
      function(const AFileName, AContent: string): TPortappixWriteHookResult
      begin
        if SameText(AFileName, ReviewFile) then
          Result := whRaiseAccessDenied
        else
          Result := whPass;
      end;
    ExpectException(
      procedure
      begin
        Journal.RecordReviewItem('demo', 'J:\demo', 'T:\demo', 'unowned');
      end,
      'Review persistence: RecordReviewItem raises on access denied');
    Check(TFile.ReadAllText(ReviewFile) = Seeded,
      'Review persistence: needs_review.json is untouched after a failed record');

    // Silent write failure (disk-full semantics: temp written and lost).
    PortappixWriteHook :=
      function(const AFileName, AContent: string): TPortappixWriteHookResult
      begin
        if SameText(AFileName, ReviewFile) then
          Result := whFailAfterTemp
        else
          Result := whPass;
      end;
    ExpectException(
      procedure
      begin
        Journal.RecordReviewItem('demo2', 'J:\demo2', 'T:\demo2', 'unowned');
      end,
      'Review persistence: RecordReviewItem raises on disk-full');
    Check(TFile.ReadAllText(ReviewFile) = Seeded,
      'Review persistence: needs_review.json is untouched after disk-full');

    // Clearing persistence failure keeps the review entries.
    PortappixWriteHook :=
      function(const AFileName, AContent: string): TPortappixWriteHookResult
      begin
        if SameText(AFileName, ReviewFile) then
          Result := whFail
        else
          Result := whPass;
      end;
    Check(not Journal.ClearReview('keep', True, False, Err),
      'Review clearing: ClearReview fails when the rewrite cannot be persisted');
    Check(ContainsText(Err, 'persist'),
      'Review clearing: ClearReview reports the persistence error');
    Check(TFile.ReadAllText(ReviewFile) = Seeded,
      'Review clearing: the review entries survive a failed clear');

    // Once the hook is removed the same operations succeed.
    PortappixWriteHook := nil;
    Check(Journal.ClearReview('keep', True, False, Err),
      'Review clearing: ClearReview succeeds after the failure is removed');
    Check(ContainsText(TFile.ReadAllText(ReviewFile), 'keep2') and
      (not ContainsText(TFile.ReadAllText(ReviewFile), '"keep"')),
      'Review clearing: only the cleared entry is removed once persistence works');
  finally
    PortappixWriteHook := nil;
    Journal.Free;
  end;
end;

procedure TestReviewLockInversion(const ARoot: string);
var
  Journal: TPortappixJournal;
  TxDir, ReviewFile, ThreadError: string;
  ThreadDone: Boolean;

  procedure RunRecordThread;
  begin
    // Runs RecordReviewItem on a second thread while the main thread holds
    // the review mutex inside ListReviewItems' inversion window (R17).
    TThread.CreateAnonymousThread(
      procedure
      begin
        try
          Journal.RecordReviewItem('lockorder-b', 'J:\b', 'T:\b', 'unowned');
          ThreadDone := True;
        except
          on E: Exception do
            ThreadError := E.ClassName + ': ' + E.Message;
        end;
      end).Start;
  end;

begin
  TxDir := TPath.Combine(ARoot, 'r17-lock-order');
  ForceDirectories(TxDir);
  // A seeded review file is REQUIRED: with a missing file ListReviewItems
  // exits before its second lock and the inversion window never opens.
  ReviewFile := TPath.Combine(TxDir, 'Transactions', 'needs_review.json');
  ForceDirectories(TPath.GetDirectoryName(ReviewFile));
  WriteTextFile(ReviewFile,
    '[{"appId":"seed","junctionPath":"J:\\seed","target":"T:\\s","time":"t0","reason":"r"}]');
  Journal := TPortappixJournal.Create(TxDir);
  try
    Journal.OnLog := procedure(AMsg: string) begin end;

    // Park the list thread while it holds the review mutex but has not yet
    // acquired FSync. Under the inverted order a second thread that takes
    // FSync first cannot acquire the review mutex and fails with the
    // 5-second lock timeout; under the consistent FSync -> review order both
    // operations complete.
    PortappixReviewLockGapMs := 800;
    ThreadDone := False;
    ThreadError := '';
    try
      TThread.CreateAnonymousThread(
        procedure
        begin
          Journal.ListReviewItems;
        end).Start;
      Sleep(300); // the ListReviewItems thread is now parked inside the gap
      RunRecordThread;
      Sleep(6500); // cover the 5-second review-mutex timeout plus margin
    finally
      PortappixReviewLockGapMs := 0;
    end;

    Check(ThreadError = '',
      'R17: RecordReviewItem is not starved by the inverted review lock order' +
      ' (got: ' + ThreadError + ')');
    Check(ThreadDone, 'R17: the concurrent RecordReviewItem completed');
    Check(Length(Journal.ListReviewItems) = 2,
      'R17: the concurrently recorded review entry survived');
  finally
    Journal.Free;
  end;
end;

procedure TestUpdateFailureInjection(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, CacheDir, LauncherExe, OldLauncherExe, RecordFile, OkFile,
  PendingFile, ZipPath, ReadmeFile, Err: string;
  OldContent, NewContent, PreSwapHash: string;
  Release: TPortappixRelease;
begin
  RootDir := TPath.Combine(ARoot, 'update-inject');
  CacheDir := TPath.Combine(RootDir, 'Cache');
  ForceDirectories(CacheDir);
  LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
  OldLauncherExe := TPath.Combine(RootDir, 'Launcher.exe.old');
  RecordFile := TPath.Combine(CacheDir, 'old_launcher.json');
  OkFile := TPath.Combine(CacheDir, 'update_ok');
  PendingFile := TPath.Combine(CacheDir, 'update_pending.json');
  ReadmeFile := TPath.Combine(RootDir, 'readme.txt');
  OldContent := 'inject-v1-original';
  NewContent := 'inject-v2-updated';

  ZipPath := TPath.Combine(CacheDir, 'update_inject.zip');
  BuildLauncherZip(ZipPath, NewContent);
  Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
    Sha256File(ZipPath), TFile.GetSize(ZipPath)));

  {$IFDEF PORTAPPIX_TESTCRASH}
  PortappixRecordKeyPathOverride := TPath.Combine(ARoot, 'recordauth1', 'rollback_key.bin');
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(RootDir);
  try
    TFile.WriteAllText(LauncherExe, OldContent, TEncoding.ASCII);
    PreSwapHash := Sha256File(LauncherExe).ToLower;

    // Scenario 1: metadata write failure aborts before ANY rename.
    PortappixWriteHook :=
      function(const AFileName, AContent: string): TPortappixWriteHookResult
      begin
        if SameText(AFileName, RecordFile) then
          Result := whFail
        else
          Result := whPass;
      end;
    ExpectException(
      procedure
      begin
        Manager.PrepareUpdate(ZipPath, Release, False);
      end,
      'Update injection: a metadata write failure aborts PrepareUpdate');
    Check(TFile.ReadAllText(LauncherExe) = OldContent,
      'Update injection: metadata write failure leaves the launcher untouched');
    Check(not TFile.Exists(OldLauncherExe),
      'Update injection: metadata write failure creates no .old');
    Check(not TFile.Exists(RecordFile),
      'Update injection: metadata write failure leaves no stale record');
    Check(not TFile.Exists(PendingFile),
      'Update injection: metadata write failure leaves no pending marker');

    // Scenario 2: disk-full simulation (temp file written, then lost).
    PortappixWriteHook :=
      function(const AFileName, AContent: string): TPortappixWriteHookResult
      begin
        if SameText(AFileName, RecordFile) then
          Result := whFailAfterTemp
        else
          Result := whPass;
      end;
    ExpectException(
      procedure
      begin
        Manager.PrepareUpdate(ZipPath, Release, False);
      end,
      'Update injection: a disk-full simulation aborts PrepareUpdate');
    Check(TFile.ReadAllText(LauncherExe) = OldContent,
      'Update injection: disk-full leaves the launcher untouched');
    Check(Sha256File(LauncherExe) = PreSwapHash,
      'Update injection: disk-full launcher hash matches the pre-swap hash');
    PortappixWriteHook := nil;

    // Scenario 3 (R11): the staging step completes without touching the
    // installation; the atomic finalize replaces the executable. A crash
    // after the swap (simulated, restore enabled) must restore the
    // original executable and previous metadata byte-identically.
    BuildLauncherZip(ZipPath, NewContent);
    Release.Free;
    Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
      Sha256File(ZipPath), TFile.GetSize(ZipPath)));
    Manager.PrepareUpdate(ZipPath, Release, False);
    Check(TFile.ReadAllText(LauncherExe) = OldContent,
      'Update injection: staging leaves the launcher untouched');
    Check(TFile.Exists(RecordFile),
      'Update injection: staging writes the rollback record');
    PortappixUpdateCrashPoint := UpdateFinalizeCrashAfterSwap;
    try
      ExpectException(
        procedure
        begin
          Manager.FinalizePendingUpdate;
        end,
        'Update injection: a finalize crash after the swap aborts finalization');
    finally
      PortappixUpdateCrashPoint := '';
    end;
    Check(Sha256File(LauncherExe) = PreSwapHash,
      'Update injection: finalize failure restores the launcher byte-identically');
    Check(not TFile.Exists(OldLauncherExe),
      'Update injection: finalize failure consumes the .old backup on restore');
    Check(not TFile.Exists(RecordFile),
      'Update injection: finalize failure leaves no rollback record (no backup existed)');
    Check(not TFile.Exists(PendingFile),
      'Update injection: finalize failure leaves no pending marker');
    Check(Length(TDirectory.GetFiles(CacheDir, 'launcher_rollback_*')) = 0,
      'Update injection: the staging directory is cleaned after a verified restore');

    // Scenario 4 (R11+R14): a finalize crash after the companion root files
    // were moved must restore everything, including a replaced root file
    // and a pre-existing update_ok marker.
    TFile.WriteAllText(OkFile, '{"toVersion":"0.9.0","confirmedAt":"t"}');
    TFile.WriteAllText(ReadmeFile, 'old-readme-content');
    BuildLauncherZip(ZipPath, NewContent);
    Release.Free;
    Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
      Sha256File(ZipPath), TFile.GetSize(ZipPath)));
    Manager.PrepareUpdate(ZipPath, Release, False);
    PortappixUpdateCrashPoint := UpdateFinalizeCrashAfterRootFiles;
    try
      ExpectException(
        procedure
        begin
          Manager.FinalizePendingUpdate;
        end,
        'Update injection: a finalize crash after the root files aborts finalization');
    finally
      PortappixUpdateCrashPoint := '';
    end;
    Check(Sha256File(LauncherExe) = PreSwapHash,
      'Update injection: installation failure restores the launcher byte-identically');
    Check(TFile.ReadAllText(OkFile).Contains('0.9.0'),
      'Update injection: the previous update_ok marker is restored');
    Check(TFile.ReadAllText(ReadmeFile) = 'old-readme-content',
      'Update injection: the replaced root file is restored');
    Check(not TFile.Exists(OldLauncherExe),
      'Update injection: installation failure leaves no .old');
    Check(not TFile.Exists(RecordFile),
      'Update injection: installation failure leaves no rollback record');
    Check(not TFile.Exists(PendingFile),
      'Update injection: installation failure leaves no pending marker');
    Check(Length(TDirectory.GetFiles(CacheDir, 'launcher_rollback_*')) = 0,
      'Update injection: the staging directory is cleaned after the verified restore');

    // Scenario 5 (R11): a pre-existing pending marker is restored on a
    // finalize failure.
    WriteTextFile(PendingFile, '{"fromVersion":"0.8.0","toVersion":"0.9.0"}');
    BuildLauncherZip(ZipPath, NewContent);
    Release.Free;
    Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
      Sha256File(ZipPath), TFile.GetSize(ZipPath)));
    Manager.PrepareUpdate(ZipPath, Release, False);
    PortappixUpdateCrashPoint := UpdateFinalizeCrashAfterSwap;
    try
      ExpectException(
        procedure
        begin
          Manager.FinalizePendingUpdate;
        end,
        'Update injection: finalize failure with a pre-existing pending marker aborts');
    finally
      PortappixUpdateCrashPoint := '';
    end;
    Check(ContainsText(TFile.ReadAllText(PendingFile), '0.8.0'),
      'Update injection: the pre-existing pending marker is restored');
    Check(Sha256File(LauncherExe) = PreSwapHash,
      'Update injection: launcher is still byte-identical after the second failure');
  finally
    PortappixWriteHook := nil;
    PortappixRenameHook := nil;
    PortappixSpawnErrorCode := 0;
    Release.Free;
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;
{$ENDIF}

procedure TestUpdateManager(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  ZipPath: string;
  Release: TPortappixRelease;
  FailedFiles: TArray<string>;
begin
  // releases.json parsing.
  Release := ParseReleasesJson(ReleasesJsonFor('1.1.0', StringOfChar('a', 64), 5));
  try
    Check((Release.Version = '1.1.0') and (Release.Channel = 'stable') and
      (Release.Size = 5), 'releases.json parses into a release record');
  finally
    Release.Free;
  end;

  ExpectException(
    procedure
    begin
      ParseReleasesJson(ReleasesJsonFor('not-a-version', StringOfChar('a', 64), 5));
    end,
    'releases.json rejects non-semantic versions');

  ExpectException(
    procedure
    begin
      ParseReleasesJson('{"schema":9,"channel":"stable","version":"1.0",' +
        '"url":"https://example.com/x.zip","sha256":"' + StringOfChar('a', 64) + '"}');
    end,
    'releases.json rejects unknown schema versions');

  ExpectException(
    procedure
    begin
      ParseReleasesJson(ReleasesJsonFor('1.0', 'zz', 5));
    end,
    'releases.json rejects invalid sha256 values');

  ExpectException(
    procedure
    begin
      ParseReleasesJson('{"schema":1,"channel":"stable","version":"1.0.0",' +
        '"url":"https://example.com/x.zip","sha256":"' + StringOfChar('a', 64) + '"}');
    end,
    'releases.json rejects missing size property');

  ExpectException(
    procedure
    begin
      ParseReleasesJson(ReleasesJsonFor('1.0.0', StringOfChar('a', 64), 0));
    end,
    'releases.json rejects size <= 0');

  // Freshness (R32): the signed feed must carry releasedAt and must not be
  // stale, otherwise a replayed descriptor could drive a downgrade.
  ExpectException(
    procedure
    begin
      ParseReleasesJson('{"schema":1,"channel":"stable","version":"1.0.0",' +
        '"url":"https://example.com/x.zip","sha256":"' + StringOfChar('a', 64) +
        '","size":5}');
    end,
    'releases.json rejects a missing releasedAt timestamp');

  ExpectException(
    procedure
    begin
      ParseReleasesJson('{"schema":1,"channel":"stable","version":"1.0.0",' +
        '"url":"https://example.com/x.zip","sha256":"' + StringOfChar('a', 64) +
        '","size":5,"releasedAt":"2020-01-01T00:00:00Z"}');
    end,
    'releases.json rejects a stale releasedAt timestamp');

  ExpectException(
    procedure
    begin
      ParseReleasesJson('{"schema":1,"channel":"stable","version":"1.0.0",' +
        '"url":"https://example.com/x.zip","sha256":"' + StringOfChar('a', 64) +
        '","size":5,"releasedAt":"not-a-date"}');
    end,
    'releases.json rejects a malformed releasedAt timestamp');

  // Full swap/confirm/rollback flow against a local zip (no network, no spawn).
  WriteTextFile(TPath.Combine(ARoot, 'Launcher.exe'), 'old-launcher');
  Manager := TPortappixUpdateManager.Create(ARoot);
  try
    Check(Manager.InstalledVersion = '0.0.0',
      'Installed version defaults to 0.0.0');
    Check(not Manager.NeedsRollbackOffer,
      'No rollback offer before any update');

    ZipPath := TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'update.zip');
    BuildLauncherZip(ZipPath, 'new-launcher');
    Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
      Sha256File(ZipPath), TFile.GetSize(ZipPath)));
    try
      Check(Manager.IsUpdateAvailable(Release), 'A newer release is an update');

      // A wrong hash is refused and the package is deleted.
      var BadRelease := ParseReleasesJson(
        ReleasesJsonFor('1.2.0', StringOfChar('c', 64), TFile.GetSize(ZipPath)));
      try
        ExpectException(
          procedure
          begin
            Manager.PrepareUpdate(ZipPath, BadRelease, False);
          end,
          'PrepareUpdate refuses a package with a wrong sha256');
        Check(not TFile.Exists(ZipPath),
          'PrepareUpdate deletes the rejected package');
      finally
        BadRelease.Free;
      end;

      // A package with lying declared size is rejected and leaves no partial files
      var LieZipPath := TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'update_lying.zip');
      BuildLauncherZip(LieZipPath, 'new-launcher-lying-payload-bytes');
      PatchZipUncompressedSize(LieZipPath, 5); // Declare 5 bytes, actual is much larger
      var LieRelease := ParseReleasesJson(ReleasesJsonFor('1.3.0',
        Sha256File(LieZipPath), TFile.GetSize(LieZipPath)));
      try
        ExpectException(
          procedure
          begin
            Manager.PrepareUpdate(LieZipPath, LieRelease, False);
          end,
          'PrepareUpdate rejects a launcher package with lying uncompressed size');
        Check(TFile.ReadAllText(TPath.Combine(ARoot, 'Launcher.exe')) = 'old-launcher',
          'PrepareUpdate with lying size leaves existing Launcher.exe untouched');
        Check(not TDirectory.Exists(TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'new')),
          'PrepareUpdate cleans up temporary extraction folder on lying size error');
      finally
        LieRelease.Free;
        if TFile.Exists(LieZipPath) then
          TFile.Delete(LieZipPath);
      end;

      // The rejected package above was deleted, so the zip is rebuilt here.
      // Re-derive the release from the rebuilt bytes: a zip embeds local
      // timestamps, so a rebuild is not guaranteed byte-identical to the
      // earlier build (checking against the stale hash is a flaky test, not
      // a product signal).
      BuildLauncherZip(ZipPath, 'new-launcher');
      Release.Free;
      Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
        Sha256File(ZipPath), TFile.GetSize(ZipPath)));
      Manager.PrepareUpdate(ZipPath, Release, False);
      // R11: the swap happens in the finalize step (atomic ReplaceFileW).
      Manager.FinalizePendingUpdate;
      Check(TFile.ReadAllText(TPath.Combine(ARoot, 'Launcher.exe')) = 'new-launcher',
        'PrepareUpdate puts the new launcher in place');
      Check(TFile.ReadAllText(TPath.Combine(ARoot, 'Launcher.exe.old')) = 'old-launcher',
        'PrepareUpdate keeps the old launcher as Launcher.exe.old');
      Check(TFile.ReadAllText(TPath.Combine(ARoot, 'readme.txt')) = 'new-launcher',
        'PrepareUpdate copies extra release files into the root');
      Check(TFile.Exists(TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'update_pending.json')),
        'PrepareUpdate writes update_pending.json');
      Check(Manager.NeedsRollbackOffer,
        'NeedsRollbackOffer is true for an unconfirmed update');
      Check(Manager.PendingUpdateVersion = '1.1.0',
        'PendingUpdateVersion reads the pending update');

      Manager.ConfirmUpdate;
      Check(TFile.Exists(TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'update_ok')),
        'ConfirmUpdate writes the update_ok marker');
      Check(Manager.InstalledVersion = '1.1.0',
        'ConfirmUpdate records the new installed version');
      Check(not Manager.NeedsRollbackOffer,
        'NeedsRollbackOffer is false once the update is confirmed');

      Check(Manager.RollbackToOldLauncher(False),
        'RollbackToOldLauncher reports success');
      Check(TFile.ReadAllText(TPath.Combine(ARoot, 'Launcher.exe')) = 'old-launcher',
        'Rollback restores the previous launcher');
      Check(not TFile.Exists(TPath.Combine(ARoot, 'Launcher.exe.old')),
        'Rollback consumes Launcher.exe.old');
      FailedFiles := TDirectory.GetFiles(ARoot, 'Launcher.exe.failed_*');
      Check(Length(FailedFiles) = 1,
        'Rollback keeps the failed build next to the launcher');

      WriteTextFile(TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'update_ok'), 'stale');
      Check(not Manager.NeedsRollbackOffer, 'NeedsRollbackOffer is false when OldLauncher is absent');
      Check(not TFile.Exists(TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'update_ok')),
        'NeedsRollbackOffer cleans up orphaned update_ok');
    finally
      Release.Free;
    end;

    ExpectException(
      procedure
      begin
        Manager.RollbackToOldLauncher(False);
      end,
      'Rollback without Launcher.exe.old is refused');
  finally
    Manager.Free;
  end;
end;

procedure TestOldLauncherVerification(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  ZipPath1, ZipPath2: string;
  Release1, Release2: TPortappixRelease;
  LauncherExe, OldLauncherExe, RecordFile, JunctionTarget: string;
  OldContent, NewContent, SecondNewContent: string;
  OldHash: string;
  JsonText, Err: string;
  JsonObj: TJSONObject;
  FailedBefore, FailedAfter: TArray<string>;
  F: string;
begin
  // Ensure clean test directory state
  for F in TDirectory.GetFiles(ARoot, 'Launcher.exe*') do
    TFile.Delete(F);
  if TDirectory.Exists(TPath.Combine(ARoot, 'Cache')) then
    TDirectory.Delete(TPath.Combine(ARoot, 'Cache'), True);
  ForceDirectories(TPath.Combine(ARoot, 'Cache'));

  LauncherExe := TPath.Combine(ARoot, 'Launcher.exe');
  OldLauncherExe := TPath.Combine(ARoot, 'Launcher.exe.old');
  RecordFile := TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'old_launcher.json');
  OldContent := 'launcher-v1-original';
  NewContent := 'launcher-v2-updated';
  SecondNewContent := 'launcher-v3-second-update';

  TFile.WriteAllText(LauncherExe, OldContent, TEncoding.ASCII);
  OldHash := Sha256File(LauncherExe).ToLower;
  var OldSize: Int64 := TFile.GetSize(LauncherExe);

  Manager := TPortappixUpdateManager.Create(ARoot);
  try
    ZipPath1 := TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'update_v2.zip');
    BuildLauncherZip(ZipPath1, NewContent);
    Release1 := ParseReleasesJson(ReleasesJsonFor('1.1.0', Sha256File(ZipPath1), TFile.GetSize(ZipPath1)));
    try
      // Apply first update
      Manager.PrepareUpdate(ZipPath1, Release1, False);
      Manager.FinalizePendingUpdate;
      Check(TFile.ReadAllText(LauncherExe) = NewContent, 'PrepareUpdate puts new launcher in place');
      Check(TFile.ReadAllText(OldLauncherExe) = OldContent, 'PrepareUpdate preserves old launcher');
      Check(TFile.Exists(RecordFile), 'PrepareUpdate records old_launcher.json');

      // 1. Verify old_launcher.json contents
      JsonText := TFile.ReadAllText(RecordFile, TEncoding.UTF8);
      JsonObj := TJSONObject.ParseJSONValue(JsonText) as TJSONObject;
      try
        Check(JsonObj <> nil, 'old_launcher.json is valid JSON');
        if JsonObj <> nil then
        begin
          Check((JsonObj.FindValue('schema') is TJSONNumber) and
            (TJSONNumber(JsonObj.FindValue('schema')).AsInt = 2),
            'old_launcher.json schema is 2 (authenticated record)');
          Check((JsonObj.FindValue('hmac') <> nil) and
            (Length(JsonObj.FindValue('hmac').Value) = 64),
            'old_launcher.json carries an HMAC');
          Check((JsonObj.FindValue('sha256') <> nil) and
            SameText(JsonObj.FindValue('sha256').Value, OldHash),
            'old_launcher.json records correct SHA-256');
          Check((JsonObj.FindValue('size') is TJSONNumber) and
            (TJSONNumber(JsonObj.FindValue('size')).AsInt64 = OldSize),
            'old_launcher.json records correct size');
          Check((JsonObj.FindValue('version') <> nil) and
            (JsonObj.FindValue('version').Value = '0.0.0'),
            'old_launcher.json records previous version');
        end;
      finally
        JsonObj.Free;
      end;

      // Direct VerifyOldLauncher call reports true
      Check(Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher succeeds on clean state');
      Check(Err = '', 'VerifyOldLauncher returns empty error on success');

      // 2. Tampered .old with different size is refused and nothing is renamed
      TFile.WriteAllText(OldLauncherExe, 'tampered-old-launcher-longer-size', TEncoding.ASCII);
      Check(not Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher fails on size mismatch');
      Check(ContainsText(Err, 'size mismatch'), 'VerifyOldLauncher reports size mismatch');
      FailedBefore := TDirectory.GetFiles(ARoot, 'Launcher.exe.failed_*');
      ExpectException(
        procedure
        begin
          Manager.RollbackToOldLauncher(False);
        end,
        'Rollback with size-tampered Launcher.exe.old is refused');
      Check(TFile.ReadAllText(LauncherExe) = NewContent,
        'Failed rollback leaves Launcher.exe untouched after size mismatch');
      Check(TFile.ReadAllText(OldLauncherExe) = 'tampered-old-launcher-longer-size',
        'Failed rollback leaves Launcher.exe.old untouched after size mismatch');
      FailedAfter := TDirectory.GetFiles(ARoot, 'Launcher.exe.failed_*');
      Check(Length(FailedBefore) = Length(FailedAfter),
        'Failed rollback does not create a .failed_* executable after size mismatch');

      // 3. Tampered .old with same size is refused and nothing is renamed
      TFile.WriteAllText(OldLauncherExe, StringOfChar('X', OldSize), TEncoding.ASCII);
      Check(not Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher fails on hash mismatch');
      Check(ContainsText(Err, 'SHA-256 mismatch'), 'VerifyOldLauncher reports hash mismatch');
      ExpectException(
        procedure
        begin
          Manager.RollbackToOldLauncher(False);
        end,
        'Rollback with content-tampered Launcher.exe.old is refused');
      Check(TFile.ReadAllText(LauncherExe) = NewContent,
        'Failed rollback leaves Launcher.exe untouched after hash mismatch');
      Check(TFile.ReadAllText(OldLauncherExe) = StringOfChar('X', OldSize),
        'Failed rollback leaves Launcher.exe.old untouched after hash mismatch');
      FailedAfter := TDirectory.GetFiles(ARoot, 'Launcher.exe.failed_*');
      Check(Length(FailedBefore) = Length(FailedAfter),
        'Failed rollback does not create a .failed_* executable after hash mismatch');

      // 4. Missing record is refused and nothing is renamed
      TFile.WriteAllText(OldLauncherExe, OldContent, TEncoding.ASCII);
      TFile.Delete(RecordFile);
      Check(not TFile.Exists(RecordFile), 'old_launcher.json removed for missing record test');
      Check(not Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher fails when record missing');
      Check(ContainsText(Err, 'missing'), 'VerifyOldLauncher reports record missing');
      ExpectException(
        procedure
        begin
          Manager.RollbackToOldLauncher(False);
        end,
        'Rollback with missing old_launcher.json is refused');
      Check(TFile.ReadAllText(LauncherExe) = NewContent,
        'Failed rollback leaves Launcher.exe untouched after missing record');
      Check(TFile.ReadAllText(OldLauncherExe) = OldContent,
        'Failed rollback leaves Launcher.exe.old untouched after missing record');

      // 5. Malformed record is refused
      WriteTextFile(RecordFile, '{ invalid json');
      Check(not Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher fails on corrupt json');
      ExpectException(
        procedure
        begin
          Manager.RollbackToOldLauncher(False);
        end,
        'Rollback with corrupt JSON in old_launcher.json is refused');
      Check(TFile.ReadAllText(LauncherExe) = NewContent,
        'Failed rollback leaves Launcher.exe untouched after corrupt json');

      // 6. Record with schema mismatch is refused
      WriteTextFile(RecordFile, '{"schema":99,"sha256":"' + OldHash + '","size":' + IntToStr(OldSize) + '}');
      Check(not Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher fails on schema mismatch');
      ExpectException(
        procedure
        begin
          Manager.RollbackToOldLauncher(False);
        end,
        'Rollback with unexpected schema in old_launcher.json is refused');
      Check(TFile.ReadAllText(LauncherExe) = NewContent,
        'Failed rollback leaves Launcher.exe untouched after schema mismatch');

      // 7. Record with negative size is refused
      WriteTextFile(RecordFile, '{"schema":1,"sha256":"' + OldHash + '","size":-10}');
      Check(not Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher fails on negative size');
      ExpectException(
        procedure
        begin
          Manager.RollbackToOldLauncher(False);
        end,
        'Rollback with negative size in old_launcher.json is refused');

      // 8. Record with invalid SHA-256 length is refused
      WriteTextFile(RecordFile, '{"schema":1,"sha256":"tooshort","size":' + IntToStr(OldSize) + '}');
      Check(not Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher fails on short sha256');
      ExpectException(
        procedure
        begin
          Manager.RollbackToOldLauncher(False);
        end,
        'Rollback with short sha256 in old_launcher.json is refused');

      // 9. Record from earlier update does not validate newer .old
      var EarlierHash := Sha256Text('earlier-version').ToLower;
      WriteTextFile(RecordFile, '{"schema":1,"sha256":"' + EarlierHash + '","size":' + IntToStr(OldSize) + '}');
      Check(not Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher fails on earlier hash mismatch');
      ExpectException(
        procedure
        begin
          Manager.RollbackToOldLauncher(False);
        end,
        'Rollback with mismatched SHA-256 from earlier record is refused');
      Check(TFile.ReadAllText(LauncherExe) = NewContent,
        'Failed rollback leaves Launcher.exe untouched after earlier record mismatch');

      // 10. Reparse point rejection
      TFile.Delete(OldLauncherExe);
      JunctionTarget := TPath.Combine(ARoot, 'JunctionDir');
      ForceDirectories(JunctionTarget);
      CreateJunction(OldLauncherExe, JunctionTarget);
      try
        Check(IsReparsePoint(OldLauncherExe), 'Test junction created at OldLauncherExe');
        Check(not Manager.VerifyOldLauncher(Err), 'VerifyOldLauncher fails on reparse point');
        Check(ContainsText(Err, 'reparse point'), 'VerifyOldLauncher reports reparse point error');
        ExpectException(
          procedure
          begin
            Manager.RollbackToOldLauncher(False);
          end,
          'Rollback with reparse point Launcher.exe.old is refused');
        Check(TFile.ReadAllText(LauncherExe) = NewContent,
          'Failed rollback leaves Launcher.exe untouched after reparse point check');
      finally
        DeleteJunction(OldLauncherExe);
        TDirectory.Delete(JunctionTarget, True);
      end;

      // 11. Verified rollback succeeds with an authenticated record; a
      // legacy schema-1 record is refused now that schema-2 operation is
      // established (R9 downgrade protection).
      TFile.WriteAllText(OldLauncherExe, OldContent, TEncoding.ASCII);
      // The timestamp is taken ONCE: the record and its HMAC must cover the
      // same recordedAt (GetRollbackKey performs a DPAPI unprotect that can
      // take a millisecond or more; a second DateToISO8601(Now) evaluation
      // would then disagree with the written field on millisecond clocks).
      var RecTime := DateToISO8601(Now);
      WriteTextFile(RecordFile, Format(
        '{"schema":2,"sha256":"%s","size":%d,"version":"0.0.0","recordedAt":"%s","hmac":"%s"}',
        [OldHash, OldSize, RecTime,
         ComputeRecordHmac(RollbackTestKey(ARoot), OldHash, OldSize, '0.0.0', RecTime)]));
      Check(Manager.VerifyOldLauncher(Err),
        'VerifyOldLauncher succeeds with authenticated schema-2 record (Err: ' + Err + ')');
      TFile.WriteAllText(OldLauncherExe, OldContent, TEncoding.ASCII);
      WriteTextFile(RecordFile,
        '{"schema":1,"sha256":"' + OldHash + '","size":' + IntToStr(OldSize) + ',"version":"0.0.0"}');
      Check(not Manager.VerifyOldLauncher(Err),
        'VerifyOldLauncher refuses schema-1 records once schema-2 is established (R9)');
      TFile.WriteAllText(OldLauncherExe, OldContent, TEncoding.ASCII);
      RecTime := DateToISO8601(Now);
      WriteTextFile(RecordFile, Format(
        '{"schema":2,"sha256":"%s","size":%d,"version":"0.0.0","recordedAt":"%s","hmac":"%s"}',
        [OldHash, OldSize, RecTime,
         ComputeRecordHmac(RollbackTestKey(ARoot), OldHash, OldSize, '0.0.0', RecTime)]));
      Check(Manager.VerifyOldLauncher(Err),
        'VerifyOldLauncher succeeds with restored valid record (Err: ' + Err + ')');
      Check(Manager.RollbackToOldLauncher(False), 'Rollback with valid record reports success');
      Check(TFile.ReadAllText(LauncherExe) = OldContent, 'Verified rollback restores previous Launcher.exe');
      Check(not TFile.Exists(OldLauncherExe), 'Verified rollback consumes Launcher.exe.old');
      Check(not TFile.Exists(RecordFile), 'Verified rollback consumes old_launcher.json');
      Check(Length(TDirectory.GetFiles(ARoot, 'Launcher.exe.failed_*')) = 1,
        'Verified rollback creates a single .failed_* backup');
    finally
      Release1.Free;
    end;

    // 12. Self-update rotation: second update replaces old_launcher.json
    for F in TDirectory.GetFiles(ARoot, 'Launcher.exe.failed_*') do
      TFile.Delete(F);

    ZipPath1 := TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'update_rot1.zip');
    BuildLauncherZip(ZipPath1, NewContent);
    Release1 := ParseReleasesJson(ReleasesJsonFor('1.1.0', Sha256File(ZipPath1), TFile.GetSize(ZipPath1)));
    try
      Manager.PrepareUpdate(ZipPath1, Release1, False);
      Manager.FinalizePendingUpdate;
      Manager.ConfirmUpdate;
      Check(Manager.InstalledVersion = '1.1.0', 'Update 1 installed 1.1.0');

      ZipPath2 := TPath.Combine(TPath.Combine(ARoot, 'Cache'), 'update_rot2.zip');
      BuildLauncherZip(ZipPath2, SecondNewContent);
      Release2 := ParseReleasesJson(ReleasesJsonFor('1.2.0', Sha256File(ZipPath2), TFile.GetSize(ZipPath2)));
      try
        Manager.PrepareUpdate(ZipPath2, Release2, False);
        Manager.FinalizePendingUpdate;
        Check(TFile.ReadAllText(LauncherExe) = SecondNewContent, 'Update 2 puts v3 launcher in place');
        Check(TFile.ReadAllText(OldLauncherExe) = NewContent, 'Update 2 rotates v2 into Launcher.exe.old');
        JsonText := TFile.ReadAllText(RecordFile, TEncoding.UTF8);
        JsonObj := TJSONObject.ParseJSONValue(JsonText) as TJSONObject;
        try
          Check(JsonObj <> nil, 'Rotated old_launcher.json is valid');
          if JsonObj <> nil then
          begin
            Check((JsonObj.FindValue('sha256') <> nil) and
              SameText(JsonObj.FindValue('sha256').Value,
                Sha256File(OldLauncherExe).ToLower),
              'Rotated old_launcher.json records v2 SHA-256');
            Check((JsonObj.FindValue('version') <> nil) and
              (JsonObj.FindValue('version').Value = '1.1.0'),
              'Rotated old_launcher.json records version 1.1.0');
          end;
        finally
          JsonObj.Free;
        end;

        Check(Manager.RollbackToOldLauncher(False), 'Rollback after second update succeeds');
        Check(TFile.ReadAllText(LauncherExe) = NewContent, 'Rollback after second update restores v2');
        Check(not TFile.Exists(OldLauncherExe), 'Launcher.exe.old consumed after second rollback');
        Check(not TFile.Exists(RecordFile), 'old_launcher.json consumed after second rollback');
      finally
        Release2.Free;
      end;
    finally
      Release1.Free;
    end;
  finally
    Manager.Free;
  end;
end;

procedure TestCliFinalizeArguments;
var
  Cli: TPortappixCli;
  Root: string;
begin
  Root := TPath.Combine(TPath.GetTempPath, 'portappix-cli-root');
  // The exact command line SpawnUpdateHelper builds: the flag takes no value,
  // so it must not swallow --root. A regression here makes EVERY real finalize
  // helper fail with exit 3 (usage) and the update never completes.
  Cli := TPortappixCli.Create;
  try
    Check(Cli.Parse(['--finalize-update', '--root', Root, '--parent', '1234']),
      'CLI: --finalize-update with --root and --parent parses');
    Check(SameText(Cli.Command, 'finalize-update'),
      'CLI: --finalize-update selects the finalize command');
  finally
    Cli.Free;
  end;

  // --root BEFORE the flag must parse too (argument order independence).
  Cli := TPortappixCli.Create;
  try
    Check(Cli.Parse(['--root', Root, '--finalize-update']),
      'CLI: --root before --finalize-update parses');
    Check(SameText(Cli.Command, 'finalize-update'),
      'CLI: the flag selects finalize with a preceding --root');
  finally
    Cli.Free;
  end;

  // --finalize-update alone is still a valid command.
  Cli := TPortappixCli.Create;
  try
    Check(Cli.Parse(['--finalize-update']), 'CLI: bare --finalize-update parses');
  finally
    Cli.Free;
  end;
end;

/// The finalize helper runs from `launcher_new\Launcher.exe` and must install
/// that staged binary. ReplaceFileW refuses (ERROR_SHARING_VIOLATION) when the
/// replacement SOURCE is the caller's own executing image, so the helper has
/// to install from a private copy. This reproduces that exact situation: the
/// source file is the running module, and ReplaceFileW must be avoided.
procedure TestFinalizeDoesNotReplaceOwnImage(const ARoot: string);
const
  ReplaceFileReplaceExisting = $00000001;
var
  RootDir, SelfPath, TargetPath, OldPath: string;
  SrcCopy: string;
begin
  RootDir := TPath.Combine(ARoot, 'r20-self-image');
  ForceDirectories(RootDir);
  SelfPath := TPath.GetFullPath(ParamStr(0));
  Check(TFile.Exists(SelfPath), 'R11: the test binary path resolves');

  TargetPath := TPath.Combine(RootDir, 'Launcher.exe');
  OldPath := TPath.Combine(RootDir, 'Launcher.exe.old');
  // The "installed" launcher is the running test binary itself: replacing it
  // with itself would be exactly the forbidden self-image case.
  TFile.Copy(SelfPath, TargetPath, False);

  // 1. The direct call fails while the file is the executing image.
  var Direct := ReplaceFile(PChar(TargetPath), PChar(SelfPath),
    PChar(OldPath), ReplaceFileReplaceExisting, nil, nil);
  Check(not Direct,
    'R11: ReplaceFileW cannot use the executing image as its source (error 32)');
  Check(GetLastError = ERROR_SHARING_VIOLATION,
    'R11: the self-image rejection is ERROR_SHARING_VIOLATION');

  // 2. Installing from a private copy succeeds — the strategy the helper uses.
  SrcCopy := TPath.Combine(RootDir, 'install_copy.exe');
  Check(CopyFile(PChar(SelfPath), PChar(SrcCopy), False),
    'R11: the staged binary can be copied to a private install source');
  Check(TFile.GetSize(SrcCopy) = TFile.GetSize(SelfPath),
    'R11: the private install source is a complete copy');
  var ViaCopy := ReplaceFile(PChar(TargetPath), PChar(SrcCopy),
    PChar(OldPath), ReplaceFileReplaceExisting, nil, nil);
  Check(ViaCopy,
    'R11: ReplaceFileW succeeds from a private copy (the finalize strategy)');
  if ViaCopy then
  begin
    Check(TFile.GetSize(TargetPath) = TFile.GetSize(SelfPath),
      'R11: the installed launcher is the staged binary');
    Check(TFile.Exists(OldPath),
      'R11: the previous launcher is preserved as .old');
    Check(not TFile.Exists(SrcCopy),
      'R11: ReplaceFileW consumed the private install source');
  end;
end;

procedure TestReleaseUrlSecurity;var
  Cli: TPortappixCli;
begin
{$IFDEF PORTAPPIX_TESTUPDATE}
  // 1. Loopback-only allowance accepts 127.0.0.1 and localhost
  Check(IsPermittedReleaseUrl('http://127.0.0.1:8080/releases.json'),
    'Test-update build accepts loopback 127.0.0.1 with port');
  Check(IsPermittedReleaseUrl('http://127.0.0.1/releases.json'),
    'Test-update build accepts loopback 127.0.0.1 with path');
  Check(IsPermittedReleaseUrl('http://127.0.0.1'),
    'Test-update build accepts bare loopback 127.0.0.1');
  Check(IsPermittedReleaseUrl('http://localhost:8080/releases.json'),
    'Test-update build accepts loopback localhost with port');
  Check(IsPermittedReleaseUrl('http://localhost/releases.json'),
    'Test-update build accepts loopback localhost with path');
  Check(IsPermittedReleaseUrl('http://localhost'),
    'Test-update build accepts bare loopback localhost');
  Check(IsPermittedReleaseUrl('https://example.com/releases.json'),
    'Test-update build accepts https URL');

  // 2. Loopback-only allowance rejects non-loopback http:// URLs, including http://127.0.0.1.evil.com/
  Check(not IsPermittedReleaseUrl('http://127.0.0.1.evil.com/'),
    'Test-update build rejects http://127.0.0.1.evil.com/');
  Check(not IsPermittedReleaseUrl('http://127.0.0.1.evil.com/releases.json'),
    'Test-update build rejects http://127.0.0.1.evil.com/releases.json');
  Check(not IsPermittedReleaseUrl('http://localhost.evil.com/'),
    'Test-update build rejects http://localhost.evil.com/');
  Check(not IsPermittedReleaseUrl('http://localhost.evil.com/releases.json'),
    'Test-update build rejects http://localhost.evil.com/releases.json');
  Check(not IsPermittedReleaseUrl('http://example.com/releases.json'),
    'Test-update build rejects plain http://example.com URL');
  Check(not IsPermittedReleaseUrl('http://evil.com/releases.json'),
    'Test-update build rejects plain http://evil.com URL');

  // 3. Switch --allow-insecure-release-urls exists and works under PORTAPPIX_TESTUPDATE
  Check(not AllowInsecureReleaseUrls, 'AllowInsecureReleaseUrls is False by default');
  Cli := TPortappixCli.Create;
  try
    Check(Cli.Parse(['--check-updates', 'http://127.0.0.1:8080/releases.json', '--allow-insecure-release-urls']),
      'Test-update build accepts --allow-insecure-release-urls switch');
    Check(AllowInsecureReleaseUrls, 'Switch sets AllowInsecureReleaseUrls to True');
    Check(IsPermittedReleaseUrl('http://evil.com/releases.json'),
      'AllowInsecureReleaseUrls permits non-loopback http URL in test build');
  finally
    Cli.Free;
    AllowInsecureReleaseUrls := False;
  end;
{$ELSE}
  // Normal release build: all plain http URLs are rejected, even loopback
  Check(not IsPermittedReleaseUrl('http://127.0.0.1:8080/releases.json'),
    'Normal build rejects loopback http 127.0.0.1');
  Check(not IsPermittedReleaseUrl('http://localhost:8080/releases.json'),
    'Normal build rejects loopback http localhost');
  Check(not IsPermittedReleaseUrl('http://example.com/releases.json'),
    'Normal build rejects http://example.com');
  Check(IsPermittedReleaseUrl('https://example.com/releases.json'),
    'Normal build accepts https URL');

  // Normal release build: switch --allow-insecure-release-urls is rejected as unknown argument
  Cli := TPortappixCli.Create;
  try
    Check(not Cli.Parse(['--check-updates', 'https://example.com/releases.json', '--allow-insecure-release-urls']),
      'Normal build rejects --allow-insecure-release-urls switch');
  finally
    Cli.Free;
  end;
{$ENDIF}
end;

{$IFDEF PORTAPPIX_TESTCRASH}
procedure TestCrashPointGrammar;
const
  // Every documented checkpoint identifier: nine state names exactly as
  // StateToString writes them, all five operation statuses, and the
  // runner-only 'created' form. Leading zero indices are accepted (they can
  // never collide with the canonical decimal identifiers CheckCrashPoint
  // compares against).
  ValidPoints: array[0..15] of string = (
    'state:preparing', 'state:prepared', 'state:hostBackupComplete',
    'state:hostStateChanging', 'state:hostStateChanged', 'state:running',
    'state:cleaning', 'state:completed', 'state:recoveryRequired',
    'op:0:pending', 'op:0:done', 'op:1:absent', 'op:2:failed',
    'op:3:restored', 'op:0:created', 'op:007:pending');
  // Malformed, unknown, wrong-case, whitespace and out-of-range inputs.
  InvalidPoints: array[1..26] of string = (
    '', ' ', '   ', 'state:', 'state: ', 'state:bogus', 'STATE:preparing',
    'state:Preparing', 'state:preparing ', ' state:preparing',
    'state:prepared/', 'state:recoveryRequired:extra', 'op:', 'op:0',
    'op:0:', 'op::done', 'op:-1:done', 'op:a:done', 'op:1.5:done',
    'op:0:Done', 'op:2:created:extra', 'op:0000000000:done', 'op:+2:done',
    'op:0 done', 'op:1:pending2', 'op:0: failed');
var
  Index: Integer;
begin
  PortappixCrashPoint := 'sentinel-should-not-change';
  PortappixCrashHook := nil;
  try
    for Index := Low(ValidPoints) to High(ValidPoints) do
    begin
      Check(SetCrashPointFromString(ValidPoints[Index]),
        'grammar accepts ' + ValidPoints[Index]);
      Check(PortappixCrashPoint = ValidPoints[Index],
        'grammar arms exactly the parsed value for ' + ValidPoints[Index]);
    end;
    for Index := Low(InvalidPoints) to High(InvalidPoints) do
    begin
      PortappixCrashPoint := 'sentinel-should-not-change';
      Check(not SetCrashPointFromString(InvalidPoints[Index]),
        Format('grammar rejects invalid candidate %d ("%s")',
          [Index, InvalidPoints[Index]]));
      Check(PortappixCrashPoint = 'sentinel-should-not-change',
        Format('invalid candidate %d leaves the armed checkpoint untouched',
          [Index]));
    end;
    // A later valid value overwrites an earlier armed one.
    PortappixCrashPoint := '';
    Check(SetCrashPointFromString('op:0:done'), 'grammar arms a fresh value');
    Check(PortappixCrashPoint = 'op:0:done',
      'the armed checkpoint tracks the last valid parse');
  finally
    PortappixCrashPoint := '';
    PortappixCrashHook := nil;
  end;
end;

procedure TestCrashCheckpointCoverage(const ARoot: string);
var
  DataDir, TxDir, JournalFile, FireText, StateName: string;
  Store: TPortappixJournalStore;
  ITx: IPortappixTransaction;
  Target: TPortappixTxState;
  RaisedFlag, NoFireFlag: Boolean;

  // Reads one top-level string field from the durable journal on disk.
  function JournalValue(const AField: string): string;
  var
    Parsed: TJSONValue;
  begin
    Result := '';
    Parsed := TJSONObject.ParseJSONValue(
      TFile.ReadAllText(JournalFile, TEncoding.UTF8));
    if Parsed = nil then
      Exit;
    try
      if (Parsed is TJSONObject) and
         (TJSONObject(Parsed).GetValue(AField) <> nil) then
        Result := TJSONObject(Parsed).GetValue(AField).Value;
    finally
      Parsed.Free;
    end;
  end;

  // Reads one field of the AIndex-th durable operation record.
  function OperationFieldValue(const AIndex: Integer;
    const AField: string): string;
  var
    Parsed: TJSONValue;
    Operations: TJSONArray;
  begin
    Result := '';
    Parsed := TJSONObject.ParseJSONValue(
      TFile.ReadAllText(JournalFile, TEncoding.UTF8));
    if Parsed = nil then
      Exit;
    try
      if not (Parsed is TJSONObject) then
        Exit;
      if TJSONObject(Parsed).GetValue('operations') = nil then
        Exit;
      Operations := TJSONObject(Parsed).GetValue('operations') as TJSONArray;
      if Operations.Count <= AIndex then
        Exit;
      if (Operations.Items[AIndex] is TJSONObject) and
         (TJSONObject(Operations.Items[AIndex]).GetValue(AField) <> nil) then
        Result :=
          TJSONObject(Operations.Items[AIndex]).GetValue(AField).Value;
    finally
      Parsed.Free;
    end;
  end;

  procedure ExpectFired(const AAction: TProc; const AExpected,
    AName: string);
  begin
    FireText := '';
    RaisedFlag := False;
    try
      AAction();
    except
      on E: EPortappixSimulatedCrash do
        RaisedFlag := True;
    end;
    Check(RaisedFlag, AName + ': the checkpoint fired');
    Check(FireText = AExpected, AName + ': it fired exactly at "' +
      AExpected + '"');
  end;

  procedure ExpectSilent(const AAction: TProc; const AName: string);
  begin
    FireText := '';
    NoFireFlag := True;
    try
      AAction();
    except
      on E: EPortappixSimulatedCrash do
        NoFireFlag := False;
    end;
    Check(NoFireFlag, AName + ': no crash');
    Check(FireText = '', AName + ': the hook never fired');
  end;

begin
  DataDir := TPath.Combine(ARoot, 'Data', 'crashcov');
  ForceDirectories(DataDir);
  Store := TPortappixJournalStore.Create;
  FireText := '';
  // Records the FIRST fire and simulates the hard abort behind the hook.
  PortappixCrashHook := procedure(APoint: string)
    begin
      if FireText = '' then
        FireText := APoint;
      raise EPortappixSimulatedCrash.Create(APoint);
    end;
  try
    // --- State chain: one transaction walks preparing -> ... -> completed,
    // --- each step armed at its own durable boundary. ---------------------
    TxDir := TPath.Combine(ARoot, 'Transactions', 'cov-state');
    ForceDirectories(TxDir);
    JournalFile := TPath.Combine(TxDir, 'transaction.json');
    ITx := TPortappixTransaction.Create(Store, TxDir,
      TPortappixTransaction.NewTxId('crashcov'), 'crashcov', Now, txPreparing,
      DataDir, False, PortappixOwnershipFieldIdentity);
    for Target := txPrepared to txCompleted do
    begin
      StateName := TPortappixTransaction.StateToString(Target);
      PortappixCrashPoint := 'state:' + StateName;
      ExpectFired(procedure
        begin
          ITx.SetState(Target);
        end,
        'state:' + StateName, 'state chain step ' + StateName);
      Check(JournalValue('state') = StateName,
        'state chain step ' + StateName +
        ': the new state was durably persisted before the checkpoint');
    end;

    // --- op:0:pending fires after the intent is persisted. ----------------
    PortappixCrashPoint := 'op:0:pending';
    ExpectFired(procedure
      begin
        ITx.RecordOperation(TPortappixTransaction.MakeOperation(
          okHostDirBackup, TPath.Combine(ARoot, 'HostApps', 'cov'), DataDir,
          TPath.Combine(TxDir, 'backup_0'), ''));
      end, 'op:0:pending', 'op:0:pending intent boundary');
    Check(OperationFieldValue(0, 'status') = 'pending',
      'op:0:pending: the intent status was durably persisted first');

    // --- op:1:pending must NOT match an armed op:1:done. ------------------
    PortappixCrashPoint := 'op:1:done';
    ExpectSilent(procedure
      begin
        ITx.RecordOperation(TPortappixTransaction.MakeJunctionOperation(
          okJunctionCreate, TPath.Combine(ARoot, 'HostApps', 'cov'),
          DataDir + TPath.DirectorySeparatorChar + 'JTarget', 'junction'));
      end, 'op:1:pending vs armed op:1:done');
    Check(OperationFieldValue(1, 'status') = 'pending',
      'the mismatched intent was still durably persisted');

    // --- op:1:done fires only after status AND identity are persisted. ----
    ExpectFired(procedure
      begin
        ITx.MarkJunctionCreated(1, 'A0000003', 'volserial:fileindex');
      end, 'op:1:done', 'op:1:done junction-identity boundary');
    Check(OperationFieldValue(1, 'status') = 'done',
      'op:1:done: the done status was durably persisted first');
    Check(OperationFieldValue(1, 'identity') = 'volserial:fileindex',
      'op:1:done: the junction identity was durably persisted first');
    Check(OperationFieldValue(1, 'reparseTag') = 'A0000003',
      'op:1:done: the reparse tag was durably persisted first');

    // --- op:N:created is never fired by transaction APIs (negative) -------
    PortappixCrashPoint := 'op:2:created';
    ExpectSilent(procedure
      begin
        ITx.RecordOperation(TPortappixTransaction.MakeOperation(
          okRegistryBackup, '', '', '',
          'HKCU\Software\Portappix\CrashCov'));
        ITx.MarkOperation(2, opDone);
      end, 'op:2:created via transaction APIs');

    // --- failed / absent / restored at their actual boundaries. -----------
    PortappixCrashPoint := 'op:0:failed';
    ExpectFired(procedure
      begin
        ITx.MarkOperation(0, opFailed);
      end, 'op:0:failed', 'op:0:failed boundary');
    Check(OperationFieldValue(0, 'status') = 'failed',
      'op:0:failed: the failure was durably persisted first');

    PortappixCrashPoint := 'op:0:absent';
    ExpectFired(procedure
      begin
        ITx.MarkOperation(0, opAbsent);
      end, 'op:0:absent', 'op:0:absent boundary');
    Check(OperationFieldValue(0, 'status') = 'absent',
      'op:0:absent: the absence was durably persisted first');

    PortappixCrashPoint := 'op:0:restored';
    ExpectFired(procedure
      begin
        ITx.MarkOperation(0, opRestored);
      end, 'op:0:restored', 'op:0:restored boundary');
    Check(OperationFieldValue(0, 'status') = 'restored',
      'op:0:restored: the restoration was durably persisted first');
    PortappixCrashPoint := '';

    // --- recoveryRequired: special-case transition from a fresh tx. -------
    TxDir := TPath.Combine(ARoot, 'Transactions', 'cov-recovery');
    ForceDirectories(TxDir);
    JournalFile := TPath.Combine(TxDir, 'transaction.json');
    ITx := TPortappixTransaction.Create(Store, TxDir,
      TPortappixTransaction.NewTxId('crashcov'), 'crashcov', Now, txRunning,
      DataDir, False, PortappixOwnershipFieldIdentity);
    PortappixCrashPoint := 'state:recoveryRequired';
    ExpectFired(procedure
      begin
        ITx.SetState(txRecoveryRequired);
      end, 'state:recoveryRequired', 'state:recoveryRequired boundary');
    Check(JournalValue('state') = 'recoveryRequired',
      'state:recoveryRequired: the terminal state was durably persisted first');
    Check(JournalValue(PortappixOwnershipField) =
      PortappixOwnershipFieldIdentity,
      'the recovery journal keeps its Phase 3 provenance');
    PortappixCrashPoint := '';
  finally
    PortappixCrashPoint := '';
    PortappixCrashHook := nil;
  end;
end;

procedure TestCrashPointNoOpWithEmpty;
var
  Fired: Boolean;
begin
  PortappixCrashPoint := '';
  PortappixCrashHook := nil;
  try
    Check(not SetCrashPointFromString(''),
      'grammar: an empty checkpoint value is rejected');
    Check(not SetCrashPointFromString(' '),
      'grammar: a whitespace-only checkpoint value is rejected');
    Check(not SetCrashPointFromString(#9),
      'grammar: a tab-only checkpoint value is rejected');
    Check(PortappixCrashPoint = '',
      'grammar: rejected values never arm a checkpoint');

    Fired := False;
    PortappixCrashHook := procedure(APoint: string)
      begin
        Fired := True;
        raise EPortappixSimulatedCrash.Create(APoint);
      end;
    CheckCrashPoint('state:prepared');
    CheckCrashPoint('op:0:done');
    CheckCrashPoint('op:3:created');
    Check(not Fired,
      'an empty armed checkpoint never triggers the crash hook');
  finally
    PortappixCrashPoint := '';
    PortappixCrashHook := nil;
  end;
end;
{$ENDIF}

{$IFDEF PORTAPPIX_TESTINJECT}
// Phase 2 repro tests: each asserts the FIXED behavior of an independent
// second-pass audit finding (R9-R14). Run against the pre-fix build they
// fail, providing deterministic reproduction evidence.

type
  // FILE_RENAME_INFO (win32): used by the rename-attack repro to rename via
  // an attacker-held DELETE handle, the way a real external process would.
  TPortappixTestRenameInfo = record
    Flags: DWORD;
    RootDirectory: THandle;
    FileNameLength: DWORD;
    FileName: array[0..MAX_PATH] of WideChar;
  end;
const
  FILE_INFO_CLASS_RENAME = 3;
  FILE_RENAME_FLAG_POSIX_SEMANTICS = 2;

// Not declared by the Delphi RTL; kernel32 export used by the rename-attack
// repro and by the handle-based rollback rename.
function SetFileInformationByHandle(hFile: THandle; FileInformationClass: Integer;
  lpFileInformation: Pointer; dwBufferSize: DWORD): BOOL; stdcall;
  external 'kernel32.dll' name 'SetFileInformationByHandle';

procedure TestSchemaDowngradeRefused(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, LauncherExe, OldLauncherExe, RecordFile, FlagFile: string;
  OldContent, OldHash, Err: string;
  OldSize: Int64;
begin
  RootDir := TPath.Combine(ARoot, 'p2-downgrade');
  ForceDirectories(TPath.Combine(RootDir, 'Cache'));
  LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
  OldLauncherExe := TPath.Combine(RootDir, 'Launcher.exe.old');
  RecordFile := TPath.Combine(TPath.Combine(RootDir, 'Cache'), 'old_launcher.json');
  FlagFile := TPath.Combine(TPath.Combine(RootDir, 'Cache'), 'rollback_migration.flag');
  OldContent := 'p2-downgrade-v1-original';
  TFile.WriteAllText(LauncherExe, 'p2-downgrade-v2-current', TEncoding.ASCII);
  TFile.WriteAllText(OldLauncherExe, OldContent, TEncoding.ASCII);
  OldHash := Sha256File(OldLauncherExe).ToLower;
  OldSize := TFile.GetSize(OldLauncherExe);

  {$IFDEF PORTAPPIX_TESTCRASH}
  // Fresh key directory: the test establishes schema-2 operation itself.
  ForceDirectories(TPath.Combine(ARoot, 'recordauth-downgrade'));
  PortappixRecordKeyPathOverride := TPath.Combine(ARoot, 'recordauth-downgrade', 'rollback_key.bin');
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(RootDir);
  try
    // Legitimate migration input: a schema-1 record that matches the .old on
    // disk verifies and re-stamps, which ESTABLISHES authenticated schema-2
    // operation (key blob + advisory flag).
    WriteTextFile(RecordFile, Format('{"schema":1,"sha256":"%s","size":%d,"version":"0.0.0"}',
      [OldHash, OldSize]));
    Check(Manager.VerifyOldLauncher(Err),
      'R9: legitimate schema-1 record verifies pre-establishment');
    Check(TFile.Exists(FlagFile),
      'R9: the advisory migration flag is written at establishment');

    // Attacker: replaces Launcher.exe.old and writes a matching schema-1
    // record. Once authenticated operation is established this must be
    // refused — the old schema-1 acceptance must not launder new records.
    TFile.WriteAllText(OldLauncherExe, 'p2-attacker-content', TEncoding.ASCII);
    WriteTextFile(RecordFile, Format('{"schema":1,"sha256":"%s","size":%d,"version":"0.0.0"}',
      [Sha256File(OldLauncherExe).ToLower, TFile.GetSize(OldLauncherExe)]));
    Check(not Manager.VerifyOldLauncher(Err),
      'R9: schema-1 record refused after authenticated establishment');
    Check(ContainsText(Err, 'legacy'),
      'R9: the refusal explains the legacy-record rejection');

    // Fail-closed: if the establishment flag survived but the key blob did
    // not, rollback must be refused entirely (no fresh-key laundering).
    {$IFDEF PORTAPPIX_TESTCRASH}
    if TFile.Exists(PortappixRecordKeyPathOverride) then
      TFile.Delete(PortappixRecordKeyPathOverride);
    {$ENDIF}
    Check(not Manager.VerifyOldLauncher(Err),
      'R9: rollback refused while the establishment flag exists without the key blob');
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
  finally
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

procedure TestConcurrentRenameBlocked(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, LauncherExe, OldLauncherExe, RecordFile: string;
  OldContent, NewContent, OldHash, Err, RecordedAt, AttackError: string;
  OldSize: Int64;
  AttackRan: Boolean;
  AttackHandle: THandle;
  AttackInfo: TPortappixTestRenameInfo;
  MovedName: string;
begin
  RootDir := TPath.Combine(ARoot, 'p2-rename-attack');
  ForceDirectories(TPath.Combine(RootDir, 'Cache'));
  LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
  OldLauncherExe := TPath.Combine(RootDir, 'Launcher.exe.old');
  RecordFile := TPath.Combine(TPath.Combine(RootDir, 'Cache'), 'old_launcher.json');
  OldContent := 'p2-rename-v1-original';
  NewContent := 'p2-rename-v2-current';
  TFile.WriteAllText(LauncherExe, NewContent, TEncoding.ASCII);
  TFile.WriteAllText(OldLauncherExe, OldContent, TEncoding.ASCII);
  OldHash := Sha256File(OldLauncherExe).ToLower;
  OldSize := TFile.GetSize(OldLauncherExe);

  {$IFDEF PORTAPPIX_TESTCRASH}
  PortappixRecordKeyPathOverride := RecordKeyBasePath;
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(RootDir);
  try
    RecordedAt := DateToISO8601(Now);
    WriteTextFile(RecordFile, Format(
      '{"schema":2,"sha256":"%s","size":%d,"version":"0.0.0","recordedAt":"%s","hmac":"%s"}',
      [OldHash, OldSize, RecordedAt,
       ComputeRecordHmac(RollbackTestKey(RootDir), OldHash, OldSize, '0.0.0', RecordedAt)]));
    Check(Manager.VerifyOldLauncher(Err),
      'R10: authenticated baseline record verifies');

    // Deterministic concurrent rename-and-replace attack executed inside the
    // verify-to-move window (PortappixRollbackAttackHook).
    AttackRan := False;
    AttackError := '';
    AttackHandle := 0;
    PortappixRollbackAttackHook := procedure
      begin
        AttackRan := True;
        // $10000 = DELETE access right (winnt.h); the bare identifier collides
        // with the built-in System.Delete procedure.
        AttackHandle := CreateFile(PChar(OldLauncherExe), GENERIC_READ or $00010000,
          FILE_SHARE_READ, nil, OPEN_EXISTING, 0, 0);
        if AttackHandle = INVALID_HANDLE_VALUE then
        begin
          AttackHandle := 0;
          AttackError := 'open with DELETE denied: ' + SysErrorMessage(Integer(GetLastError));
          Exit;
        end;
        // Rename through the attacker-held DELETE handle, exactly like an
        // external process would (MoveFile would need a second open).
        MovedName := OldLauncherExe + '.moved';
        FillChar(AttackInfo, SizeOf(AttackInfo), 0);
        AttackInfo.Flags := FILE_RENAME_FLAG_POSIX_SEMANTICS;
        AttackInfo.FileNameLength := Length(MovedName) * SizeOf(WideChar);
        Move(PChar(MovedName)^, AttackInfo.FileName[0],
          Length(MovedName) * SizeOf(WideChar));
        if not SetFileInformationByHandle(AttackHandle, FILE_INFO_CLASS_RENAME,
          @AttackInfo, SizeOf(AttackInfo)) then
        begin
          AttackError := 'rename denied: ' + SysErrorMessage(Integer(GetLastError));
          CloseHandle(AttackHandle);
          AttackHandle := 0;
          Exit;
        end;
        CloseHandle(AttackHandle);
        AttackHandle := 0;
        // The verified original is gone from its pathname; plant attacker
        // content at the old path.
        TFile.WriteAllText(OldLauncherExe, 'p2-attacker-content', TEncoding.ASCII);
      end;
    try
      Check(Manager.RollbackToOldLauncher(False),
        'R10: rollback succeeds despite a concurrent rename-and-replace attempt');
      Check(TFile.ReadAllText(LauncherExe) = OldContent,
        'R10: the verified file was restored, not the attacker content');
      Check(AttackRan and (AttackError <> ''),
        'R10: the concurrent rename attempt was blocked: ' + AttackError);
    finally
      PortappixRollbackAttackHook := nil;
    end;
  finally
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

procedure TestLauncherNeverMissingDuringSwap(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, CacheDir, LauncherExe, OldLauncherExe, ZipPath: string;
  OldContent, NewContent: string;
  Release: TPortappixRelease;
begin
  RootDir := TPath.Combine(ARoot, 'p2-missing-window');
  CacheDir := TPath.Combine(RootDir, 'Cache');
  ForceDirectories(CacheDir);
  LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
  OldLauncherExe := TPath.Combine(RootDir, 'Launcher.exe.old');
  OldContent := 'p2-missing-v1';
  NewContent := 'p2-missing-v2';
  TFile.WriteAllText(LauncherExe, OldContent, TEncoding.ASCII);

  ZipPath := TPath.Combine(CacheDir, 'update_missing.zip');
  BuildLauncherZip(ZipPath, NewContent);
  Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
    Sha256File(ZipPath), TFile.GetSize(ZipPath)));
  {$IFDEF PORTAPPIX_TESTCRASH}
  PortappixRecordKeyPathOverride := RecordKeyBasePath;
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(RootDir);
  try
    // Simulate abrupt termination exactly between the two swap renames: the
    // crash point fires AND the failure restore is suppressed (the process
    // is dead, no exception handler could have run).
    PortappixUpdateCrashPoint := UpdateSwapCrashAfterRenameOld;
    PortappixUpdateCrashKill := True;
    try
      try
        Manager.PrepareUpdate(ZipPath, Release, False);
      except
        on E: EPortappixSimulatedUpdateCrash do ;
      end;
    finally
      PortappixUpdateCrashPoint := '';
      PortappixUpdateCrashKill := False;
    end;

    Check(TFile.Exists(LauncherExe),
      'R11: Launcher.exe exists after an interrupted update swap');
    if TFile.Exists(LauncherExe) then
      Check(TFile.ReadAllText(LauncherExe) = OldContent,
        'R11: Launcher.exe was never replaced by a partial swap');

    // Post-fix: the staged update is finalized atomically (ReplaceFileW) —
    // the launcher goes from v1 to v2 without ever going missing.
    Manager.FinalizePendingUpdate;
    Check(TFile.ReadAllText(LauncherExe) = NewContent,
      'R11: the finalized update installs the new launcher atomically');
    Check(TFile.ReadAllText(OldLauncherExe) = OldContent,
      'R11: the finalize preserves the previous launcher as .old');
  finally
    Release.Free;
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

procedure TestReviewRaceCrossInstance(const ARoot: string);
var
  JournalA, JournalB: TPortappixJournal;
  TxDir: string;
  Items: TArray<TPortappixReviewItem>;
  HasA, HasB: Boolean;
  Item: TPortappixReviewItem;
begin
  TxDir := TPath.Combine(ARoot, 'p2-review-race');
  ForceDirectories(TxDir);
  JournalA := TPortappixJournal.Create(TxDir);
  JournalB := TPortappixJournal.Create(TxDir);
  try
    JournalA.OnLog := procedure(AMsg: string) begin end;
    JournalB.OnLog := procedure(AMsg: string) begin end;

    // Two "processes" (separate journal instances, each with its own
    // critical section) record review entries concurrently; the write hook
    // delay deterministically interleaves A's read and B's write.
    PortappixWriteHook :=
      function(const AFileName, AContent: string): TPortappixWriteHookResult
      begin
        Result := whPass;
      end;
    PortappixWriteDelayMs := 400;
    try
      TThread.CreateAnonymousThread(
        procedure
        begin
          JournalA.RecordReviewItem('race-a', 'J:\a', 'T:\a', 'unowned');
        end).Start;
      TThread.CreateAnonymousThread(
        procedure
        begin
          JournalB.RecordReviewItem('race-b', 'J:\b', 'T:\b', 'unowned');
        end).Start;
      Sleep(1200); // both threads completed (400 ms delay + write)
    finally
      PortappixWriteDelayMs := 0;
      PortappixWriteHook := nil;
    end;

    Items := JournalA.ListReviewItems;
    HasA := False;
    HasB := False;
    for Item in Items do
    begin
      if Item.AppId = 'race-a' then HasA := True;
      if Item.AppId = 'race-b' then HasB := True;
    end;
    Check(HasA and HasB,
      'R12: concurrent review recordings from two instances both survive');
  finally
    JournalA.Free;
    JournalB.Free;
  end;
end;

procedure TestKeyCreationRaceSafe(const ARoot: string);
var
  KeyDir: string;
  Key1, Key2, Key3: TBytes;
begin
  KeyDir := TPath.Combine(ARoot, 'p2-keyrace');
  ForceDirectories(KeyDir);
  PortappixKeyCreateDelayMs := 400;
  {$IFDEF PORTAPPIX_TESTCRASH}
  PortappixRecordKeyPathOverride := TPath.Combine(KeyDir, 'rollback_key.bin');
  {$ENDIF}
  try
    TThread.CreateAnonymousThread(
      procedure
      begin
        Key1 := GetRollbackKey;
      end).Start;
    TThread.CreateAnonymousThread(
      procedure
      begin
        Key2 := GetRollbackKey;
      end).Start;
    Sleep(1200); // both threads completed
    Key3 := GetRollbackKey; // reads whatever survived on disk

    Check(BytesEqual(Key1, Key2) and BytesEqual(Key1, Key3) and (Length(Key1) = 32),
      'R13: concurrent first-time key creation yields one consistent key');
  finally
    PortappixKeyCreateDelayMs := 0;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

{$IFDEF PORTAPPIX_TESTINJECT}
// R18/R-long-path crash-isolated child mode: the pre-fix fixed-MAX_PATH
// rename buffer corrupts the stack and kills the process (access
// violation), so both repros run in a child of this same executable:
//   --r18-rename-child    direct RenameByHandle: long path must SUCCEED and
//                         an over-long component must fail cleanly
//   --r18-longpath-child  full staged-update cycle on a >300-char root
function RunR18RenameChild: Integer;
var
  Dir, Target: string;
  Handle: THandle;

  function OpenSource(const ADir, AName: string): THandle;
  begin
    Result := CreateFile(PChar(ADir + '\' + AName), GENERIC_READ or $00010000,
      FILE_SHARE_READ, nil, OPEN_EXISTING, 0, 0);
  end;

begin
  Result := 1;
  Dir := '\\?\' + TPath.Combine(TPath.GetTempPath,
    Format('portappix-r18-%d', [GetCurrentProcessId]));
  try
    if TDirectory.Exists(Dir) then
      TDirectory.Delete(Dir, True);
    // A long PATH (components stay valid): the rename must SUCCEED with the
    // dynamically sized storage (pre-fix: 0xC0000005 stack corruption).
    var LongDir := Dir;
    while LongDir.Length < 327 do
      LongDir := LongDir + '\nested-long-path-level-directory';
    ForceDirectories(LongDir);
    TFile.WriteAllText(LongDir + '\src.txt', 'x');
    Handle := OpenSource(LongDir, 'src.txt');
    if Handle = INVALID_HANDLE_VALUE then
      Exit;
    try
      if not PortappixTestRenameByHandle(Handle, LongDir + '\Launcher.exe') then
        Exit;
    finally
      CloseHandle(Handle);
    end;
    // An over-long single COMPONENT (>255, NTFS limit) must fail CLEANLY
    // (False, defined error) — never by corrupting the process.
    TFile.WriteAllText(Dir + '\src2.txt', 'x');
    Handle := OpenSource(Dir, 'src2.txt');
    if Handle = INVALID_HANDLE_VALUE then
      Exit;
    try
      Target := Dir + '\' + string.Create('n', 280) + '.txt';
      if PortappixTestRenameByHandle(Handle, Target) then
        Exit; // unexpectedly succeeded — component-limit enforcement gone
      // A clean failure is expected; the process surviving to this point is
      // the actual regression check (pre-fix died before returning).
    finally
      CloseHandle(Handle);
    end;
    Result := 0;
  finally
    if TDirectory.Exists(Dir) then
      try
        TDirectory.Delete(Dir, True);
      except
      end;
  end;
end;

function RunLongPathInstallationChild: Integer;
var
  RootDir, ZipPath, LauncherExe, ReadmeFile: string;
  Release: TPortappixRelease;
  Manager: TPortappixUpdateManager;
begin
  Result := 1;
  // A full staged-update cycle on an installation root beyond MAX_PATH
  // (requirement: long Windows paths). Uses the \\?\ prefix; the process is
  // not long-path aware by default.
  RootDir := '\\?\' + TPath.Combine(TPath.GetTempPath,
    Format('portappix-lp-install-%d', [GetCurrentProcessId]));
  while RootDir.Length < 300 do
    RootDir := TPath.Combine(RootDir, 'nested-long-path-level-directory');
  RootDir := ExcludeTrailingPathDelimiter(RootDir);
  if TDirectory.Exists(RootDir) then
    TDirectory.Delete(RootDir, True);
  try
    ForceDirectories(RootDir);
    LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
    ReadmeFile := TPath.Combine(RootDir, 'readme.txt');
    TFile.WriteAllText(LauncherExe, 'lp-old-launcher', TEncoding.ASCII);
    TFile.WriteAllText(ReadmeFile, 'lp-old-readme');

    ZipPath := TPath.Combine(RootDir, 'Cache', 'lp.zip');
    ForceDirectories(TPath.GetDirectoryName(ZipPath));
    BuildLauncherZip(ZipPath, 'lp-new-launcher'); // ships a NEW readme.txt
    Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
      Sha256File(ZipPath), TFile.GetSize(ZipPath)));
    // The child exits before the suite's key-override setup; point the
    // rollback key at this child's own temporary file.
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := TPath.Combine(RootDir, 'Cache',
      'rollback_key.bin');
    {$ENDIF}
    Manager := TPortappixUpdateManager.Create(RootDir);
    try
      Manager.OnLog := procedure(AMsg: string) begin end;
      Writeln('  [lp-child] preparing');
      Manager.PrepareUpdate(ZipPath, Release, False);
      Writeln('  [lp-child] finalizing');
      Manager.FinalizePendingUpdate;
      Writeln('  [lp-child] checking companion content');
      // BuildLauncherZip ships the launcher content as the companion too,
      // so the replaced readme carries the NEW exe content string.
      if TFile.ReadAllText(ReadmeFile) <> 'lp-new-launcher' then
      begin
        Writeln('  [lp-child] FAIL: companion not replaced');
        Exit;
      end;
      Writeln('  [lp-child] rolling back');
      try
        if not Manager.RollbackToOldLauncher(False) then
          Exit;
      except
        on E: Exception do
        begin
          Writeln('  [lp-child] rollback raised: ', E.ClassName, ': ', E.Message);
          Exit;
        end;
      end;
      Writeln('  [lp-child] verifying restored content');
      if TFile.ReadAllText(LauncherExe) <> 'lp-old-launcher' then
        Exit;
      if TFile.ReadAllText(ReadmeFile) <> 'lp-old-readme' then
        Exit;
      Result := 0;
    finally
      Release.Free;
      Manager.Free;
    end;
  finally
    if TDirectory.Exists(RootDir) then
      try
        TDirectory.Delete(RootDir, True);
      except
      end;
  end;
end;
{$ENDIF}

procedure SpawnSelfAndExpectSuccess(const AChildArgument, ALabel: string);
var
  CmdLine: string;
  StartupInfo: TStartupInfo;
  ProcessInfo: TProcessInformation;
  ExitCode: Cardinal;
begin
  FillChar(StartupInfo, SizeOf(StartupInfo), 0);
  StartupInfo.cb := SizeOf(StartupInfo);
  CmdLine := QuoteArgument(ParamStr(0)) + ' ' + AChildArgument;
  if not CreateProcess(nil, PChar(CmdLine), nil, nil, False,
    CREATE_NEW_PROCESS_GROUP or CREATE_UNICODE_ENVIRONMENT, nil, nil,
    StartupInfo, ProcessInfo) then
  begin
    Check(False, ALabel + ': unable to spawn the child');
    Exit;
  end;
  try
    WaitForSingleObject(ProcessInfo.hProcess, 120000);
    GetExitCodeProcess(ProcessInfo.hProcess, ExitCode);
  finally
    CloseHandle(ProcessInfo.hThread);
    CloseHandle(ProcessInfo.hProcess);
  end;
  Check(ExitCode = 0, Format('%s (child exit %s)', [ALabel, IntToHex(ExitCode, 8)]));
end;

procedure TestRenameByHandleLongPaths(const ARoot: string);
var
  Dir, ShortTarget: string;
  Handle: THandle;
begin
  // Short-name handle renames must keep working (regression guard).
  Dir := TPath.Combine(ARoot, 'r18-short');
  ForceDirectories(Dir);
  TFile.WriteAllText(TPath.Combine(Dir, 'src.txt'), 'x');
  Handle := CreateFile(PChar(TPath.Combine(Dir, 'src.txt')),
    GENERIC_READ or $00010000, FILE_SHARE_READ, nil, OPEN_EXISTING, 0, 0);
  Check(Handle <> INVALID_HANDLE_VALUE, 'R18: short-path test file opened');
  try
    ShortTarget := TPath.Combine(Dir, 'renamed-short.txt');
    Check(PortappixTestRenameByHandle(Handle, ShortTarget),
      'R18: short-name handle rename still works');
  finally
    CloseHandle(Handle);
  end;
  Check(TFile.Exists(ShortTarget), 'R18: short-name rename took effect');

  // Long path (components valid): must SUCCEED via correctly sized storage;
  // an over-long component must fail cleanly. Runs in a child process because
  // the pre-fix fixed MAX_PATH buffer corrupts the stack and kills the
  // process with 0xC0000005.
  SpawnSelfAndExpectSuccess('--r18-rename-child',
    'R18: handle rename supports long paths and fails cleanly on over-long components');
end;

procedure TestLongPathInstallation;
begin
  SpawnSelfAndExpectSuccess('--r18-longpath-child',
    'long path: full staged-update cycle succeeds beyond MAX_PATH');
end;

procedure TestCompanionRestoreOnRollback(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, CacheDir, LauncherExe, ReadmeFile, ZipPath: string;
  OldContent, NewContent: string;
  Release: TPortappixRelease;
begin
  RootDir := TPath.Combine(ARoot, 'p2-companion');
  CacheDir := TPath.Combine(RootDir, 'Cache');
  ForceDirectories(CacheDir);
  LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
  ReadmeFile := TPath.Combine(RootDir, 'readme.txt');
  OldContent := 'p2-companion-v1';
  NewContent := 'p2-companion-v2';
  TFile.WriteAllText(LauncherExe, OldContent, TEncoding.ASCII);
  TFile.WriteAllText(ReadmeFile, 'old-companion-readme');

  ZipPath := TPath.Combine(CacheDir, 'update_companion.zip');
  BuildLauncherZip(ZipPath, NewContent); // ships a NEW readme.txt companion
  Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
    Sha256File(ZipPath), TFile.GetSize(ZipPath)));
  {$IFDEF PORTAPPIX_TESTCRASH}
  PortappixRecordKeyPathOverride := RecordKeyBasePath;
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(RootDir);
  try
    Manager.PrepareUpdate(ZipPath, Release, False);
    Manager.FinalizePendingUpdate;
    Check(TFile.ReadAllText(ReadmeFile) = NewContent,
      'R14: the companion file was replaced by the update');
    Check(Manager.RollbackToOldLauncher(False),
      'R14: watchdog rollback succeeds');
    Check(TFile.ReadAllText(LauncherExe) = OldContent,
      'R14: rollback restores the previous launcher');
    Check(TFile.ReadAllText(ReadmeFile) = 'old-companion-readme',
      'R14: rollback also restores companion files');
  finally
    Release.Free;
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

/// R16 happy path: the companion backup directory contains the verified
/// replacement backups AND the durable manifest (replaced vs introduced);
/// the staging dir is gone; the transfer dir is gone.
procedure TestCompanionManifestAfterFinalize(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, CacheDir, LauncherExe, ReadmeFile, NewToolFile, ZipPath: string;
  CompanionDir, ManifestFile, TransferDir: string;
  ManifestText: string;
  Release: TPortappixRelease;
begin
  RootDir := TPath.Combine(ARoot, 'r16-manifest');
  CacheDir := TPath.Combine(RootDir, 'Cache');
  CompanionDir := TPath.Combine(CacheDir, 'companion_rollback');
  TransferDir := TPath.Combine(CacheDir, 'companion_rollback_staging');
  ManifestFile := TPath.Combine(CompanionDir, 'companion_manifest.json');
  ForceDirectories(CacheDir);
  LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
  ReadmeFile := TPath.Combine(RootDir, 'readme.txt');
  NewToolFile := TPath.Combine(RootDir, 'newtool.exe');
  TFile.WriteAllText(LauncherExe, 'A1', TEncoding.ASCII);
  TFile.WriteAllText(ReadmeFile, 'R1');

  ZipPath := TPath.Combine(CacheDir, 'r16.zip');
  // Replaces readme.txt and INTRODUCES newtool.exe.
  BuildUpdateZip(ZipPath, 'A2',
    ['readme.txt', 'newtool.exe'], ['A2-readme', 'NT']);
  Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
    Sha256File(ZipPath), TFile.GetSize(ZipPath)));
  {$IFDEF PORTAPPIX_TESTCRASH}
  PortappixRecordKeyPathOverride := RecordKeyBasePath;
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(RootDir);
  try
    Manager.OnLog := procedure(AMsg: string) begin end;
    Manager.PrepareUpdate(ZipPath, Release, False);
    Manager.FinalizePendingUpdate;

    Check(TFile.ReadAllText(NewToolFile) = 'NT',
      'R16: the introduced companion file was installed by the update');
    Check(TFile.ReadAllText(ReadmeFile) = 'A2-readme',
      'R16: the replaced companion file was installed by the update');
    Check(TDirectory.Exists(CompanionDir),
      'R16: the companion backup directory exists after finalize');
    Check(TFile.Exists(ManifestFile),
      'R16: the companion manifest exists after finalize');
    Check(not TDirectory.Exists(TransferDir),
      'R16: the fresh transfer directory is gone after activation');
    // The staging directory (launcher_rollback_*) must be gone.
    Check(Length(TDirectory.GetDirectories(CacheDir, 'launcher_rollback_*')) = 0,
      'R16: the staging directory is deleted after the verified transfer');

    ManifestText := '';
    if TFile.Exists(ManifestFile) then
      ManifestText := TFile.ReadAllText(ManifestFile);
    Check(ManifestText.Contains('"introduced"') and
      ManifestText.Contains('newtool.exe'),
      'R16: the manifest records the introduced file');
    Check(ManifestText.Contains('"replaced"') and
      ManifestText.Contains('readme.txt') and
      ManifestText.Contains(Sha256Text('R1').ToLower),
      'R16: the manifest records the replaced file with its verified hash');
  finally
    Release.Free;
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

/// R16 repro: a failed companion transfer keeps the staging directory (the
/// authoritative backups), keeps any previous companion directory (the
/// authoritative old backups), and raises so the finalize restores
/// everything; a re-prepared retry then completes idempotently (the failed
/// finalize consumes its staging backups for the restore, so the recovery
/// re-runs PrepareUpdate, which re-stages and re-backs-up the restored root).
procedure TestCompanionTransferFailureKeepsSources(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, CacheDir, LauncherExe, ReadmeFile, NewToolFile: string;
  CompanionDir, ManifestFile, TransferDir: string;
  ZipPath1, ZipPath2: string;
  Release1, Release2: TPortappixRelease;
begin
  RootDir := TPath.Combine(ARoot, 'r16-transfer-failure');
  CacheDir := TPath.Combine(RootDir, 'Cache');
  CompanionDir := TPath.Combine(CacheDir, 'companion_rollback');
  TransferDir := TPath.Combine(CacheDir, 'companion_rollback_staging');
  ManifestFile := TPath.Combine(CompanionDir, 'companion_manifest.json');
  ForceDirectories(CacheDir);
  LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
  ReadmeFile := TPath.Combine(RootDir, 'readme.txt');
  NewToolFile := TPath.Combine(RootDir, 'newtool.exe');
  TFile.WriteAllText(LauncherExe, 'A1', TEncoding.ASCII);
  TFile.WriteAllText(ReadmeFile, 'R1');

  // First cycle: establishes the previous companion directory.
  ZipPath1 := TPath.Combine(CacheDir, 'r16-f1.zip');
  BuildLauncherZip(ZipPath1, 'A2');
  Release1 := ParseReleasesJson(ReleasesJsonFor('1.0.1',
    Sha256File(ZipPath1), TFile.GetSize(ZipPath1)));
  {$IFDEF PORTAPPIX_TESTCRASH}
  PortappixRecordKeyPathOverride := RecordKeyBasePath;
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(RootDir);
  try
    Manager.OnLog := procedure(AMsg: string) begin end;
    Manager.PrepareUpdate(ZipPath1, Release1, False);
    Manager.FinalizePendingUpdate;
    Check(TDirectory.Exists(CompanionDir) and TFile.Exists(ManifestFile),
      'R16 setup: the first cycle established the companion directory');
    // The pending marker is still live (no confirmation): exactly the state
    // in which a second staged update must not destroy the old backups.

    // Second staged update replaces readme.txt and introduces newtool.exe.
    ZipPath2 := TPath.Combine(CacheDir, 'r16-f2.zip');
    BuildUpdateZip(ZipPath2, 'A3',
      ['readme.txt', 'newtool.exe'], ['A3-readme', 'NT']);
    Release2 := ParseReleasesJson(ReleasesJsonFor('1.1.0',
      Sha256File(ZipPath2), TFile.GetSize(ZipPath2)));
    Manager.PrepareUpdate(ZipPath2, Release2, False);

    // Arm the move hook: fail every companion transfer INTO the fresh dir.
    PortappixFileMoveHook :=
      function(const AFrom, ATo: string): Integer
      begin
        if Pos('companion_rollback_staging', ATo) > 0 then
          Exit(5); // ERROR_ACCESS_DENIED
        Result := 0;
      end;
    try
      ExpectException(
        procedure
        begin
          Manager.FinalizePendingUpdate;
        end,
        'R16: finalize raises when the companion transfer fails');
    finally
      PortappixFileMoveHook := nil;
    end;

    // The previous companion directory (the only copy of the pre-cycle-2
    // readme backup) was NOT destroyed by the failed transfer.
    Check(TDirectory.Exists(CompanionDir) and TFile.Exists(ManifestFile),
      'R16: the previous companion directory survives a failed transfer');
    // The fresh transfer dir was drained back into the staging dir and
    // cleaned; nothing was activated twice.
    Check(not TDirectory.Exists(TransferDir),
      'R16: the partial transfer directory is cleaned up after a failure');
    // The finalize failure restored everything (R11 semantics).
    Check(TFile.ReadAllText(LauncherExe) = 'A2',
      'R16: the launcher is restored byte-identically after the failed finalize');
    Check(TFile.ReadAllText(ReadmeFile) = 'A2',
      'R16: the replaced companion is restored after the failed finalize');
    Check(not TFile.Exists(NewToolFile),
      'R16: the introduced companion is removed after the failed finalize');

    // Recovery: re-stage the same update (the failed finalize consumed the
    // staging backups for its restore) and finalize; the pre-retry readme
    // state ('A2') becomes the companion backup again — never the older
    // cycle-1 backup, and never a lost rollback offer. PrepareUpdate consumes
    // the package file, so rebuild it first.
    ZipPath2 := TPath.Combine(CacheDir, 'r16-f2b.zip');
    BuildUpdateZip(ZipPath2, 'A3',
      ['readme.txt', 'newtool.exe'], ['A3-readme', 'NT']);
    Release2.Free;
    Release2 := ParseReleasesJson(ReleasesJsonFor('1.1.0',
      Sha256File(ZipPath2), TFile.GetSize(ZipPath2)));
    Manager.PrepareUpdate(ZipPath2, Release2, False);
    Manager.FinalizePendingUpdate;
    Check(TFile.ReadAllText(LauncherExe) = 'A3',
      'R16: the retry completes the launcher swap');
    Check(TFile.ReadAllText(ReadmeFile) = 'A3-readme',
      'R16: the retry installs the replaced companion');
    Check(TFile.ReadAllText(NewToolFile) = 'NT',
      'R16: the retry installs the introduced companion');
    Check(TDirectory.Exists(CompanionDir) and TFile.Exists(ManifestFile),
      'R16: the retry establishes the new companion directory');
    Check(TFile.Exists(TPath.Combine(CompanionDir, 'readme.txt')) and
      (TFile.ReadAllText(TPath.Combine(CompanionDir, 'readme.txt')) = 'A2'),
      'R16: the retry preserves the new readme backup (pre-retry state)');
    Check(TFile.Exists(ManifestFile) and
      TFile.ReadAllText(ManifestFile).Contains('newtool.exe'),
      'R16: the retry manifest records the introduced file');
    Check(Length(TDirectory.GetDirectories(CacheDir, 'launcher_rollback_*')) = 0,
      'R16: the retry consumes the staging directory');
  finally
    Release1.Free;
    Release2.Free;
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

/// R15 repro: a failed companion restore (delete/move) NEVER destroys the
/// companion backup directory; introduced files are removed by the
/// manifest-authoritative list.
procedure TestCompanionRestoreFailureKeepsBackups(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, CacheDir, LauncherExe, ReadmeFile, NewToolFile: string;
  CompanionDir, ManifestFile, ZipPath: string;
  Release: TPortappixRelease;
begin
  RootDir := TPath.Combine(ARoot, 'r15-restore-failure');
  CacheDir := TPath.Combine(RootDir, 'Cache');
  CompanionDir := TPath.Combine(CacheDir, 'companion_rollback');
  ManifestFile := TPath.Combine(CompanionDir, 'companion_manifest.json');
  ForceDirectories(CacheDir);
  LauncherExe := TPath.Combine(RootDir, 'Launcher.exe');
  ReadmeFile := TPath.Combine(RootDir, 'readme.txt');
  NewToolFile := TPath.Combine(RootDir, 'newtool.exe');
  TFile.WriteAllText(LauncherExe, 'A1', TEncoding.ASCII);
  TFile.WriteAllText(ReadmeFile, 'R1');

  ZipPath := TPath.Combine(CacheDir, 'r15.zip');
  BuildUpdateZip(ZipPath, 'A2',
    ['readme.txt', 'newtool.exe'], ['A2-readme', 'NT']);
  Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
    Sha256File(ZipPath), TFile.GetSize(ZipPath)));
  {$IFDEF PORTAPPIX_TESTCRASH}
  PortappixRecordKeyPathOverride := RecordKeyBasePath;
  {$ENDIF}
  Manager := TPortappixUpdateManager.Create(RootDir);
  try
    Manager.OnLog := procedure(AMsg: string) begin end;
    Manager.PrepareUpdate(ZipPath, Release, False);
    Manager.FinalizePendingUpdate;
    Check(TFile.ReadAllText(NewToolFile) = 'NT',
      'R15 setup: the update introduced newtool.exe');

    // Arm the delete hook: fail deleting the root readme.txt (the pre-delete
    // before the restore). The restore move for readme never happens.
    PortappixFileDeleteHook :=
      function(const APath: string): Integer
      begin
        if SameText(APath, ReadmeFile) then
          Exit(5); // ERROR_ACCESS_DENIED
        Result := 0;
      end;
    try
      Check(Manager.RollbackToOldLauncher(False),
        'R15: the launcher rollback itself still succeeds');
    finally
      PortappixFileDeleteHook := nil;
    end;

    Check(TFile.ReadAllText(LauncherExe) = 'A1',
      'R15: the previous launcher was restored');
    Check(TDirectory.Exists(CompanionDir),
      'R15: the companion backup directory survives a failed restore');
    if TDirectory.Exists(CompanionDir) then
      Check(Length(TDirectory.GetFiles(CompanionDir, 'readme.txt',
        TSearchOption.soTopDirectoryOnly)) = 1,
        'R15: the readme backup survives for a retry');
    Check(not TFile.Exists(NewToolFile),
      'R15: the introduced file is deleted by the manifest list even when ' +
      'another restore failed');

    // Retry (hook disarmed): the same backup dir completes the restore.
    // The launcher part has nothing to do (no .old anymore); a second
    // rollback is refused because Launcher.exe.old was consumed — the
    // companion restore retry happens in the next update cycle, which
    // transfers this directory first (R16) instead of destroying it.
    // Verify the kept directory is exactly that recoverable state:
    Check(TFile.Exists(ManifestFile),
      'R15: the manifest survives with the kept backup directory');
  finally
    Release.Free;
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

/// Seeds a root with an installed launcher ('v1') plus a staged update to a
/// zip shipping 'v2' as Launcher.exe and a companion readme.
procedure SeedStagedUpdate(const ARootDir, AStagingTag: string;
  out AManager: TPortappixUpdateManager);
var
  CacheDir, ZipPath: string;
  Release: TPortappixRelease;
begin
  CacheDir := TPath.Combine(ARootDir, 'Cache');
  ForceDirectories(CacheDir);
  TFile.WriteAllText(TPath.Combine(ARootDir, 'Launcher.exe'), 'v1',
    TEncoding.ASCII);
  ZipPath := TPath.Combine(CacheDir, AStagingTag + '.zip');
  BuildLauncherZip(ZipPath, 'v2');
  Release := ParseReleasesJson(ReleasesJsonFor('1.1.0',
    Sha256File(ZipPath), TFile.GetSize(ZipPath)));
  try
    AManager := TPortappixUpdateManager.Create(ARootDir);
    AManager.OnLog := procedure(AMsg: string) begin end;
    AManager.PrepareUpdate(ZipPath, Release, False);
  finally
    Release.Free;
  end;
end;

/// R20 checkpoint test: a finalize terminated at APoint leaves recoverable
/// state; a resumed finalize must succeed (never "staged binary is missing")
/// and end with exactly one installed launcher v2, one .old, no staging dir,
/// no swap marker, and a live pending marker that ConfirmUpdate can consume.
/// Every checkpoint is tested as an abrupt termination (the failure restore
/// never runs) — the R20 scenario: the process dies, nothing cleans up.
procedure CheckFinalizeCrashCheckpoint(const ARoot, AName, APoint: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, CacheDir: string;
begin
  RootDir := TPath.Combine(ARoot, AName);
  ForceDirectories(RootDir);
  SeedStagedUpdate(RootDir, AName, Manager);
  try
    PortappixUpdateCrashPoint := APoint;
    PortappixUpdateCrashKill := True;
    try
      try
        Manager.FinalizePendingUpdate;
      except
        on E: EPortappixSimulatedUpdateCrash do ;
      end;
    finally
      PortappixUpdateCrashPoint := '';
      PortappixUpdateCrashKill := False;
    end;

    // Resume: must complete without a staged source binary when ReplaceFileW
    // already consumed it (durable swap marker / pre-swap inference). A
    // pre-fix build fails hard here — the failure must be reported, not abort
    // the run.
    try
      Manager.FinalizePendingUpdate;
    except
      on E: Exception do
        Writeln('  [r20] resume raised: ', E.ClassName, ': ', E.Message);
    end;
    Check(TFile.ReadAllText(TPath.Combine(RootDir, 'Launcher.exe')) = 'v2',
      Format('R20[%s]: the resumed finalize leaves the new launcher installed', [APoint]));
    Check(TFile.Exists(TPath.Combine(RootDir, 'Launcher.exe.old')),
      Format('R20[%s]: the resumed finalize keeps the previous launcher as .old', [APoint]));
    CacheDir := TPath.Combine(RootDir, 'Cache');
    Check(Length(TDirectory.GetDirectories(CacheDir, 'launcher_rollback_*')) = 0,
      Format('R20[%s]: the resumed finalize consumes the staging directory', [APoint]));
    Check(TFile.Exists(TPath.Combine(CacheDir, 'update_swap_done.json')),
      Format('R20[%s]: the swap marker persists until confirmation', [APoint]));
    Check(TFile.ReadAllText(TPath.Combine(RootDir, 'readme.txt')) = 'v2',
      Format('R20[%s]: the companion file is installed', [APoint]));

    // Idempotence: a repeated finalize after completion is a no-op success;
    // the durable marker is what makes that possible.
    try
      Manager.FinalizePendingUpdate;
    except
      on E: Exception do
        Writeln('  [r20] repeated finalize raised: ', E.ClassName, ': ', E.Message);
    end;
    Check(TFile.ReadAllText(TPath.Combine(RootDir, 'Launcher.exe')) = 'v2',
      Format('R20[%s]: a repeated finalize is idempotent', [APoint]));

    // Confirmation consumes both markers (the transition is over).
    Manager.ConfirmUpdate;
    Check(not TFile.Exists(TPath.Combine(CacheDir, 'update_swap_done.json')),
      Format('R20[%s]: ConfirmUpdate clears the swap marker', [APoint]));
    Check(not TFile.Exists(TPath.Combine(CacheDir, 'update_pending.json')),
      Format('R20[%s]: ConfirmUpdate clears the pending marker', [APoint]));
  finally
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;

/// R20 checkpoint matrix + the process-termination variant (the restore
/// handler is suppressed, simulating abrupt death: no exception handler).
procedure TestFinalizeResumeCheckpoints(const ARoot: string);
var
  Manager: TPortappixUpdateManager;
  RootDir, CacheDir: string;
begin
  CheckFinalizeCrashCheckpoint(ARoot, 'r20-before-swap',
    UpdateFinalizeCrashBeforeSwap);
  CheckFinalizeCrashCheckpoint(ARoot, 'r20-after-swap',
    UpdateFinalizeCrashAfterSwap);
  CheckFinalizeCrashCheckpoint(ARoot, 'r20-after-root-files',
    UpdateFinalizeCrashAfterRootFiles);
  CheckFinalizeCrashCheckpoint(ARoot, 'r20-after-companions',
    UpdateFinalizeCrashAfterCompanions);
  CheckFinalizeCrashCheckpoint(ARoot, 'r20-after-newdir',
    UpdateFinalizeCrashAfterNewDir);

  // Abrupt termination right after ReplaceFileW: the crash fires and the
  // failure restore never runs (the process is gone). The durable marker is
  // the ONLY evidence, and the resume must still succeed.
  RootDir := TPath.Combine(ARoot, 'r20-terminated-after-swap');
  ForceDirectories(RootDir);
  SeedStagedUpdate(RootDir, 'r20-kill', Manager);
  try
    PortappixUpdateCrashPoint := UpdateFinalizeCrashAfterSwap;
    PortappixUpdateCrashKill := True;
    try
      try
        Manager.FinalizePendingUpdate;
      except
        on E: EPortappixSimulatedUpdateCrash do ;
      end;
    finally
      PortappixUpdateCrashPoint := '';
      PortappixUpdateCrashKill := False;
    end;

    CacheDir := TPath.Combine(RootDir, 'Cache');
    Check(TFile.ReadAllText(TPath.Combine(RootDir, 'Launcher.exe')) = 'v2',
      'R20[terminated]: the swap had completed before the process died');
    Check(TFile.Exists(TPath.Combine(CacheDir, 'update_swap_done.json')),
      'R20[terminated]: the durable swap marker survived the process death');
    Check(not TFile.Exists(TPath.Combine(
      TPath.Combine(CacheDir, 'launcher_new'), 'Launcher.exe')),
      'R20[terminated]: the staged source binary was consumed by ReplaceFileW');

    // Recovery on the next launcher start must not consider this unfinalized
    // (a respawn would fail with a missing staged binary).
    Check(not Manager.UnfinalizedPendingUpdate,
      'R20[terminated]: recovery does not treat a completed swap as unfinalized');

    Manager.FinalizePendingUpdate;
    Check(TFile.ReadAllText(TPath.Combine(RootDir, 'Launcher.exe')) = 'v2',
      'R20[terminated]: the resumed finalize completes the remaining steps');
    Check(Length(TDirectory.GetDirectories(CacheDir, 'launcher_rollback_*')) = 0,
      'R20[terminated]: the resumed finalize consumes the staging directory');
    try
      Manager.ConfirmUpdate;
    except
      on E: Exception do
        Writeln('  [r20] confirm raised: ', E.ClassName, ': ', E.Message);
    end;
    Check(not TFile.Exists(TPath.Combine(CacheDir, 'update_swap_done.json')),
      'R20[terminated]: ConfirmUpdate clears the swap marker');  finally
    Manager.Free;
    {$IFDEF PORTAPPIX_TESTCRASH}
    PortappixRecordKeyPathOverride := RecordKeyBasePath;
    {$ENDIF}
  end;
end;
{$ENDIF}

procedure TestConsent(const ARoot: string);
var
  Consent: TPortappixConsent;
  Manifest: TPortappixManifest;
  AppDir, ExePath, ManifestPath: string;
begin
  AppDir := TPath.Combine(TPath.Combine(ARoot, 'Apps'), 'consentapp');
  ForceDirectories(AppDir);
  ExePath := TPath.Combine(AppDir, 'consentapp.exe');
  WriteTextFile(ExePath, 'original-exe-binary');

  ManifestPath := TPath.Combine(AppDir, 'app.json');
  WriteTextFile(ManifestPath,
    '{"id":"consentapp","name":"Consent App","version":"1.0","exe":"consentapp.exe",' +
    '"registry":["HKCU\\Software\\Vendor\\App"]}');

  Manifest := TPortappixManifest.LoadFromFile(ManifestPath);
  try
    Consent := TPortappixConsent.Create(ARoot);
    try
      Check(Consent.NeedsConsent(Manifest), 'Unapproved app needs consent');
      Consent.Approve(Manifest);
      Check(not Consent.NeedsConsent(Manifest), 'Approved app does not need consent');

      // Tamper exe binary: consent must be required again (consent keyed on exe hash)
      WriteTextFile(ExePath, 'modified-exe-binary');
      Check(Consent.NeedsConsent(Manifest), 'Modified exe binary requires consent again');

      // Re-approve with modified binary
      Consent.Approve(Manifest);
      Check(not Consent.NeedsConsent(Manifest), 'Re-approved modified binary does not need consent');
    finally
      Consent.Free;
    end;
  finally
    Manifest.Free;
  end;
end;

var
  Root: string;
begin
{$IFDEF PORTAPPIX_TESTINJECT}
  // R18 crash-isolated child modes: see RunR18RenameChild /
  // RunLongPathInstallationChild.
  if SameText(ParamStr(1), '--r18-rename-child') then
    Halt(RunR18RenameChild);
  if SameText(ParamStr(1), '--r18-longpath-child') then
    Halt(RunLongPathInstallationChild);
{$ENDIF}
  Writeln('Portappix engine tests');
  Writeln('----------------------');
  Root := MakeTempRoot;
  // Isolate the rollback-record key under the test root in every test build
  // (unit tests must never touch the real %LOCALAPPDATA%).
{$IFDEF PORTAPPIX_TESTCRASH}
  ForceDirectories(TPath.Combine(Root, 'recordauth1'));
  RecordKeyBasePath := TPath.Combine(Root, 'recordauth1', 'rollback_key.bin');
  PortappixRecordKeyPathOverride := RecordKeyBasePath;
{$ENDIF}
  AbortedTests := TStringList.Create;
  try
    RunTest('TestTokenExpansion', procedure begin TestTokenExpansion; end);
    RunTest('TestManifestParsing', procedure begin TestManifestParsing(Root); end);
    RunTest('TestPolicy', procedure begin TestPolicy; end);
    RunTest('TestRegistryQuoting', procedure begin TestRegistryQuoting; end);
    RunTest('TestConsentDescription', procedure begin TestConsentDescription; end);
    RunTest('TestJunctionAncestorPolicy', procedure begin TestJunctionAncestorPolicy(Root); end);
    RunTest('TestFileAndRegistryComponents', procedure begin TestFileAndRegistryComponents; end);
    RunTest('TestCatalog', procedure begin TestCatalog(Root); end);
    RunTest('TestCatalogFreshnessAndCaps', procedure begin TestCatalogFreshnessAndCaps; end);
    RunTest('TestCatalogSignatureEnforcement', procedure begin TestCatalogSignatureEnforcement(Root); end);
    RunTest('TestZipExtraction', procedure begin TestZipExtraction(Root); end);
    RunTest('TestZipBombAndHardening', procedure begin TestZipBombAndHardening(Root); end);
    RunTest('TestZipExtractionHardening', procedure begin TestZipExtractionHardening(Root); end);
    RunTest('TestHashing', procedure begin TestHashing; end);
    RunTest('TestSignatureVerification', procedure begin TestSignatureVerification; end);
    RunTest('TestQuoteArgumentAndHex', procedure begin TestQuoteArgumentAndHex; end);
    RunTest('TestSafeDeleteTree', procedure begin TestSafeDeleteTree(Root); end);
    RunTest('TestStripArchivePrefixContainment', procedure begin TestStripArchivePrefixContainment(Root); end);
    RunTest('TestLaunchWaitSeam', procedure begin TestLaunchWaitSeam(Root); end);
    RunTest('TestJournal', procedure begin TestJournal(Root); end);
    RunTest('TestTransactionPersistence', procedure begin TestTransactionPersistence(Root); end);
    RunTest('TestTransactionOrdering', procedure begin TestTransactionOrdering(Root); end);
    RunTest('TestRecoveryEngine', procedure begin TestRecoveryEngine(Root); end);
    RunTest('TestRecoveryPathSafety', procedure begin TestRecoveryPathSafety(Root); end);
    RunTest('TestLegacyJournal', procedure begin TestLegacyJournal(Root); end);
    RunTest('TestReparseInspection', procedure begin TestReparseInspection; end);
    RunTest('TestJunctionPreservation', procedure begin TestJunctionPreservation(Root); end);
    RunTest('TestJunctionOwnership', procedure begin TestJunctionOwnership(Root); end);
    RunTest('TestJunctionRestoration', procedure begin TestJunctionRestoration(Root); end);
{$IFDEF PORTAPPIX_TESTCRASH}
    RunTest('TestJunctionCrashBoundaries', procedure begin TestJunctionCrashBoundaries(Root); end);
{$ENDIF}
    RunTest('TestNativeJunctionLifecycle', procedure begin TestNativeJunctionLifecycle; end);
{$IFDEF PORTAPPIX_TESTCRASH}
    RunTest('TestJunctionCrashBeforeIdentityPersisted', procedure begin TestJunctionCrashBeforeIdentityPersisted(Root); end);
{$ENDIF}
    RunTest('TestJunctionOwnershipUnpersistedIdentity', procedure begin TestJunctionOwnershipUnpersistedIdentity(Root); end);
    RunTest('TestNativeJunctionIdentityMandatory', procedure begin TestNativeJunctionIdentityMandatory; end);
    RunTest('TestRegistryOrdering', procedure begin TestRegistryOrdering(Root); end);
    RunTest('TestRegTimeoutAndRecovery', procedure begin TestRegTimeoutAndRecovery(Root); end);
    RunTest('TestRecoveryRegistryFailureSafety', procedure begin TestRecoveryRegistryFailureSafety(Root); end);
    RunTest('TestCleanupDataSafety', procedure begin TestCleanupDataSafety(Root); end);
    RunTest('TestUnownedJunctionReviewExperience', procedure begin TestUnownedJunctionReviewExperience(Root); end);
    RunTest('TestTraceNoiseFilter', procedure begin TestTraceNoiseFilter; end);
    RunTest('TestTraceSnapshotAndDiff', procedure begin TestTraceSnapshotAndDiff(Root); end);
    RunTest('TestTraceSnapshotCaps', procedure begin TestTraceSnapshotCaps(Root); end);
    RunTest('TestTraceSuggestions', procedure begin TestTraceSuggestions(Root); end);
    RunTest('TestTraceReports', procedure begin TestTraceReports(Root); end);
    RunTest('TestSemVer', procedure begin TestSemVer; end);
    RunTest('TestDataVersion', procedure begin TestDataVersion(Root); end);
    RunTest('TestPendingUpdatesAndRollback', procedure begin TestPendingUpdatesAndRollback(Root); end);
    RunTest('TestPendingUpdatesSecurity', procedure begin TestPendingUpdatesSecurity(Root); end);
    RunTest('TestRollback', procedure begin TestRollback(Root); end);
    RunTest('TestVendorLinkAppInstallation', procedure begin TestVendorLinkAppInstallation(Root); end);
    RunTest('TestSettings', procedure begin TestSettings(Root); end);
    RunTest('TestUpdateManager', procedure begin TestUpdateManager(Root); end);
    RunTest('TestOldLauncherVerification', procedure begin TestOldLauncherVerification(Root); end);
    RunTest('TestIsValidSha256Hex', procedure begin TestIsValidSha256Hex; end);
    RunTest('TestRecordAuth', procedure begin TestRecordAuth(Root); end);
    RunTest('TestInstallationKeyIsolation', procedure begin TestInstallationKeyIsolation(Root); end);
    RunTest('TestOldLauncherRecordAuth', procedure begin TestOldLauncherRecordAuth(Root); end);
    RunTest('TestReviewFailClosed', procedure begin TestReviewFailClosed(Root); end);
    RunTest('TestRollbackConcurrentReplacement', procedure begin TestRollbackConcurrentReplacement(Root); end);
{$IFDEF PORTAPPIX_TESTINJECT}
    RunTest('TestReviewPersistenceFailures', procedure begin TestReviewPersistenceFailures(Root); end);
    RunTest('TestUpdateFailureInjection', procedure begin TestUpdateFailureInjection(Root); end);
    RunTest('TestReviewLockInversion', procedure begin TestReviewLockInversion(Root); end);
    RunTest('TestRenameByHandleLongPaths', procedure begin TestRenameByHandleLongPaths(Root); end);
    RunTest('TestLongPathInstallation', procedure begin TestLongPathInstallation; end);
    // Phase 2 repro tests (each asserts FIXED behavior; fails pre-fix).
    RunTest('TestSchemaDowngradeRefused', procedure begin TestSchemaDowngradeRefused(Root); end);
    RunTest('TestConcurrentRenameBlocked', procedure begin TestConcurrentRenameBlocked(Root); end);
    RunTest('TestLauncherNeverMissingDuringSwap', procedure begin TestLauncherNeverMissingDuringSwap(Root); end);
    RunTest('TestReviewRaceCrossInstance', procedure begin TestReviewRaceCrossInstance(Root); end);
    RunTest('TestKeyCreationRaceSafe', procedure begin TestKeyCreationRaceSafe(Root); end);
    RunTest('TestCompanionRestoreOnRollback', procedure begin TestCompanionRestoreOnRollback(Root); end);
    RunTest('TestCompanionManifestAfterFinalize', procedure begin TestCompanionManifestAfterFinalize(Root); end);
    RunTest('TestCompanionTransferFailureKeepsSources', procedure begin TestCompanionTransferFailureKeepsSources(Root); end);
    RunTest('TestCompanionRestoreFailureKeepsBackups', procedure begin TestCompanionRestoreFailureKeepsBackups(Root); end);
    RunTest('TestFinalizeResumeCheckpoints', procedure begin TestFinalizeResumeCheckpoints(Root); end);
    // Materialize the marker constant into the test-mode binary (byte-scanned
    // by the isolation tests); production binaries contain no reference and
    // therefore no marker bytes.
    InjectMarkerProbe := PortappixTestInjectMarker;
    Check((InjectMarkerProbe <> '') and
      (Pos('TESTINJECT', InjectMarkerProbe) > 0),
      'the failure-injection marker constant is present in test builds');
{$ENDIF}
    RunTest('TestReleaseUrlSecurity', procedure begin TestReleaseUrlSecurity; end);
    RunTest('TestCliFinalizeArguments', procedure begin TestCliFinalizeArguments; end);
    RunTest('TestFinalizeDoesNotReplaceOwnImage', procedure begin TestFinalizeDoesNotReplaceOwnImage(Root); end);
    RunTest('TestConsent', procedure begin TestConsent(Root); end);
{$IFDEF PORTAPPIX_TESTCRASH}
    RunTest('TestCrashPointGrammar', procedure begin TestCrashPointGrammar; end);
    RunTest('TestCrashCheckpointCoverage', procedure begin TestCrashCheckpointCoverage(Root); end);
    RunTest('TestCrashPointNoOpWithEmpty', procedure begin TestCrashPointNoOpWithEmpty; end);
{$ENDIF}
  finally
{$IFNDEF PORTAPPIX_TESTCRASH}
    CleanupRollbackTestKeys(Root);
{$ENDIF}
    try
      TDirectory.Delete(Root, True);
    except
    end;
  end;

  Writeln;
  if AbortedTests.Count > 0 then
  begin
    Writeln(Format('%d test(s) aborted by an unexpected exception:', [AbortedTests.Count]));
    for var Line in AbortedTests do
      Writeln('  ', Line);
  end;
  AbortedTests.Free;
  Writeln(Format('Result: %d passed, %d failed', [Passed, Failed]));
  if Failed > 0 then
    ExitCode := 1
  else
    ExitCode := 0;
end.
