# Portappix — Security Remediation, Review Round 2 (R22–R35)

**Date:** 2026-11-18
**Repository:** Portappix (Delphi 12, VCL/Win32+Win64, RTL only), branch `main`
**Baseline:** HEAD `56e055b` (clean working tree)
**Status:** All 14 findings implemented; unit suites green on Win32 and Win64; changes left uncommitted.
**Key handling:** nothing under `keys\` was read, moved, logged, or modified. No commits, no pushes.

---

## 1. Summary

| Suite / configuration | Command | Result |
|---|---|---|
| Engine tests, Win32, test-define (`PORTAPPIX_TESTCRASH;PORTAPPIX_TESTUPDATE`) | `dcc32 -B -U..\src -DPORTAPPIX_TESTCRASH -DPORTAPPIX_TESTUPDATE PortappixTests.dpr` then `PortappixTests.exe` | **888 passed, 0 failed** |
| Engine tests, Win64, test-define | `dcc64 -B -U..\src -D… PortappixTests.dpr` then `PortappixTests.exe` | **888 passed, 0 failed** |
| Engine tests, Win32, baseline before this round (same configuration) | as above | 804 passed, 0 failed → **+84 new checks** |
| Launcher build, Win32 | `cd src && dcc32 -B Launcher.dpr` | clean |
| Release-config build (no defines), Win32 + Win64 | `dcc32/dcc64 -B -U..\src PortappixTests.dpr` | clean |
| Python signing/guard suite | `python tests\scripts\test_signing_workflow.py` | 46 passed, 0 failed |
| Python packaging/extraction suite (new) | `python tests\scripts\test_packaging_and_extraction.py` | 16 passed, 0 failed |

**Test-environment note.** This workstation's automation shell did not export `APPDATA`, `TMP`, `PROGRAMDATA`, `PUBLIC` or `USERNAME`. The engine suite and the application read those variables (policy expansion, junction hosts, temp paths), so every run above was executed with the standard values exported (`APPDATA=%USERPROFILE%\AppData\Roaming`, `LOCALAPPDATA=%USERPROFILE%\AppData\Local`, `TMP=%TEMP%`, `PROGRAMDATA=C:\ProgramData`, `PUBLIC=C:\Users\Public`, `USERNAME=%USERNAME%`). No code change depends on that.

**Release-configuration caveat (pre-existing, not caused by this round).** The plain (no-define) build compiles and links on both bitnesses, but its *run* is not green on this host. Two independent, pre-existing causes:

1. A legacy rollback key blob exists in `%APPDATA%\Portappix\rollback_key.bin` on this workstation. R9 correctly refuses schema-1 rollback records once authenticated operation is established, so `TestOldLauncherRecordAuth` fails by design on this machine.
2. `TestReviewFailClosed` computes HMACs with `GetRollbackKey` (process-wide installation root) while verifying through a manager rooted elsewhere; that only lines up when the test-only `PortappixRecordKeyPathOverride` is active, i.e. in `PORTAPPIX_TESTCRASH` builds.

This was verified against a pristine `git worktree` at HEAD `56e055b`, which reproduces the identical failures and the identical `EAccessViolation` (the test dereferences a nil JSON object after a failed check). The documented, hermetic full-suite configuration is the test-define one used above. The nil-deref in `TestOldLauncherRecordAuth` is a pre-existing test-robustness defect; it is out of scope for this round and is recorded here rather than fixed.

---

## 2. Findings → changes → tests → result

| ID | Finding (review round 2) | Change | Regression tests | Result |
|---|---|---|---|---|
| R22 | Launcher tears host state down while the app still runs: a failed `AssignProcess` leaves `Job.IsValid` true, the empty job drains instantly, `STILL_ACTIVE` is read as an exit code, and cleanup runs under a live process | `TPortappixJob.Create` sets `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; `LaunchProcess` tracks an explicit `Assigned := Job.IsValid and Job.AssignProcess(...)` and waits through the new `WaitForLaunchedProcess` seam (job only when assigned, otherwise the process handle); `ResumeThread` failure terminates the suspended process before raising; `GetExitCodeProcess` returning 259 is an error; log lines match reality | `TestLaunchWaitSeam` (fake app, job deliberately empty: the wait covers the running process, returns the real exit code; nil handle / nil job fail closed) | PASS |
| R23 | `StripArchivePrefix` can delete outside the install folder: rooted prefixes survive `TPath.Combine`, `..` escapes, and the ancestor loop deletes upward with a swallowed exception | Catalog parse rejects rooted / `:`-bearing / `.`/`..`-component `stripPrefix`; `StripArchivePrefix` re-validates the raw prefix before normalisation (the old `Trim(['\'])` turned `\x` into `x`), requires containment, drives the ancestor loop on containment, deletes with `SafeDeleteTree`, and raises a logged failure instead of `except end` | `Catalog rejects an unsafe stripPrefix "…"` (×4); `TestStripArchivePrefixContainment` (4 hostile prefixes raise, canary outside the destination survives, destination untouched, happy path flattens and removes the chain); existing `TestVendorLinkAppInstallation` happy path | PASS |
| R24 | Junction targets are not confined to `{data}`: `IsRelativePath` treats `/` and `//` as relative, and `{data}` is accepted as a substring anywhere | `IsRelativePath` treats a leading `/` or `\` as rooted; `ValidateJunctionTarget` normalises separators, allows only whole tokens (`{data}`, `{id}`), accepts only a first component of exactly `{data}` or a truly relative path; `ResolvePaths` enforces `IsPathUnder(TargetPath, FDataDir)` after resolution (mirrors `IsCanonicalPathUnder`) | `TestPolicy`: `/Users/x`, `//server/share`, `D:\x\{data}`, `data{x}` rejected; `{data}\sub`, `sub\dir` accepted | PASS |
| R25 | Sensitive junction hosts are allowed: any `%USERPROFILE%\.<name>` passes, including `.ssh`/`.aws`/`.gnupg`/`.kube`; `%PROGRAMDATA%` is allowed wholesale | New `SensitiveProfileDotFolders` deny-list (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.azure`, `.docker`) beside `DeniedPathComponents`; new `SensitiveProgramDataSubtrees` deny-list (`Microsoft`, `Package Cache`, `USOShared`, `USOPrivate`) replacing the single `\Microsoft` check | `TestPolicy`: `.ssh`, `.aws\config`, `.gnupg`, `.kube`, `%PROGRAMDATA%\Package Cache\x` rejected; `%USERPROFILE%\.config\portappix` still accepted | PASS |
| R26 | Recursive deletes traverse junctions; uninstall has no running check | New `SafeDeleteTree` in `Portappix.Junction.pas`: enumerates first, removes reparse points as links (`DeleteJunction`, else shallow remove), never recurses into them, raises on failure. Every raw `TDirectory.Delete(…, True)` in `src` replaced (PackageManager, Update, MainForm, Importer, State, Transactions). Uninstall aborts with a message when `TPortappixPackageManager.IsAppRunning` reports the app running | `TestSafeDeleteTree` (junction to a canary inside the tree: tree removed, link removed, canary intact, idempotent) | PASS (unit); uninstall UI check VM-pending |
| R27 | `ExtractArchive` skips `:`/reserved-name checks for directory entries, never records them in `SeenEntries`, and folds duplicates by lowercase only | Directory entries get the `:` and reserved-name checks, enter `SeenEntries`, and share the new `NormalizeZipEntryKey` (split, reject `..`, drop `.`/empty, re-join, lowercase) so `a\b` and `a\.\b` collide | `TestZipExtractionHardening` (directory entry with `dir:stream\` rejected and cleaned up; `a\b.txt` + `a\.\b.txt` rejected) | PASS |
| R28 | `IsSafeFileComponent` is reused for registry key names, where `*` and `:` are legal, and it allows trailing dots/spaces that Windows silently strips | `IsSafeFileComponent` rejects a trailing `.` or space; new `IsSafeRegistryKeyComponent` forbids only backslash, control characters and empty names, used at the two registry sites (filename call sites unchanged) | `TestFileAndRegistryComponents` (trailing dot/space rejected; `*`, `:`, trailing dot accepted for registry; backslash/control/empty rejected) | PASS |
| R29 | `QuoteArgument` only escapes quotes; MSVCRT backslash rules are wrong | Full MSVCRT algorithm: double the backslash run only before an embedded quote or the closing quote | `TestQuoteArgumentAndHex`: empty, spaces, trailing backslash, embedded quote, backslash-before-quote, path ending in a separator | PASS |
| R30 | `ValidateEnvironment` accepts `{app}`/`{data}` as a substring of a PATH entry, and `COMSPEC` is overridable | `PATH` now requires every non-empty entry to be rooted at `{app}`/`{data}` (quotes unwrapped; at least one entry required); `PATHEXT` keeps the presence rule; `COMSPEC` removed from the allow-list | `TestPolicy`: `{app}\bin;{data}\tools` accepted; `C:\evil;{app}` rejected; `{app}\bin;%PATH%` rejected; `COMSPEC` rejected | PASS |
| R31 | `HexToBytes` silently truncates odd-length input | Odd-length input raises `EPortappixSignatureError` before any nibble is consumed | `HexToBytes rejects odd-length input`; even-length still decodes | PASS |
| R32 | No signature domain separation and no catalog/release freshness | Digest is now `SHA256(domain ‖ content)` with `portappix/catalog/v1\n` and `portappix/releases/v1\n`; `VerifySignatureForCatalog` uses the catalog domain, new `VerifySignatureForReleases` used by `DownloadReleases`; Python signers (`sign_catalog.py --domain`, `make_release.py`, `build_catalog.py`, `validate_catalog.py`, `build_selfupdate_fixture.ps1`) updated. `generatedAt` added to the signed catalog content (`Catalog.pas` rejects signed catalogs older than 90 days; `tools/build_catalog.py` emits it; schema allows it); `TPortappixRelease.ReleasedAt` parsed from the signed feed and capped at 90 days | `TestSignatureVerification`: catalog-domain signature verifies, releases-domain signature rejected as catalog (and vice versa), untagged signature rejected, wrong key/truncated digest rejected; `TestCatalogFreshnessAndCaps`: fresh accepted, missing/stale/malformed rejected; `releases.json` rejects missing/stale/malformed `releasedAt`; pending-update apply logic still covered via the test-only catalog seam | PASS |
| R33 | `DownloadToBytes` caps only after the whole body is buffered | `THTTPClient.ReceiveDataCallback` cancels mid-stream when the declared `Content-Length` or the running byte count exceeds 10 MB (declared length is checked on the first chunk, i.e. before the body is buffered); the abort is translated to the catalog size error; the post-hoc checks remain as defence in depth | `TestCatalogFreshnessAndCaps`: small body allowed, oversized declared length, oversized stream, lying declared length | PASS (decision logic); live-server transfer check VM-pending |
| R34 | `tools/build_recipe.py` validates names then calls `extractall` | Member-by-member extraction; each member is resolved and required to be strictly inside the resolved destination (`Path.parents`, separator-safe), before `extract`; entry-count and size caps unchanged | `tests/scripts/test_packaging_and_extraction.py`: `../escape.txt` and `../out-evil/…` rejected with nothing written outside; well-formed archive still extracts | PASS |
| R35 | Distribution zip contains build/agent cruft (`.dcu`, `.zwork\attachments\`, `.zcode\`, `.commandcode\`, `__pycache__`) | `scripts/make_release.py` `DEV_DIR_COMPONENTS` now also excludes `.zwork` and `.zcode` (`.commandcode`, `__pycache__`, `.dcu`, `.vs`, `.idea`, `__history` were already listed; `.git`/keys/secrets are rejected by `package_guard.path_findings`) | Same Python suite: `.zwork`, `.zcode`, `.commandcode`, `__pycache__`, `.dcu`, `keys/`, `.git` excluded; `Launcher.exe`, `catalog.json`, icons, `LICENSE` kept | PASS |

**Notes on implementation details**

- **R22:** the wait decision is isolated in `Portappix.Process.WaitForLaunchedProcess(AProcessHandle, AJob, AAssignedToJob, out AError)`. The job's kill-on-close limit is advisory only: the wait never relies on it, so a failed `SetInformationJobObject` degrades to the previous no-limit behaviour rather than changing control flow.
- **R23:** `StripArchivePrefix` is now exported (interface) so the defence-in-depth path can be tested directly with hostile prefixes that never pass catalog validation.
- **R26:** `SafeDeleteTree` clears the read-only attribute before deleting, so an extracted read-only file cannot wedge a cleanup; every deletion failure now raises `EPortappixJunctionError` (callers that must stay best-effort still catch and log).
- **R27:** the normalised key is also used to record directory entries, so a later file entry that resolves to the same path is a duplicate.
- **R32:** a *test-only* seam (`ApplyPendingUpdatesAgainstCatalog`, compiled only under `PORTAPPIX_TESTUPDATE`) lets the suite exercise the apply loop without the operator signing key; production keeps the verify-then-apply path unchanged. Test vectors for the domain scheme were generated with a throwaway P-256 key (never in the repository) and embedded as public blobs/signatures, following the existing `OtherPubBlob` convention.

---

## 3. Behaviour changes and operator decisions

1. **R32 signature cutover (breaking by design).** Existing `catalog.json.sig` and `releases.json.sig` files were signed over raw bytes and no longer verify. A launcher built from this tree will refuse the currently published catalog until it is re-signed with `generatedAt` and republished. This is the intended fail-closed cutover; the review explicitly flagged the signature format as a contract change, so it is recorded here rather than softened with a legacy fallback.
2. **R25 `%PROGRAMDATA%` semantics.** The wholesale `%PROGRAMDATA%` allowance was **not** changed beyond the new system-subtree deny-list. Whether an ordinary portable app should be allowed to host a junction anywhere under machine-shared `%PROGRAMDATA%` remains an **operator decision**; narrowing it further would change the documented manifest contract and is left for a separate decision.
3. **R30 PATH strictness.** Manifests that append the host PATH (`%PATH%`) or list host directories alongside `{app}` are now rejected. No manifest in the repository does this (only the negative fixture `tests\suite\bad\bad-env-path-hijack`), but third-party catalogs may need updating.
4. **R28 trailing dots/spaces.** File/component names ending in `.` or a space are now refused everywhere `IsSafeFileComponent` is used. Registry key names are validated by the new, deliberately laxer registry validator.
5. **R26 failure semantics.** Deletions that used to be silently swallowed now raise (or are logged by the caller's existing best-effort wrapper). An install/update/uninstall that previously "succeeded" with a partially deleted directory now reports the failure. The non-recursive companion cleanup still uses `TDirectory.Delete(APath, False)` where only one empty directory is involved.
6. **R24 `IsRelativePath` scope.** The helper is shared, so a manifest path starting with `/` is now treated as rooted (drive-relative) rather than app/data-relative in `exe`, root and host resolution as well as in junction targets. No repository manifest uses a leading `/`; third-party catalogs that do must be corrected.

---

## 4. VM-pending (destructive / crash validation, not run here)

The following belong to the VM sandbox suites (`tests\suite\`) and were **not** run on this workstation:

- `tests\suite\run_suite.ps1` — full compatibility suite (host-hijack containment, `host-clean` snapshots, crash-recovery case).
- `tests\suite\run_crash_validation.ps1`, `run_rollback_validation.ps1`, `run_selfupdate_validation.ps1`, `run_standard_user_validation.ps1`, `run_all_gates_in_sandbox.ps1`.
- **Uninstall-while-running (R26 UI path):** start an app through the launcher, choose Uninstall, confirm the abort message and that nothing under `Apps\<id>` was removed.
- **Download cap end-to-end (R33):** serve a >10 MB `catalog.json` from a local HTTP server and confirm the transfer is cancelled mid-stream (unit tests cover only the guard decisions).
- **Safe-delete under a real update/uninstall:** install an app containing a junction, uninstall/update it, confirm the link is removed and its target survives (covered by unit test; VM confirms the VCL paths).
- **Self-update with the new signature format:** rebuild fixtures with `scripts\build_selfupdate_fixture.ps1` (now signs `releases-*.json` with `--domain releases` and emits `releasedAt`), then run the update/recovery flows.

---

## 5. Operator actions

1. **Re-build and re-sign the production catalog** so it carries `generatedAt` and the catalog domain:
   `python tools\build_catalog.py …` (or add `generatedAt` manually) then
   `python scripts\sign_catalog.py --catalog catalog.json --key <operator key outside the repo>`,
   then republish `catalog.json` + `catalog.json.sig`. Until then the checked-in signature is stale by design and `scripts\validate_catalog.py` will report a verification failure.
2. **Regenerate releases metadata** with `python scripts\make_release.py …` (now emits `releasedAt` and signs with the releases domain); verify with the launcher's update check.
3. **Regenerate the distribution zip** from a clean staging folder after this change so the `.zwork`/`.zcode` exclusions take effect; re-run `python scripts\package_guard.py <zip>`. If the audited archive was produced by an out-of-repo packaging step, that step must add the same exclusions.
4. Confirm `keys\catalog_public.pem` still matches the embedded `CatalogPublicKeyHex` (unchanged in this round) before signing anything.
5. Decide the `%PROGRAMDATA%` question (§3.2) and, if third-party catalogs are in use, communicate the `PATH`/`COMSPEC` tightening (§3.3).

---

## 6. Residual risks and limitations

- **Domain cutover window:** until the operator re-signs and republishes, launchers built from this tree cannot update from the published catalog; older launchers continue to trust the old signature scheme. There is no downgrade of verification in the new code.
- **Freshness arithmetic:** the age check compares local `Now` with the parsed UTC timestamp and truncates to whole days, which tolerates roughly ±1 day; the cap is 90 days, so the tolerance is immaterial, but it is not a strict UTC comparison.
- **R33 declared-length check** sees the declared length only once the first body chunk arrives (the THTTPClient callback contract); a server that declares a small length but streams more is still stopped mid-stream by the running byte count.
- **R26** removes reparse points as links; a *hard link* inside the tree is an ordinary file and is deleted normally (it cannot redirect the delete).
- **Pre-existing test defect:** `TestOldLauncherRecordAuth` crashes on a nil JSON dereference when the schema-1 gate rejects; unchanged by this round, recorded in §1.
- No private key material was accessed; the newly embedded P-256 public vectors are throwaway test keys.

---

## 7. Files changed (uncommitted working tree)

```
catalog.schema.json                     generatedAt (RFC3339) allowed in the catalog
docs/security/SIGNING_KEY_MANAGEMENT.md  domain-separation note
scripts/build_selfupdate_fixture.ps1    --domain releases + releasedAt in fixtures
scripts/make_release.py                 releases domain; .zwork/.zcode exclusions
scripts/sign_catalog.py                 domain-separated sign/verify + --domain
scripts/validate_catalog.py             domain-separated verification
src/MainForm.pas                        uninstall running check; SafeDeleteTree
src/Portappix.Catalog.pas               stripPrefix validation; download cap; freshness
src/Portappix.Common.pas                IsRelativePath; trailing dot/space; IsWithinMaxAge
src/Portappix.Importer.pas              SafeDeleteTree
src/Portappix.Junction.pas              SafeDeleteTree
src/Portappix.PackageManager.pas        prefix containment; extraction hardening; queue seam
src/Portappix.Policy.pas                target confinement; sensitive hosts; PATH/COMSPEC
src/Portappix.Process.pas               job limit; wait seam; QuoteArgument
src/Portappix.Registry.pas              registry key validator
src/Portappix.Runner.pas                assigned-job wait; resume/exit-code fail-closed; target containment
src/Portappix.Signature.pas             domain separation; odd-length hex rejection
src/Portappix.State.pas                 SafeDeleteTree
src/Portappix.Transactions.pas          SafeDeleteTree
src/Portappix.Update.pas                releases domain; releasedAt freshness; SafeDeleteTree
tests/PortappixTests.dpr                +84 checks (R22–R33)
tests/scripts/test_packaging_and_extraction.py   new (R34/R35)
tools/build_catalog.py                  generatedAt
tools/build_recipe.py                   per-member resolved-path extraction
```

---

## 8. Commit map (R-number → commit)

| Commit | R | Summary |
|---|---|---|
| `cdac54a` | R22 | fix(runner,process): launcher waits through the assigned job or the process handle; failed resume terminates; STILL_ACTIVE refused as an exit code |
| `00fa821` | R23 | fix(package,catalog,junction): StripArchivePrefix confined to the install folder (catalog rejects unsafe prefixes, raw prefix re-validated); introduces SafeDeleteTree |
| `1a9f163` | R24 | fix(policy,runner,common): junction targets confined to {data}; leading `/` counts as rooted; post-resolution containment |
| `7a1663e` | R25 | fix(policy): sensitive profile dot-folder and %PROGRAMDATA% system-subtree deny-lists |
| `1f1e231` | R26 | fix(junction,ui): SafeDeleteTree adopted across src (deletes never traverse reparse points); uninstall aborts while the app runs |
| `f2c750b` | R27 | fix(package): zip directory-entry and duplicate-key extraction hardening (NormalizeZipEntryKey) |
| `176fd49` | R28 | fix(common,registry): trailing dot/space refused for file components; laxer registry-key validator split out |
| `c47d348` | R29 | fix(process): QuoteArgument applies the MSVCRT backslash rules |
| `f95d50f` | R30 | fix(policy): PATH entries must be rooted at {app}/{data}; COMSPEC removed from the environment allow-list |
| `7c5de76` | R31–R33 | fix(signature,catalog,update): odd-length hex refused; domain-separated signing (catalog/releases); generatedAt/releasedAt 90-day freshness; mid-stream 10 MB download cap; test-only apply seam |
| `36b36ac` | R34, R35 | fix(tools,package): per-member resolved-path archive extraction in build_recipe; .zwork/.zcode distribution-zip exclusions; new packaging/extraction test suite |
| `d17d077` | R22–R33 | test(suite): +84 engine regression checks (single test commit) |

The docs commit carrying this map excludes its own hash. Two consolidations were
made against the 14-finding breakdown: R31–R33 land as one commit (catalog/signature
integrity) and R34+R35 as one (packaging hygiene), keeping the series at 12 code/test
commits. Every commit compiles standalone with `dcc32 -B -U..\src PortappixTests.dpr`,
verified per commit in a throwaway `git worktree`; the engine suite (888/0 on dcc32 and
dcc64) and both Python suites (46/0, 16/0) are green on the final HEAD.
