# Changelog

## [0.3.7]

- **Greek final sigma redaction.** `mask_secret_value()` now folds with Unicode uppercase instead of lowercase, matching the Windows upcase table for `ς`/`σ` (both → `Σ`), so `USERNAME`/`COMPUTERNAME` like `Νίκος` are masked against `ΝΊΚΟΣ`/`νίκος` records too. Expansion handling (`ß` → `SS`) is covered by a test.
- Version 0.3.7.

## [0.3.6]

### Accuracy & parsers
- **Provider/Data/Channel bidi cleanup.** Event Log attributes and tag values (`Provider`, `Data Name`, `Channel`, `EventID`) and text-fallback lines are now sanitized too, closing the GUI Raw Proof gap for crafted `.evtx` or provider names.
- **Kernel-Power 41 title flag.** Incident titles use an explicit `FindingFlags { is_process, is_power_bsod }` instead of comparing verdict strings, so a decoded BSOD keeps its stop-code title even with an external `Info` override.
- **Unknown UE entities preserved.** An unrecognized `&name;` in Unreal `CrashContext` text is kept verbatim instead of disappearing, matching Event Log handling.

### Verdicts & UI
- Crash Card whitespace advances even when the font has no glyph for that code point, keeping measurement and drawing in sync for every character.
- `USERNAME`/`COMPUTERNAME` masking folds Unicode case (Cyrillic/Greek names and expansions), so `Петро`/`петро` variants are redacted outside `\Users\` paths too.
- Version 0.3.6.

## [0.3.5]

### Accuracy & parsers
- **Exported `.evtx` works again.** `scan_evtx()` events now take their real `<Channel>` (`System` / `Application`) from the event XML instead of the generic `evtx` placeholder, so eventlog rules match again.
- **XML entities decoded.** Event Log `<Data>`/attributes (`evt.rs`) and Unreal `CrashContext` text (`ue.rs`) now decode `&amp;`, `&lt;`, `&quot;` and numeric references once, so paths like `R&D.exe` reach rules, ACL checks and titles correctly. UE text split across entity-reference events is re-joined instead of truncated.
- **Safer ACE parsing.** `parse_ace()` validates the SID revision, sub-authority count and full SID length against `AceSize`, so a malformed ACE cannot make `ConvertSidToStringSidW` read past it.

### Privacy & redaction
- `mask_env_secret()` matches `%USERNAME%`/`%COMPUTERNAME%` ASCII case-insensitively, closing leaks such as `...\Roaming\Alice\...` when the account is `alice`.
- `sanitize_invisible()` is now applied at ingestion for WER, Unreal, game logs, dumps and ACL signals, and at the start of `redact()`, so bidi/zero-width marks from any source are stripped from the GUI, Crash Card and Markdown.

### Verdicts & reports
- Repeat counting (`Frequency:`, `[xN]`) and "Hide events from this app" use stable family keys for dynamic titles: Event 6008 shutdowns and storage I/O faults group across different shutdown times and devices.
- Evidence lines use backtick-safe Markdown code spans, and headings escape backticks and newlines.
- Version 0.3.5.

## [0.3.4]

- **Decoded BSOD wins over a generic 6008.** A Kernel-Power 41 with a non-zero `BugcheckCode` now adds a fixed +20 to its finding (once per finding, so duplicate 41 events cannot inflate it), making `BSOD 0x...` outrank `Unexpected shutdown (Event 6008)` and own the incident title. Code 0 keeps weight 10.
- **Reliable drive test.** The ACL test now checks `%SystemRoot%`/`%SystemDrive%` and only asserts the current directory when its drive is not `DRIVE_REMOTE`.
- **Glyph metrics match rendering.** Crash Card `text_width()` and `draw_text()` share one `glyph_advance()` helper that returns `None` for glyphs missing from the font, so wrapping and badge width match the rendered width for CJK/emoji.
- Version 0.3.4.

## [0.3.3]

- **AppContainer ACL detector restored.** The drive-root string passed to `GetDriveTypeW` was missing the colon (`"L\"` instead of `"L:\"`), so every drive looked like `DRIVE_NO_ROOT_DIR` and the ACL check returned early. The root path is fixed, mapped `DRIVE_REMOTE` drives stay rejected, and a real-path regression test now calls `is_local_drive` on the current drive.
- Version 0.3.3.

## [0.3.2]

### Security & privacy
- **Local-only ACL reads.** AppContainer ACL checks accept only local absolute drive paths (`C:\...`); UNC, `\\?\`, device and relative paths are rejected. On Windows the drive root is checked with `GetDriveTypeW`, and only `DRIVE_FIXED`/`DRIVE_REMOVABLE` are allowed, so a mapped `Z:\` share (`DRIVE_REMOTE`) can never open an SMB session or leak NTLM during a scan.
- `is_safe_link()` rejects control characters, whitespace and non-ASCII URLs, not just non-http(s) schemes.

### Accuracy & parsers
- **Provider-scoped Event Log queries.** `Application` is queried for `Application Error 1000` / `Application Hang 1002` only, and `System` IDs keep their real providers (EventLog 6008, WHEA 17/18/19, nvlddmkm 13/14/153, AMD/Intel 153/4101, storage 7/11/51/129/153). Winlogon 1002 and Wininit/Kernel-General noise no longer enter the scan; exported `.evtx` uses the combined filter.
- **Strict bugcheck decoding.** Only BugCheck 1001, Kernel-Power 41 and kernel dumps with an explicit `BugcheckCode` may produce a BSOD verdict; storage block addresses such as `0x9b6c04` are never read as stop codes.
- `INHERIT_ONLY` ACEs are ignored for the folder itself (they apply to child objects only).
- Triage `DriverNameOffset` was verified against a real Windows 11 dump: it is an absolute file offset into the string pool (entries at 0x18618/0x18638 with the pool at 0x18618), matching the existing reader and synthetic fixture.

### Verdicts & UI
- **Ranked findings.** Findings sort High > Medium > Info, then by score and verdict. A Medium/High companion event (6008, storage, WHEA, TDR, BSOD) owns the incident title, while a process crash/hang keeps its merged dmp/Event 1000/hang headline; a low-value Info app crash can no longer steal the title.
- Event 6008 weight is 20 (was 10).
- Human titles: `{app} - Application Hang (Not Responding)` (`AppName`, `ExePath` basename or `Data[0]`), `Unexpected shutdown at {time} {date} (Event 6008)`, `Storage I/O fault on {device} (check drive/cable)` and `NVIDIA GPU error (nvlddmkm Event {id})`.
- **Crash Card glyph safety.** Invisible/bidi marks are stripped before text metrics and rasterization, and characters missing from the loaded font are skipped instead of drawing `.notdef` boxes.
- Markdown reports number Next steps `1.`, `2.`, `3.`.

### Cleanup
- `sanitize_invisible()` also strips U+00AD, U+061C, U+180E and U+2060–U+2064.
- `combined_xpath()` is compiled only with the `evtx` feature, so the default build has no dead-code warning.

### Build & CI
- Version 0.3.2, final 3/3 step.

## [0.3.1]

### Highlights & UI
- **Hangs and hardware faults.** Application Hang (Event 1002) is now a primary crash anchor with a readable title (`Game.exe - Application Hang (Not Responding)`), while NVIDIA `nvlddmkm` events 13/14, storage/controller events 7/11/51/129/153 and unexpected shutdown 6008 become fallback anchors instead of disappearing.
- Storage I/O findings stay out of GPU context: only NVIDIA GPU errors add MPO/HAGS/TDR advice, so a retried NVMe/disk operation is never mistaken for a GPU timeout.
- **Readable verdict header.** Long verdicts now wrap on their own line; the confidence badge, score and source count stay visible at the default 1080px window width instead of being clipped on the right.
- **Crash Card fixes.** Evidence now shows the first two distinct sources (for example eventlog + dmp/WER) and wraps each item separately, so one long proof can no longer hide the other. The hardware line labels the pagefile explicitly (`Pagefile: 13.4 GiB fixed (E:)`).
- **Packaging templates.** `packaging/winget` contains portable-zip winget manifests and `packaging/msix` a Store `AppxManifest.xml` with identity placeholders and only the base `runFullTrust` capability.

### Accuracy & Parsers
- Event Log queries now include 1002, 13, 14, 7, 11, 51, 129 and 6008; named `Data` fields from Application Hang (`AppName`/`AppPath`/`HangType`) are kept for correlation.
- AppContainer ACL diagnosis now treats a Deny ACE for the same specific `S-1-15-2-<n>` SID as blocking that grant, matching Windows DACL precedence.

### Build & CI
- Version 0.3.1: hang/storage/GPU event coverage, the remaining ACL audit fix, GUI/Crash Card visual fixes, and winget/MSIX packaging templates.

## [0.3.0]

### Highlights & UI
- **Context-aware advisor.** GPU/display/OOM findings now respect the live machine: disabled MPO/HAGS advice is removed or replaced, `TdrLevel=0`, long uptime and low disk space add targeted next steps, Intel 13th/14th Gen Raptor Lake signatures and DLSS Frame Generation + HAGS combinations get expert guidance.
- **Crash Card image.** **Copy Card Image** renders a local 760×460 verdict card (icon, confidence badge, redacted evidence and next steps, hardware line) and puts the RGBA image on the clipboard. No network or upload is involved.
- **External rules.** Portable builds can load optional `rules.toml` and `rules.d/*.toml` next to the executable. Malformed files or unsupported versions are ignored with a visible warning; matching IDs override built-ins and new IDs extend them. Only `http://`/`https://` reference links are kept or opened.
- **Dropped kernel BSOD dumps.** An explicitly dropped 64-bit `PAGEDU64` dump is now parsed read-only: Triage, Full, Kernel and Bitmap types all yield the bugcheck code, decoded stop name, parameters, dump type and faulting driver. Kernel dumps are still never auto-scanned and `C:\Windows\Minidump` / `LiveKernelReports` are never opened on their own. A `PermissionDenied` read shows a clear Info message asking you to copy the `.dmp` to Desktop instead of silently skipping it.
- The status bar now reads `User + Dropped Kernel .dmp | v0.3.0`.

### Accuracy & Parsers
- Kernel Triage dumps (`DumpType 4`) are decoded without admin APIs by reading the `DUMP_HEADER64` and triage headers directly; Full/Kernel/Bitmap types go through `kdmp-parser`. Unknown types and 32-bit `PAGEDUMP` files stay honest "unsupported" signals.
- New `kernel_dmp_bsod` rule decodes the stop code, names the faulting `.sys` in the headline, adds the decoded hint as a next step, and marks `nvlddmkm.sys` / `amdkmdag.sys` / `dxgkrnl.sys` BSODs as GPU context so MPO/HAGS/TDR advice appears.
- AppContainer ACL diagnosis now evaluates each ACE's type and access mask: a deny ACE for `S-1-15-2-1` overrides allows, and write-only/zero-mask entries are not mistaken for read/execute access.
- External rule files are merged in stable alphabetical order without panics on invalid TOML.

### Build & CI
- Version 0.3.0, part 3 of 3: context-aware advisor, external rules, Crash Card image and explicitly dropped kernel BSOD dumps.

## [0.2.2]

### Highlights & UI
- **AppContainer ACL diagnosis.** For `STATUS_BREAKPOINT` (`0x80000003`) crashes with an `AppPath`/`ModulePath`, FrameFault now reads the install folder DACL read-only and warns when it grants a specific `S-1-15-2-*` AppContainer SID but not `S-1-15-2-1` (ALL APPLICATION PACKAGES). This is the Chromium/Electron sandbox-access condition and needs no admin rights to detect.
- A new `AppContainer ACL missing` rule explains the fix with an `icacls` command that restores read/execute access for sandboxed subprocesses instead of disabling security.

### Accuracy & Parsers
- A dmp + Application Error 1000 incident now uses the dmp module in the visible card title even when Event 1000 reports `unknown` or a different module.
- `STATUS_BREAKPOINT` advice now points at the AppContainer ACL check.
- Copied reports keep the public `S-1-15-2-1` SID so the `icacls` remediation command stays executable; other SIDs remain redacted. The ACL walk checks both `AppPath` and `ModulePath`, and returns no positive verdict when an unsupported ACE cannot be inspected.

### Build & CI
- Version 0.2.2. Added the Windows Security/Authorization/Memory features and refreshed the universal package description.

## [0.2.1]

### Highlights & UI
- A dropped user-mode `.dmp` and the matching Application Error 1000 now merge into one decoded verdict (`High - 2 independent sources matched`) with both proofs in Raw Proof and the informative dmp module in the title, even when Event 1000 has no module or a different one.
- The status bar no longer repeats the incident count: it shows `N incident(s)` when everything is visible and `Showing X / N incident(s)` when a filter hides some.
- Watchers now also cover `%LOCALAPPDATA%\<Publisher>\<Game>\Saved\Crashes`, matching the automatic dump scan.
- An open window re-evaluates the 7d/14d/30d window after midnight instead of keeping aged incidents cached.

### Accuracy & Parsers
- Minidump signals carry `AppName` from the dump filename (`Game.exe.1234.dmp`) or the first `.exe` module, so their headline matches Event 1000: `process - 0xCODE NAME (module)`.
- Dropped `.xml` files are probed within the first 4 KiB for `<CrashContext>`, like folder discovery, instead of reading the whole file first.
- Fixed broken Microsoft Learn links for minidumps, TDR and D3D12 out-of-memory; checked every rule URL.

### Privacy & Redaction
- Profile paths now replace the user name with `[REDACTED-USER]` (`C:\Users\[REDACTED-USER]\...`), not `%USERPROFILE%`.
- Documented colon MACs (`AA:BB:CC:DD:EE:FF`) alongside dash MACs; all-digit MACs in either format still need a nearby MAC/Physical label.

### Build & CI
- Version 0.2.1. The release notes now describe Windows apps, GPU drivers, BSODs and PC game crashes across Event Log, WER, user-mode `.dmp`, Unreal/Unity and app/game logs.

## [0.2.0]

### Highlights & UI
- **Crash frequency.** Repeated identical crashes are counted inside the selected 7d/14d/30d/All window and shown as `[xN]` next to the incident plus a `Frequency: N times ...` line in the details and copied report. Chronological rows are never merged.
- **Folder watcher.** FrameFault watches the real Windows crash folders — per-user and machine-wide WER queues/archives (recursively), `%LOCALAPPDATA%\CrashDumps`, LocalLow (`Player.log` only) and UE `Saved\Crashes` — and rescans after a 1.5 s debounce. A manually dropped crash is never overwritten; **Return to local PC** switches back. Watcher discovery runs off the UI thread, and the visible incident list is cached until an input changes.
- **Universal scope.** One verdict for Windows apps, GPU drivers, BSODs and PC game crashes, not just games.
- The status bar now reports `User-space .dmp` instead of claiming dumps are ignored.

### Accuracy & Parsers
- **User-mode minidumps.** `.dmp` (MDMP) files are read through the `minidump` crate: crash time, exception code, faulting module and non-system module paths. No stack/heap memory, environment blocks, in-memory strings, symbols or PDB downloads.
- Automatic dump discovery is limited to `%LOCALAPPDATA%\CrashDumps` and UE `Saved\Crashes`; dropped folders are searched to depth 5, newest six dumps. `C:\Windows\Minidump` and LiveKernelReports are never touched.
- Kernel `PAGEDU64` dumps are detected safely: skipped in automatic scans and reported as unsupported (admin-only) when dropped explicitly. dmp verdicts decode the exception code and match anti-cheat modules.
- Minidump events become primary anchors, so a dump-only crash still produces a verdict.
- DMP GPU context appears only when a GPU/display module (`nvlddmkm`, `amdkmd`, `igdkmd`, `igfx`, `d3d11`, `d3d12`, `dxgi`) is named.
- WER watchers now recurse into `ReportArchive\<folder>\Report.wer`. A dropped game/crash folder reads only its own `Report*.wer` files; machine-wide WER is scanned only for the default LocalAppData launch.

### Privacy & Redaction
- Minidump evidence is limited to exception metadata and non-system module paths; no process memory is read.
- Reports keep the existing irreversible redaction of profile paths, identifiers and network addresses before the clipboard.
- Sentence punctuation stays outside email markers; `std::deque`-style identifiers are not mistaken for IPv6; `LoginId = value` with spaces/tabs is masked; drive letters like `E::` survive while `1::` is masked as a real IPv6 address.

### Build & CI
- Version 0.2.0. CI keeps `--locked`, formatting, clippy, all-feature tests, pinned third-party actions and least-privilege permissions.

## [0.1.8]

### Highlights & UI
- 7d/14d/30d/All filters with honest "older incidents found" hints; at 30 days the hint offers "All".
- Visible/total counts, hidden-app deduplication, copied-state reset, and storage warnings that no longer assume `C:`.
- Reports show confidence and independent source count, clean evidence, and the real Event Log ring-buffer depth, including on "no anchor" results.

### Accuracy & Parsers
- Event timestamps are converted from UTC to local time; timestamps in the DST fall-back hour use the earliest valid local instant.
- Event XML parsing handles self-closing `<Data />`, `>` inside quoted attributes, and retries `EvtRender` when the buffer is too small.
- Correlation shares one consumed set, anchors an incident on its newest event, sorts equal-score findings deterministically, and keeps standalone BSOD/WHEA/Kernel-Power 41/TDR/2004 events as fallback incidents.
- Bugcheck parsing prefers `BugcheckCode` over `BugcheckParameter1`, and Kernel-Power 41 advice follows the decoded stop code.
- WER supports UTF-16BE, skips empty values, understands `FaultingModule`, and reads a dropped `.wer` without mixing in machine-wide reports.
- Paths use `%ProgramData%`, `%WINDIR%`, `%SystemRoot%` and `SystemDrive` instead of assuming `C:`.
- Unreal XML accepts a dropped `<CrashContext>` file; folder discovery requires the tag in the first 4 KiB. Only whitelisted fields reach evidence, so account IDs cannot leak.
- Game logs are read from a bounded 2 MiB tail with the partial first line dropped; anti-cheat markers require error context or an exact driver module.
- Exported `.evtx` is read through `System32\wevtutil.exe` with `/f:xml`, a 10 s timeout and exit-status checking.
- Pagefiles list every `PagingFiles` entry, understand `\??\` and `?:\`, and only growable pagefiles are checked for free space.
- GPU markers are more precise; unknown GPU/driver values no longer duplicate prefixes.

### Privacy & Redaction
- Profile paths are matched case-insensitively; emails, `file://` URLs, 32-char hex IDs, SteamID64, keyed IDs (including quoted or spaced values) and dash MACs are masked. Sentence punctuation stays outside markers, and six-group numeric dates are not mistaken for MACs.

### Build & CI
- CLI adds `--version` and limits `--days` to `1..=3650`.
- The 0.1.8 release uses `panic = "abort"`.
- CI uses `--locked`, `cargo fmt --check`, a CLI self-test smoke run, least-privilege permissions, pinned third-party actions, and verifies the changelog section before publishing.

## 0.1.7
- Exception codes without a `0x` prefix are decoded again, restoring Next steps for Application Error 1000.
- Standalone BugCheck 1001, WHEA, Kernel-Power 41, GPU 153, Display 4101 and Resource-Exhaustion 2004 now form their own incident when no primary anchor is present.
- The Event Log keeps up to 300 events per channel, WER keeps 25 reports, and empty Event XML data fields are skipped.
- `Player.log` is found in LocalLow, Unreal logs only under `Saved\Logs`, and logs are read newest-first.
- System Context now includes HAGS, TDR overrides, low-disk warnings and uptime; `steam.exe` is no longer reported as an overlay.
- Reports show uptime and storage warnings plus HAGS/TDR for GPU incidents; `Copy Clean Report` drops noisy Event 1000 fields.
- Added incident category filters and free-text search in the incident list, with hardware warnings in the header.
- Bumped version to 0.1.7.

## 0.1.6
- Correctly report Windows 11 when ProductName still says Windows 10 but the build is 22000 or newer.
- Added CPU to System Context, the header panel and Markdown reports.
- MPO and live overlays now appear in reports only for GPU/display/game incidents.
- Increased the event detail excerpt to 512 characters with word-boundary trimming.
- Bumped version to 0.1.6.

## 0.1.5
- Confidence now scales up with independent corroboration: two or more sources upgrade a verdict to High, while a single source keeps the rule's own confidence.
- Added rules for EasyAntiCheat/BattlEye crashes, Intel Arc and Intel graphics drivers, WHEA CPU-cache/PCIe errors, Kernel-Power 41 and D3D12/Vulkan out-of-VRAM errors.
- Bumped version to 0.1.5.

## 0.1.4
- Fixed long `Raw Proof` lines being clipped at the window edge — evidence text now wraps inside the panel.
