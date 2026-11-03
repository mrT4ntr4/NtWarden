# NtWarden Fixes and VM Performance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Work sequentially with a task-scoped review after each deliverable.

**Goal:** Repair reviewed defects and make the existing native UI practical in a small Windows VM.

**Architecture:** Fix collectors and transport boundaries before migrating UI consumers. Use bounded owned background work and cached rendering; retain current native dependencies and wire compatibility.

**Tech Stack:** C++/C, Win32, ImGui/ImPlot, D3D11, Winsock, WDK, MSBuild, PowerShell regression runner.

**Spec:** `docs/superpowers/specs/2026-11-03-fixes-and-vm-performance-design.md`

## Global Constraints

- Baseline `5de4bf7`; current checkout, new `codex/` branch; no push/merge/publication.
- Authentication/TLS, new inspection features, and UI-framework migration are excluded.
- No new third-party dependencies or broad architecture rewrite.
- No host driver loading, certificate installation, security-setting changes, or VM shutdown.
- Use meaningful behavioral tests of production helpers/handlers, not source-text matching or duplicated test implementations.
- Each implementer owns only its task files and a task-specific test/report. No subagents dispatched by implementers, no concurrent implementation edits.
- Root coordinates commits and integration if repository metadata permissions prevent worker commits. Do not stage another task's changes.

## Review Focus

- Short/poisoned buffers and aggregate callback capacity must not leak or overwrite bytes (Task 1).
- Failed collection must preserve displayed data without replaying prior change deltas (Task 2).
- Slow partial network traffic and cancellation must respect total deadlines and retain target intent (Tasks 3, 5).
- Malformed/relocated/wrong-bitness PE images must be unavailable or correctly classified, never falsely clean (Task 4).
- Hidden/closed windows, reconnects, and shutdown must not retain jobs, apply old results, or retarget operations (Tasks 5, 6).

## Task 1: Driver boundaries and installation integrity

**Files:** `KWinSys/*.c/.h` as required; both `NtWarden/DriverHelper.*` and `WinSysServer/DriverHelper.*`; `tests/driver/` and `tests/install/`.

**Interfaces:** Preserve public IOCTL layouts. Produce `static std::vector<KERNEL_MODULE_ENTRY> DriverHelper::GetModuleSnapshot(bool* succeeded = nullptr)` in both helpers; keep legacy methods compatible. Snapshot helper serializes its complete transaction and reports true only after complete success, including valid empty snapshots. Driver snapshot storage belongs to the open device handle so GUI/server processes cannot replace one another's data.

- [ ] Add/run failing focused behavioral checks for aggregate callback capacity (199/200/201), shared-buffer cursor/query preservation, signed SSDT offsets, poisoned optional output fields, and failed-copy destination preservation. Prefer including real C handlers with narrowly scoped kernel API shims where practical.
- [ ] Fix aggregate bounds, copied buffered requests, output lengths/initialization, snapshot locking/publication/unload cleanup, signed offsets, and legacy module response format. Avoid repeated module enumeration per callback.
- [ ] Stage driver copies and replace only after full successful source reads/writes. Do not install/update any live driver.
- [ ] Run focused checks and compile Release x64 driver with `/p:SignMode=Off /p:EnableInf2Cat=false`; record what still requires a guest kernel test.
- [ ] Self-review, commit only task files, write task report.

## Task 2: Collector snapshots and bounded region deltas

**Files:** `WinSys/ProcessVMTracker.*`, `ProcessInfo.*`, `ProcessManager.*`, necessary closely related thread types; `tests/collectors/`.

**Interfaces:** Preserve existing public collector methods; add `bool ProcessManager::LastEnumerationSucceeded() const noexcept`. Failed queries preserve prior snapshots and timing but produce empty new/terminated deltas and false outcome. All process scalars/SID bytes initialized.

- [ ] Write/run failing region-fixture checks: unchanged, remove/re-add, same-address changed size/type, and 10,000 unchanged regions with zero deletions.
- [ ] Add query-failure/retry and repeated-thread-snapshot fixtures exercising real collector logic; verify standard and extended thread layouts.
- [ ] Compute region removals once, replace old region maps, initialize/populate private working set, resize/retry native snapshots, and avoid thread accumulation.
- [ ] Run focused checks and build WinSys Release x64; self-review, commit, report.

## Task 3: Remote transport deadlines, sessions, and framing

**Files:** `NtWarden/RemoteClient.*`, `NtWarden/WinSysProtocol.h`, `WinSysServer/ServerHandler.*`, `WinSysServer/WinSysServer.cpp`; `tests/remote/`.

**Interfaces:** Add `static bool IsRemoteMode()`, `static uint64_t GetSessionGeneration()`, thread-local `static bool LastRequestSucceeded()`, and optional `uint64_t expectedGeneration = 0` on `SendEprocessOffsets` and `MemoryWrite`. Retain address caller compatibility. Add `static std::vector<KERNEL_MODULE_ENTRY> GetModuleSnapshot()` with one complete serialized transaction. Every public query resets outcome at entry and marks success only after complete validated response, including an empty successful array.

- [ ] Write/run failing loopback stub-server checks for silent/slow partial peers, wrong version/type/size, unterminated strings, prompt disconnect, old-request/reconnect isolation, and empty-success versus failed-query distinction.
- [ ] Implement stable session/socket lifetime, total 5-second default deadlines, synchronized health/target state, and cancellation outside a blocked request lock.
- [ ] Validate framing and bounded fields; retain remote intent after failure; reject captured-generation side effects when stale.
- [ ] Keep serial server but bound idle/header/body/send waits. Fix bounded registry-value handling and object-directory continuation. Preserve existing auth-free capabilities.
- [ ] Preserve wire paging: server create materializes Task 1 GetModuleSnapshot into session-owned storage and returns count only if its explicit success result is true; otherwise return error. Page slices it with checked ranges; release/disconnect clears it. Remote complete helper locks the full transaction. Run checks/build server; self-review, commit, report.

## Task 4: Trustworthy process analysis and task retirement

**Files:** `NtWarden/ProcessSecurityView.*`, `UserHooksView.*`, small internal PE helper if justified; `tests/analysis/`.

**Interfaces:** Add public `void PollAsyncResults()` to both views; ProcessSecurityView polls User Hooks regardless of active section. Existing rendering may also poll idempotently.

- [ ] Write/run failing fixtures for truncated DOS/NT/section tables, invalid offsets, PE32/PE32+, relocated reference bytes, and a genuine executable-byte patch.
- [ ] Implement bounds-checked independent disk references, target-bitness handling, relocation-aware comparison, actual-image-base hollowing checks, and honest unavailable states.
- [ ] Remove target job details derived from a null job handle; retain membership and display unavailable detailed limits.
- [ ] Drain futures independently from rendering and ensure scan completion/errors clear pending flags. Add ready-future retirement checks.
- [ ] Run analysis checks, compile GUI sources, self-review, commit, report.

## Task 5: Desktop target isolation and ownership

**Files:** `NtWarden/ProcessesView.*`, `ProcessProperties.*`, `ProcessInfoEx.*` for color/identity/ownership only, `MemoryView.*`, `ProcessObjectsView.*`, all other view routing/async consumers as required, `Globals.*`, `SymbolView.*`, `SymbolHelper.*`, `LolDriversDb.*`; `tests/desktop/`.

**Interfaces:** Consume Task 3 target/generation/snapshot APIs and Task 4 polling. Add `void ResetForTargetChange()` per view only where persistent target data exists; avoid an unnecessary universal view framework. Keep `TabManager`/`PerformanceView` integration requirements in report for Task 6.

- [ ] Write/run failing checks for remote failure keeping remote routing, stale-result rejection, selection reset, closed-window polling, owned LOLDrivers lookup results, and task shutdown.
- [ ] Migrate target routing away from connection health. Capture target/generation and LastRequestSucceeded immediately alongside asynchronous results; guard delayed EPROCESS writes before sending and preserve cached snapshots on failed queries.
- [ ] Clear process/memory/registry/object selections and cached data on target change. Validate process creation identity before destructive PID actions.
- [ ] Adopt complete module snapshot helpers. Repair process column sorting and return colors by value.
- [ ] Replace detached symbol tasks with owned jobs, serialize DbgHelp across helpers, and return owned LOLDrivers results. Preserve normal user capabilities.
- [ ] Run checks/build, self-review, commit, report.

## Task 6: VM rendering, lazy collection, bounded workers and logging

**Files:** `NtWarden/main.cpp`, `TabManager.*`, `Settings.*`, `PerformanceView.*`, `ProcessInfoEx.*`, `LoggerView.*`, `PixelOwl.*`, collector-backed views needed for asynchronous/lazy refresh; `DESIGN.md`, `UX-CONTRACT.md`; `tests/performance/`.

**Interfaces:** Consume Task 5 resets and existing view methods. Settings owns user-selectable VM mode. UI-thread ownership of displayed snapshots/logs remains canonical.

- [ ] Write/run focused tests for bounded task queue/log retention, independent sample cadence, idle/message wake behavior, and failed refresh preserving cached data.
- [ ] Use normal priority; share one cached driver/service snapshot across menu/header/log pump and throttle before queries. Lazy-initialize expensive tabs and make refreshes asynchronous with one outstanding job each. Local process worker exclusively owns its ProcessManager, captures explicit success, and publishes copied records; UI never reads its mutable maps or records. Rebind stable-key ProcessInfoEx ownership and selected process identity on UI-thread publication.
- [ ] Cache module company/version information and process-detail command line/token/protection fields; do not reopen processes or read file version resources on each rendered frame. Collect detail-tab data only when visible or explicitly requested.
- [ ] Implement VM mode (30 FPS interaction, 5 FPS idle), optional ornamentation/extra viewports, message-aware waits, hidden-window suppression, and visible-overlay handling.
- [ ] Bound/deduplicate metadata/icon jobs and caches; make failed metadata results terminal until explicit refresh.
- [ ] Queue worker log entries safely, cap displayed history at 10,000, clip rows, retain access to full messages, batch/rotate file writes, and fix BeginChild pairing.
- [ ] Check D3D resize/resource calls and recover/report device loss; retain hardware/WARP support.
- [ ] Seed design/behavior documents from current native UI without a redesign. Run checks/build, self-review, commit, report.

## Task 7: Integration, CI, and reproducible VM verification

**Files:** test runner/build helpers, `.github/workflows/`, project settings and documentation required for verified builds; no unrelated product changes.

**Interfaces:** One PowerShell command runs all task regression executables. Keep runtime tests opt-in when they need a guest driver; ordinary CI never loads it.

- [ ] Assemble/run all regression checks; add PR build/test CI using installed dependencies with pinned reproducible baselines where feasible and retained release symbols.
- [ ] Build GUI, library, server, and unsigned verification driver in Release x64 from the same checkout. Resolve integration/compiler errors before completion.
- [ ] Independently review the whole branch against the original findings, including cross-task lifetime/session behavior; fix actionable issues and rerun affected checks.
- [ ] Compare original and new GUI in the unchanged VMware guest when access allows; record startup, idle CPU, working set, thread count, frame times, and delayed-refresh responsiveness. Do not claim unperformed measurements.
- [ ] Prepare the exact guest test artifacts before any approval needed to load the driver or alter guest security; leave host security and live drivers unchanged.
- [ ] Report delivered fixes, evidence, artifact paths, and precise remaining guest-runtime limits; no push/merge.

User amendment (2026-11-04): Show pet is optional and disabled by default; provide an explicit opt-in in Settings and skip pet rendering/animation while disabled. Task6 owns this change.
