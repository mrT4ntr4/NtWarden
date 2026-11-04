# UX Contract

## Product context and sources

NtWarden is an English native Windows inspection application for technical users. Existing native inspection actions and permissions remain authoritative. Task scope is defined by `.superpowers/sdd/2026-11-03-fixes-and-vm-performance/task-6-brief.md` and its explicit Show pet OFF amendment; `task-5-report.md` defines target/reset/poll contracts. `WinSysProtocol.h` and RemoteClient own wire/target rules. This task adds no authentication, privilege, billing, legal, deletion or remote inspection policy.

`DESIGN.md` mirrors the existing canonical runtime theme in `NtWarden/Utils.cpp`; it does not generate theme tokens. Classic/Light/Dark/Red Samurai/Neon Blue Green remain supported. Native ImGui controls are intentional; HTML/URL state and browser-specific semantics do not apply.

## Canonical UI Map

| Capability | Canonical owner | Source of truth | Allowed variants | Verification |
|---|---|---|---|---|
| Table Selection | Existing view stable identity selection | ProcessesView/ServicesView/RegistryView | per-row identity, log range | desktop fixtures; live keyboard pending |
| Select/Listbox | Dear ImGui combo/menu primitives | ViewBase/TabManager | authored native ImGui | compile; live popup/keyboard pending |
| Scrollbar | Shared ImGui theme | Utils.cpp/ImGui | table-owned horizontal/vertical panels | compile; visual QA pending |
| Form | Existing view inputs and app-owned modal | RegistryView/MessageBox | explicit edit/confirm | desktop fixtures; live focus pending |

## Dataset and async behavior

Tables use local filtering, copied sort choices and panel-owned scrolling/row clipping. State is transient and target-sensitive, so it is not persisted into URLs. Process ordering uses twelve real displayed columns, freezes metadata before comparison, and produces filter indices after sorting. Selection binds by process creation key, service name, registry path or filter name, never reused PID alone. Terminated processes retain their existing two-second highlight lifetime.

Collectors have one owned outstanding job per view. Workers exclusively own mutable query state and publish copied records on the UI thread. Failed refreshes preserve successful cached rows; valid empty results clear them. Target generation resets displayed state before publication/local actions. Existing/retired jobs remain owned until hidden polling drains them; stale results cannot publish. New collection/status text and existing Logger explain failure and explicit Refresh retries it. Manual expensive inspection controls remain explicit.

Process General details are cached on visible request/manual refresh. Region and DLL collection runs only for its visible detail tab or explicit request. Module company metadata is cached, including unavailable results. Metadata/icons use two owned workers, at most256 pending deduplicated jobs, and a512-entry icon cache with loading entries pinned. Queue saturation leaves requests retryable; completed unavailable metadata stays terminal until explicit refresh. Workers join and icon textures release before D3D teardown.

Logs use one chronological UI history capped at10000 entries and a2048-entry producer backlog. Backlog overflow discards oldest pending entries with a dropped-count diagnostic. Typed/filter views derive indices, preserve full message copy, and clip fixed-height rows. Each combined/user/kernel file rotates at4MiB with one backup. Clear and shutdown flush share the serialized writer order.

## Frame, windows and overlay

Normal mode runs at normal process priority and a60Hz frame deadline. VM mode selects30FPS during recent input, dragging or open popups and5FPS idle. Win32 message-aware waits wake for input and async completion; collection/sample cadence is independent. Main drawing/presentation is suppressed when hidden/minimized/occluded. A visible performance overlay continues rendering/sampling with main hidden; fully hidden UI submits no frames. Missed sample ticks are skipped after suspension.

Show pet is opt-in and defaults OFF. Disabled pets do not render or advance animation. VM mode disables pet and extra native viewports and explains that suppression in Options. The dedicated overlay and its popup tree are the deliberate native viewport exception. Closing/disabling the overlay while main is hidden restores main; Show Main Window/Exit remain accessible. D3D hardware then WARP initialization remains; resource/resize/presentation failures produce a useful logged controlled exit without invalid resource use. Live device-loss recovery is not claimed.

## Verification boundary

Run `tests/performance/run.ps1`, relevant desktop/collector suites and `tests/desktop/build-gui.ps1` with installed dependencies/no network restore. Production helpers and OS-boundary fixtures verify queue/history/cache caps, failure/empty publication, process identities/sorting/hidden pumping, sample/frame/window policies and checked resource transactions. The premium static audit checks documents only for this C++ application. No live GUI, accessibility certification, hardware/WARP smoke test, actual FPS/CPU/memory improvement or guest usability measurement is claimed before Task7's runtime validation.
