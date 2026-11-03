# NtWarden fixes and VM performance

## Scope

Implement the repository review's reproducible correctness, lifetime, robustness, and performance fixes at baseline `5de4bf7`. Retain C++/Win32, Dear ImGui, Direct3D 11, the existing inspection capabilities, and the current visual identity. Authentication, TLS, new inspection features, snapshot export/history, a headless product, and a Tauri rewrite are excluded. The user chose fixes and VM performance before features.

## Approach

Repair shared collectors and boundaries first, then update their UI consumers. Keep existing dependencies; introduce small testable helpers only where needed for real behavioral regression tests. Native UI optimization is the selected approach; a frontend rewrite would not repair collector/driver bugs, and running the UI on the host remains a later deployment option rather than this change's deliverable.

Use the current clean checkout on a `codex/` branch. Implementation agents work sequentially with exclusive task scopes; independent read-only review can run separately. Do not push, merge, or publish.

## Behavior and interfaces

- Driver output writes are bounded and completely initialized. METHOD_BUFFERED inputs are copied before output mutation. Snapshot storage is scoped to the open device handle, synchronized, fully constructed before publication, and released on handle cleanup/unload. Preserve wire compatibility; repair the legacy module-list response.
- Collector failures retain the last successful snapshot and timing, with empty change deltas. Process/thread metrics are initialized; thread layouts/collections and region add/remove/re-add deltas are correct.
- Add `bool ProcessManager::LastEnumerationSucceeded() const noexcept` so background collection can distinguish retained stale data from a successful snapshot. A worker-owned ProcessManager never exposes its mutable records/maps to rendering; completed publication copies process records and the UI owns the displayed records and metadata lookup.
- Add `RemoteClient::IsRemoteMode()` for target intent and `RemoteClient::GetSessionGeneration()` returning `uint64_t`. Remote intent survives connection failure; explicit disconnect returns to local mode. Reconnect/disconnect changes generation. Keep the existing address API source-compatible using a synchronized thread-local copy if needed.
- Add an optional captured generation to side-effecting background remote requests, especially `SendEprocessOffsets`; reject stale work inside the serialized request boundary. Async views discard results from old generations and reset target-specific selections before local actions are enabled.
- All transport transactions have a total deadline (default 5 seconds), bounded framing, checked types/version/string lengths, and prompt cancellation. Keep the server serial but expire idle/incomplete sessions. Add complete module-snapshot helpers to serialize create/page/release locally and remotely.
- Preserve remote module paging by materializing the complete local helper result into a server-session-owned vector on create, returning its count, slicing it for checked page requests, and clearing it on release/disconnect. Do not hold a driver-global snapshot across network messages.
- Both DriverHelper implementations expose `GetModuleSnapshot(bool* succeeded = nullptr)`. Set success only after a complete create/page/release transaction, including an empty valid snapshot. Server create returns an error on helper failure instead of an empty success.
- Add `RemoteClient::LastRequestSucceeded()` with thread-local query outcome: a validated empty response is success, while timeout, transport, framing, and server errors are failure. Callers capture this immediately with their result and retain cached snapshots on failure.
- Analysis parses untrusted PE input with explicit ranges and target bitness. Independent disk reference mappings and relocation-aware comparison replace live-loader references. Hollowing compares actual image mappings. Unavailable evidence never appears clean. Job detail requires the correct job handle; otherwise show membership and unavailable details.
- Expose `PollAsyncResults()` on process-security/user-hooks views and drain tasks even when hidden or closed. All background jobs have owned lifetimes. DbgHelp calls are serialized. LOLDrivers lookups return owned values/snapshots, not unlocked pointers into mutable containers.
- Use NORMAL process priority. Throttle service status before querying. Lazy-initialize expensive tabs, collect data off the render thread with one outstanding refresh per view, and render cached snapshots. Add a user-selectable VM mode without redesigning the UI.
- VM mode initially targets 30 FPS during interaction and 5 FPS idle, disables ornamental animation and extra native viewports, and keeps collectors on independent intervals. Hidden main windows do not stop a visible overlay. Waits must remain responsive to messages and async completions.
- Bound in-memory logs to 10,000 messages, render clipped fixed-height rows (full text remains accessible), serialize/queue worker logging, and batch/rotate file output. Bound metadata/icon tasks and caches. Retain existing manual refresh behavior for expensive detail scans.
- Check D3D resource operations and recover from device loss or show a useful failure rather than dereferencing invalid resources. Preserve hardware/WARP support; do not claim measured speedups before comparison.

## Verification

Baseline and final Release x64 builds use installed VS/WDK 10.0.26100.0 and existing dependencies. Compile driver with signing disabled for verification; do not load it or install certificates on the host. Add small behavioral regression executables/scripts without a new test framework, covering bounded buffers, deltas/failure snapshots, PE fixtures, transport stalls/cancellation, stale generations, and lifetime boundaries. Add a single command to run these and PR build/test checks.

The existing Windows 11 VMware VM (2 vCPU, 4 GB RAM, 3D enabled) is the intended smoke/performance target. Keep allocations unchanged for before/after comparisons. Do not change host/guest security settings, shut down the VM, or load a new kernel driver without separate approval at the deployment step. If encrypted VMware guest operations or guest login prevent automated measurement, report the precise gap rather than claiming VM verification.

## Acceptance

All agreed fixes are implemented or individually documented with evidence explaining why a review finding was incorrect/unreachable. Tests/build results and remaining runtime limits are recorded. The UI remains responsive during delayed/failed collection, remote failures never silently retarget local operations, and performance is assessed against an unchanged VM configuration when access allows.

User amendment (2026-11-04): Show pet is optional and disabled by default; provide an explicit opt-in in Settings and skip pet rendering/animation while disabled. Task6 owns this change.
