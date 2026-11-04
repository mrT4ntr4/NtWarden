# Build and regression verification

Use a VS2022 (17.x) C++ installation with the MSVC14.44 servicing family, ATL,
DIA and matching installed Windows SDK/WDK26100 (`10.0.26100.0` target folder),
including the VS kernel driver toolset integration. `scripts/toolchain.ps1
-RequireDriver` fails when a prerequisite is missing and records discovered paths
and compiler versions. The PR image is `windows-2022`; its mutable image label is
not an immutable toolchain pin. Hosted execution remains unverified until an
actual Actions run succeeds.

NuGet versions remain pinned in each existing `packages.config`. Restore them
into root `packages` on a fresh machine. The manifest pins vcpkg commit/baseline
`f7a181aa3697287f1397033aaf1568281cd38148` (Capstone5.0.1#1 and
nlohmann-json3.11.3#1). Restore with that checkout into root `vcpkg_installed`
using triplet `x64-windows-static`, as shown in the PR workflow. Build scripts do
not restore/install packages or silently download tools.

For an already installed dependency tree, use its actual triplet directory:

```powershell
$env:NTWARDEN_VCPKG_X64 = 'D:\NtWarden\vcpkg_installed\x64-windows-static\x64-windows-static'
pwsh -NoProfile -File scripts/build-release.ps1 -LogDirectory artifacts/verification/build
pwsh -NoProfile -File tests/run.ps1 -LogDirectory artifacts/verification/tests
pwsh -NoProfile -File scripts/package-verification.ps1 -Destination artifacts/verification
```

On fresh CI, `NTWARDEN_VCPKG_X64` points to the canonical single-triplet
`vcpkg_installed\x64-windows-static` directory. Explicit `NTWARDEN_MSBUILD`,
`NTWARDEN_VCVARS`, `NTWARDEN_VS` and `NTWARDEN_VCTOOLS_VERSION` overrides are honored. Use tools
from the same VS17 installation. Python driver/install runners use the shared
discovery helper, and all child processes inherit the overrides. Existing-tree
builds disable vcpkg MSBuild integration/manifests while passing explicit
include/library paths, so no local restore runs or manifest-disabled advisory is
needed. Compiler warnings remain visible.

The solution rebuild includes GUI, WinSys library, server and unsigned driver,
with Release symbols. Signing and Inf2Cat are off. `tests/run.ps1` always builds
and executes the package source-capture preflight and all seven native suites sequentially: driver/install user-mode shims,
collectors standard/extended layouts, analysis production compilation and
fixtures, remote client/server, desktop ownership, and performance policy tests.
The package preflight has its own retained log/result and a nonzero exit fails
the consolidated command and PR verification.
No suite loads/installs the real driver or invokes a real host collector. Remote
fixtures use loopback sockets. Per-suite `-SkipBuild` is only an explicit local
debug option; CI does not use it. The aggregate retains every exit code/log and
fails if any suite fails. Avoid running concurrent builds with shared object
directories.

Verification outputs and per-project intermediate directories live only under
the selected fresh `artifacts/.../build` directory. Reusing a nonempty output/obj
directory is rejected; select another log directory for another clean rebuild.
This prevents replaying clean manifests from another checkout. The packager's
`-ReleaseDirectory` can select a nondefault build's `output` folder explicitly.

`package-verification.ps1` copies exact executables/library/unsigned driver,
PDBs, GUI assets, SHA256 manifest and source commit/dirty status. When SDD scratch
exists, its original baseline and task/review evidence are copied unchanged to
the destination before cleanup. Keep test/build logs alongside the manifest.
Dirty builds are identified as such; they are not artifacts of a later commit.
Tracked source capture compares against HEAD, including staged and unstaged
changes; untracked source is copied separately. The isolated reconstruction and
Git failure fixture can be run with `pwsh -NoProfile -File tests/package/run.ps1`.
It creates temporary repositories only under `artifacts/package-regressions`.

# Later manual unchanged-VM measurements

No VM performance improvement, GPU/native-rendering proof, live-driver result,
or hardware/WARP/device-loss check follows from deterministic fixture success.
Keep the original baseline intact. On the unchanged guest, run each GUI from its
own artifact folder in a **non-elevated** PowerShell, with identical settings,
resolution, workload, power state and guest resources. Show pet stays optional
and OFF; VM interaction/idle targets remain30/5. The helper is opt-in and has not
been run as part of integration:

```powershell
pwsh -NoProfile -File measure-gui.ps1 -Executable .\NtWarden.exe -OutputFile .\baseline-idle.json -Seconds 60
# Repeat in the final artifact folder with final-idle.json; use multiple runs.
```

It measures only its own launched process: launch-to-input-idle (or timeout),
sampled CPU (one-core and machine-normalized), working set, private bytes and
threads; it requests normal window closure afterward. It never terminates another
process or alters driver/security state. Input-idle is not a first-render metric.
Frame times are explicitly unavailable without existing telemetry; no trace
dependency is added. Record delayed-refresh interaction/responsiveness manually,
including failed/empty results, hidden tabs, target changes, resize/minimize and
shutdown. Driver loading or guest security changes require a separate explicit
approval and are outside this helper. No credentials are required by these scripts.
