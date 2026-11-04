# Driver boundary regressions

Run from any working directory on the repository's Windows development machine:

```powershell
powershell -NoProfile -File D:\NtWarden\tests\driver\run.ps1
powershell -NoProfile -File D:\NtWarden\tests\install\run.ps1
```

Requires Python 3, VS 2022 Community C++ tools, and the repository-restored WIL package. Outputs remain in ignored `tests/driver/bin` and `tests/install/bin` folders. No driver is loaded or installed. Add `-Baseline` to reproduce failures against commit `ad0de1235811784f4646f2beb788f92877f7eeb6` (expected nonzero exit).

The driver runner compiles most actual C function bodies as C++ against `kernel_shim.h`. It additionally runs `idt_test.py`, which compiles the actual complete IDT handler as MSVC C with a WDK-style `union _KIDTENTRY64` forward declaration. Its narrow IRP/SIDT shim supplies two distinct adjacent raw gates; runtime checks verify the hardware layout, vector stride, ISR addresses and attributes. IDT fixture outputs are isolated under ignored `artifacts/local-descriptor-task1`. It replaces include directives only; it does not assert source text or copy handler logic into tests. The shims supply kernel allocation, locking, module enumeration, WFP, and IRP data. Hand-built callback lists, SSDT encodings, poisoned buffers, and separate file objects are passed to the production handlers. The baseline-only no-op lifecycle adapters permit the same ownership assertions to run against the original global snapshot implementation. Baseline mode omits the concurrent lifetime stress because its known unsynchronized global state can corrupt the test process.

The install runner compiles both complete production `DriverHelper.cpp` implementations and the shared copy header. File I/O and replacement use real Windows operations within `tests/install/bin/fixture`; only source/system paths and injected read/write failures are substituted. A fake device IOCTL boundary supplies valid, malformed, and failing snapshots. Calls use `InstallDriver(true)` only, and device opens return an event handle. No service operations execute. Expected server error messages are printed by negative copy fixtures.

The harness does not model kernel IRQL, true kernel object rundown, module unload races, undocumented layout discovery, or faulting kernel pointers. It does exercise real handler bounds/publication and real helper copy/transaction code. Guest kernel validation remains required before deploying the driver.
