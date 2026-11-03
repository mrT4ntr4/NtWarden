# Remote transport regressions

Run from the repository root with Visual Studio 2022 Community and the restored WIL package:

```powershell
.\tests\remote\run.ps1
```

The fixtures bind only `127.0.0.1` on ephemeral ports. Client tests compile the real `NtWarden/RemoteClient.cpp`; peers deliberately supply malformed or delayed frames. Server tests include the real `ServerHandler.cpp`, link the production WinSys library, and replace only driver, registry, and object-directory OS boundaries with deterministic fixtures. They do not load a driver, install services, enumerate host processes, modify registry data, or execute the server application. No parser algorithm is copied into a test assertion.

Tests cover request/response framing, exact fixed sizes, array divisibility, terminated ordinary string fields, length-delimited registry bytes, protocol version, successful empty results, thread-local outcomes, target generations, cancellation/reconnect isolation, queue time, connect/ping, partial reads, complete module transactions, server request bounds, module cleanup, registry bounds, informational object-directory continuation, and idle/header/body/send deadlines. Real five-second deadlines make a full run take approximately one minute.

Reproduce the original failures against Task 3's baseline:

```powershell
.\tests\remote\run.ps1 -ClientBaselineRef 92b90c5f6ca011801036096ba90f93f28f140dc0
.\tests\remote\run.ps1 -ServerBaselineRef 92b90c5f6ca011801036096ba90f93f28f140dc0
```

The client baseline runs the six pre-existing-API regression cases; tests for newly introduced APIs are excluded there. Baseline source exports live only under ignored `tests/remote/out`; only include paths are adjusted. Server baseline uses the current declaration header with the original method bodies (new private storage is unused). Run the normal command afterward to rebuild the current implementations.

`build.props` puts full component build output and per-project intermediates under ignored `out/components` and `obj/components`. To build desktop and server without altering project configuration:

```powershell
$msbuild = 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe'
& $msbuild NtWarden/NtWarden.vcxproj /p:Configuration=Release /p:Platform=x64 /p:ForceImportAfterCppProps=D:\NtWarden\tests\remote\build.props /p:VcpkgEnableManifest=false /p:VcpkgInstalledX64=D:\NtWarden\vcpkg_installed\x64-windows-static\x64-windows-static
& $msbuild WinSysServer/WinSysServer.vcxproj /p:Configuration=Release /p:Platform=x64 /p:ForceImportAfterCppProps=D:\NtWarden\tests\remote\build.props /p:VcpkgEnableManifest=false
```

Network deadlines cannot preempt synchronous OS/driver collectors. Legacy create/page/release calls remain source compatible but only the new `GetModuleSnapshot()` provides a single serialized transaction. `RegistryValueNet.DataSize` is the copied raw byte count; a 2048-byte result is a potentially truncated preview, and the existing format has no independent original-length flag.
