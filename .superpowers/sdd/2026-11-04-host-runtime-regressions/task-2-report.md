# Task 2 report

Implemented shared SCM access correction in commit `e58cb11dda9b8047b663a0a8be3a58f1908b75db` (`fix: require only SCM connect for service handles`).

`ServiceManager::OpenServiceHandle` now requests `SC_MANAGER_CONNECT`; each caller's service-object access mask is forwarded unchanged. Installation still independently requests `SC_MANAGER_CREATE_SERVICE`. Enumeration and existing failure handling are unchanged.

The existing performance service fixture compiles the production implementation with native API shims. The SCM shim denies excessive access, reproducing the supplied restricted-token evidence without querying or mutating host services. Tests require an actual configuration result and expected executable path, exact `SERVICE_QUERY_CONFIG`, preservation of a combined QueryStatus/Start service-object access mask through `Service::Open`, and null/error propagation when the service itself denies access. Opening this synthetic handle never starts a service. Existing enumeration success/failure/empty checks remain.

## Red/green evidence

Both runs used PowerShell from `D:/NtWarden`:

```powershell
$env:NTWARDEN_VCPKG_X64='D:/NtWarden/vcpkg_installed/x64-windows-static/x64-windows-static'
& tests/performance/run.ps1 *> .superpowers/sdd/2026-11-04-host-runtime-regressions/task-2-red.log
# After the one-line production fix:
& tests/performance/run.ps1 *> .superpowers/sdd/2026-11-04-host-runtime-regressions/task-2-green.log
```

- Red: test project compiled successfully; suite exited 1 with `FAIL: read-only service configuration must succeed with SCM CONNECT` against the original production mask. See `task-2-red.log`.
- Green: full performance fixture command rebuilt the service fixture, printed `performance fixtures passed`, and exited 0. See `task-2-green.log`.
- Self-review: `git diff --check` passed. Traced all helper callers (configuration, description, state/status, Service::Open, uninstall); only SCM access changed, with service-object permissions still independent. No production Clean/Rebuild was invoked.

## Limits

Individual service ACLs can still deny configuration access, so legitimate missing paths remain possible. The fixture is deterministic and uses synthetic handles/configuration; this task did not rerun the host GUI, host collectors, restricted-token probe, guest runtime, or production Release build. Parent validation handles aggregate/fresh Release verification. No service, driver, certificate, security, or network mutation occurred.
