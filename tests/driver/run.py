"""Run real driver-handler bodies against narrow, user-mode kernel API shims.
Only include directives are replaced, because WDK imports cannot run in user mode.
Use --baseline to reproduce regressions at the task's starting revision.
"""
from pathlib import Path
import subprocess
import sys
import os

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "tests/driver/bin"
BASELINE = "ad0de1235811784f4646f2beb788f92877f7eeb6"
sys.path.insert(0, str(ROOT / "tests"))
from build_tools import vcvars
VCVARS = vcvars()


def source_text(path):
    if "--baseline" in sys.argv:
        return subprocess.check_output(["git", "show", f"{BASELINE}:{path}"], cwd=ROOT, text=True)
    return (ROOT / path).read_text()


OUT.mkdir(parents=True, exist_ok=True)
source = (ROOT / "tests/driver/kernel_shim.h").read_text()
for name in ["Callbacks", "IoTimerEnum", "KernelLog", "Modules", "Ssdt", "Wfp"]:
    path = f"KWinSys/{name}.c"
    source += f'\n#line 1 "{(ROOT / path).as_posix()}"\n'
    source += "\n".join(
        line for line in source_text(path).splitlines()
        if not line.lstrip().startswith(("#include", "#pragma comment"))
    )
if "--baseline" in sys.argv:
    # Baseline had no file lifecycle API. No-op adapters let the same isolation/
    # cleanup assertions exercise its real global snapshot handlers and fail.
    source += """
#define BASELINE
void WinSysInitializeModuleSnapshots() {}
void WinSysShutdownModuleSnapshots() {}
NTSTATUS WinSysModuleFileOperation(PIRP, PIO_STACK_LOCATION) { return 0; }
"""
source += "\n" + (ROOT / "tests/driver/handler_tests.cpp").read_text()
(OUT / "handlers.cpp").write_text(source)
command = (
    f'call "{VCVARS}" 10.0.26100.0 -vcvars_ver={os.environ.get("NTWARDEN_VCTOOLS_VERSION", "14.44")} >nul && cl /nologo /std:c++17 /EHsc /W3 /I"{ROOT}" '
    f'/Fe:"{OUT}/handlers.exe" /Fo:"{OUT}/handlers.obj" "{OUT}/handlers.cpp" '
    f'&& "{OUT}/handlers.exe"'
)
result = subprocess.run(command, shell=True, cwd=ROOT).returncode
if result == 0 and "--baseline" not in sys.argv:
    result = subprocess.run([sys.executable, str(ROOT / "tests/driver/idt_test.py")], cwd=ROOT).returncode
sys.exit(result)
