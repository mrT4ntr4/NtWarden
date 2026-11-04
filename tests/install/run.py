"""Exercise both real helpers with isolated file paths and fake device IOCTLs.
No service operation, real driver handle, or system driver path is used.
"""
from pathlib import Path
import subprocess
import sys
import os

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "tests/install/bin"
BASELINE = "ad0de1235811784f4646f2beb788f92877f7eeb6"
sys.path.insert(0, str(ROOT / "tests"))
from build_tools import vcvars
VCVARS = vcvars()
OUT.mkdir(parents=True, exist_ok=True)
failed = False
for app in ["NtWarden", "WinSysServer"]:
    path = f"{app}/DriverHelper.cpp"
    if "--baseline" in sys.argv:
        implementation = subprocess.check_output(["git", "show", f"{BASELINE}:{path}"], cwd=ROOT, text=True)
        defines = "/DBASELINE"
    else:
        implementation = (ROOT / path).read_text()
        defines = ""
    if app == "WinSysServer":
        defines += " /DSERVER_HELPER"
    source = (ROOT / "tests/install/helper_shim.h").read_text()
    source += f'\n#include "{app}/DriverHelper.h"\n#include "NtWarden/DriverHelperCopy.h"\n'
    source += "\n".join(line for line in implementation.splitlines() if not line.lstrip().startswith("#include"))
    source += "\n" + (ROOT / "tests/install/helper_tests.cpp").read_text()
    (OUT / f"{app}.cpp").write_text(source)
    command = (
        f'call "{VCVARS}" 10.0.26100.0 -vcvars_ver={os.environ.get("NTWARDEN_VCTOOLS_VERSION", "14.44")} >nul && cl /nologo /std:c++17 /EHsc /W3 /DUNICODE /D_UNICODE {defines} '
        f'/I"{ROOT}" /I"{ROOT}/packages/Microsoft.Windows.ImplementationLibrary.1.0.240803.1/include" '
        f'/Fe:"{OUT}/{app}.exe" /Fo:"{OUT}/{app}.obj" "{OUT}/{app}.cpp" advapi32.lib '
        f'&& "{OUT}/{app}.exe"'
    )
    failed |= subprocess.run(command, shell=True, cwd=ROOT).returncode != 0
sys.exit(1 if failed else 0)
