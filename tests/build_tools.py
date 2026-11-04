"""Use the same VS17/toolchain discovery as all PowerShell build runners."""
from pathlib import Path
import json
import os
import subprocess

def vcvars():
    root = Path(__file__).resolve().parents[1]
    result = json.loads(subprocess.check_output(["pwsh", "-NoProfile", "-File", str(root / "scripts/toolchain.ps1")], text=True))
    os.environ["NTWARDEN_VCTOOLS_VERSION"] = result["MSVC"]
    return result["Vcvars"]
