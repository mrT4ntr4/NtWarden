param([switch]$Baseline)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\..\scripts\build-common.ps1"
Initialize-BuildEnvironment
$arguments = @()
if ($Baseline) { $arguments += '--baseline' }
python "$PSScriptRoot\run.py" @arguments
exit $LASTEXITCODE
