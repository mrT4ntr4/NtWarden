param([switch]$Baseline)
$ErrorActionPreference = 'Stop'
$arguments = @()
if ($Baseline) { $arguments += '--baseline' }
python "$PSScriptRoot\run.py" @arguments
exit $LASTEXITCODE
