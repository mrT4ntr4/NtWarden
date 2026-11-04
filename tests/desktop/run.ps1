param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\..\scripts\build-common.ps1"
Initialize-BuildEnvironment
if (-not $SkipBuild) {
 & $MSBuild "$PSScriptRoot\desktop.vcxproj" @BuildProperties
 if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
& "$PSScriptRoot\out\desktop.exe"
exit $LASTEXITCODE
