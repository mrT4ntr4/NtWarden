param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\..\scripts\build-common.ps1"
Initialize-BuildEnvironment
if (-not $SkipBuild) {
 & $MSBuild "$PSScriptRoot\performance.vcxproj" @BuildProperties
 if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
& "$PSScriptRoot\bin\performance.exe"
exit $LASTEXITCODE
