param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\..\scripts\build-common.ps1"
Initialize-BuildEnvironment
if (-not $SkipBuild) {
    & $MSBuild "$PSScriptRoot\production.vcxproj" @BuildProperties
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    & $MSBuild "$PSScriptRoot\analysis.vcxproj" @BuildProperties
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
& "$PSScriptRoot\out\analysis.exe"
exit $LASTEXITCODE
