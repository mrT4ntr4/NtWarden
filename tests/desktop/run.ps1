param([switch]$SkipBuild, [string]$SymbolBaselineRef)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\..\scripts\build-common.ps1"
Initialize-BuildEnvironment
$definitions=''
if($SymbolBaselineRef) {
 New-Item -ItemType Directory -Force "$PSScriptRoot\out" | Out-Null
 $source=(& git -C "$PSScriptRoot\..\.." show "${SymbolBaselineRef}:NtWarden/SymbolView.cpp") -join "`n"
 if($LASTEXITCODE) { throw 'Cannot read baseline SymbolView' }
 [IO.File]::WriteAllText("$PSScriptRoot\out\SymbolView-baseline.cpp",$source)
 $definitions='SYMBOL_VIEW_BASELINE'
}
if (-not $SkipBuild) {
 & $MSBuild "$PSScriptRoot\desktop.vcxproj" @BuildProperties "/p:SymbolViewTestDefinitions=$definitions"
 if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
if($SymbolBaselineRef) { & "$PSScriptRoot\out\desktop.exe" type-contention }
else { & "$PSScriptRoot\out\desktop.exe" }
exit $LASTEXITCODE
