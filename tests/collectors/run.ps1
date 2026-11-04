param([switch]$SkipBuild, [string]$BaselineRef)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\..\scripts\build-common.ps1"
Initialize-BuildEnvironment
$definitions = ''
if ($BaselineRef) {
    $destination = New-Item -ItemType Directory -Force -Path "$PSScriptRoot\bin\baseline"
    foreach ($file in @('ProcessVMTracker.cpp', 'ProcessVMTracker.h', 'ProcessInfo.cpp', 'ProcessInfo.h', 'ProcessManager.cpp', 'ProcessManager.h', 'ThreadInfo.h')) {
        $content = & git -C "$PSScriptRoot\..\.." show "${BaselineRef}:WinSys/$file"
        if ($LASTEXITCODE) { throw "Cannot read baseline $file" }
        [IO.File]::WriteAllLines((Join-Path $destination.FullName $file), $content)
    }
    $definitions = 'COLLECTOR_BASELINE'
}
if (-not $SkipBuild) {
    & $MSBuild "$PSScriptRoot\collectors.vcxproj" @BuildProperties "/p:CollectorDefinitions=$definitions"
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
$failed = $false
foreach ($layout in @('standard', 'extended')) {
    & "$PSScriptRoot\bin\collectors.exe" $layout
    if ($LASTEXITCODE) { $failed = $true }
}
if ($failed) { exit 1 }
