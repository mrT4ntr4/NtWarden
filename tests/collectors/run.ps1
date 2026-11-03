param([switch]$SkipBuild, [string]$BaselineRef)
$ErrorActionPreference = 'Stop'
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
    & 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe' "$PSScriptRoot\collectors.vcxproj" /p:Configuration=Release /p:Platform=x64 "/p:CollectorDefinitions=$definitions" /v:minimal /nologo
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
$failed = $false
foreach ($layout in @('standard', 'extended')) {
    & "$PSScriptRoot\bin\collectors.exe" $layout
    if ($LASTEXITCODE) { $failed = $true }
}
if ($failed) { exit 1 }
