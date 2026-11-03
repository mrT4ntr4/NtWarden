param([string]$ClientBaselineRef, [string]$ServerBaselineRef, [switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$msbuild = 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe'
$common = @('/p:Configuration=Release','/p:Platform=x64','/p:VcpkgEnableManifest=false','/v:minimal','/nologo')
$definitions = ''
if ($ClientBaselineRef) {
    New-Item -ItemType Directory -Force "$PSScriptRoot\out\client-baseline" | Out-Null
    foreach ($name in @('RemoteClient.cpp','RemoteClient.h')) {
        $source = (& git -C $repo show "${ClientBaselineRef}:NtWarden/$name") -join "`n"
        if ($LASTEXITCODE) { throw "Cannot read baseline $name" }
        $clientPath = ($repo + '/NtWarden').Replace('\','/')
        $kernelPath = ($repo + '/KWinSys').Replace('\','/')
        $source = $source.Replace('#include "pch.h"', "#include `"$clientPath/pch.h`"").Replace('#include "DriverHelper.h"', "#include `"$clientPath/DriverHelper.h`"").Replace('#include "WinSysProtocol.h"', "#include `"$clientPath/WinSysProtocol.h`"").Replace('#include "../KWinSys/KWinSysPublic.h"', "#include `"$kernelPath/KWinSysPublic.h`"")
        [IO.File]::WriteAllText("$PSScriptRoot\out\client-baseline\$name", $source)
    }
    & $msbuild "$PSScriptRoot\remote.vcxproj" @common /p:ClientTestDefinitions=CLIENT_BASELINE "/p:RemoteClientSource=$PSScriptRoot\out\client-baseline\RemoteClient.cpp"
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    & "$PSScriptRoot\out\remote.exe"
    exit $LASTEXITCODE
}
if ($ServerBaselineRef) {
    New-Item -ItemType Directory -Force "$PSScriptRoot\out" | Out-Null
    $source = (& git -C $repo show "${ServerBaselineRef}:WinSysServer/ServerHandler.cpp") -join "`n"
    if ($LASTEXITCODE) { throw 'Cannot read baseline handler' }
    $serverPath = ($repo + '/WinSysServer').Replace('\','/')
    $source = $source.Replace('#include "pch.h"', "#include `"$serverPath/pch.h`"").Replace('#include "ServerHandler.h"', "#include `"$serverPath/ServerHandler.h`"")
    [IO.File]::WriteAllText("$PSScriptRoot\out\ServerHandler-baseline.cpp", $source)
    $definitions = 'SERVER_BASELINE'
}
if (-not $SkipBuild) {
    & $msbuild "$repo\WinSys\WinSys.vcxproj" @common "/p:ForceImportAfterCppProps=$PSScriptRoot\build.props"
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    & $msbuild "$PSScriptRoot\server_tests.vcxproj" @common "/p:ServerTestDefinitions=$definitions"
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    if (-not $ServerBaselineRef) {
        & $msbuild "$PSScriptRoot\remote.vcxproj" @common
        if ($LASTEXITCODE) { exit $LASTEXITCODE }
    }
}
$failed = $false
if (-not $ServerBaselineRef) {
    & "$PSScriptRoot\out\remote.exe"
    if ($LASTEXITCODE) { $failed = $true }
}
& "$PSScriptRoot\out\server_tests.exe"
if ($LASTEXITCODE) { $failed = $true }
if ($failed) { exit 1 }
