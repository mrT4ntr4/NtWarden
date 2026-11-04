$ErrorActionPreference = 'Stop'
$script:RepoRoot = Split-Path $PSScriptRoot -Parent

function Initialize-BuildEnvironment {
    param([switch]$RequireDriver)
    $vs = $env:NTWARDEN_VS
    if (-not $vs -and $env:NTWARDEN_MSBUILD) {
        $index = $env:NTWARDEN_MSBUILD.IndexOf('\MSBuild\',[StringComparison]::OrdinalIgnoreCase)
        if ($index -lt 0) { throw 'MSBuild override must be inside a VS17 installation, or set NTWARDEN_VS' }
        $vs = $env:NTWARDEN_MSBUILD.Substring(0,$index)
    }
    if (-not $vs -and $env:NTWARDEN_VCVARS) {
        $index = $env:NTWARDEN_VCVARS.IndexOf('\VC\Auxiliary\Build\',[StringComparison]::OrdinalIgnoreCase)
        if ($index -lt 0) { throw 'Vcvars override must be inside a VS17 installation, or set NTWARDEN_VS' }
        $vs = $env:NTWARDEN_VCVARS.Substring(0,$index)
    }
    if (-not $vs) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        $vs = & $vswhere -latest -products '*' -version '[17.0,18.0)' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($LASTEXITCODE -or -not $vs) { throw 'Visual Studio 2022 C++ tools not found' }
    }
    if (-not $env:NTWARDEN_MSBUILD) { $env:NTWARDEN_MSBUILD = Join-Path $vs 'MSBuild\Current\Bin\amd64\MSBuild.exe' }
    if (-not $env:NTWARDEN_VCVARS) { $env:NTWARDEN_VCVARS = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat' }
    if (-not $env:NTWARDEN_VCTOOLS_VERSION) { $env:NTWARDEN_VCTOOLS_VERSION = (Get-Content (Join-Path $vs 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt') -Raw).Trim() }
    if ($env:NTWARDEN_VCTOOLS_VERSION -notlike '14.44.*') { throw 'Verification requires the VS2022 MSVC14.44 servicing family' }
    if (-not $env:NTWARDEN_VCPKG_X64) { $env:NTWARDEN_VCPKG_X64 = Join-Path $script:RepoRoot 'vcpkg_installed\x64-windows-static' }
    $kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10'
    $vc = Join-Path $vs "VC\Tools\MSVC\$env:NTWARDEN_VCTOOLS_VERSION"
    $required = @($env:NTWARDEN_MSBUILD,$env:NTWARDEN_VCVARS,
        "$vc\bin\Hostx64\x64\cl.exe","$vc\bin\Hostx64\x64\link.exe","$vc\atlmfc\include\atlbase.h",
        "$vc\lib\x64\libcmt.lib","$vs\DIA SDK\include\dia2.h","$vs\DIA SDK\lib\amd64\diaguids.lib",
        "$kit\Include\10.0.26100.0\um\Windows.h","$env:NTWARDEN_VCPKG_X64\include\nlohmann\json.hpp",
        "$env:NTWARDEN_VCPKG_X64\include\capstone\capstone.h","$env:NTWARDEN_VCPKG_X64\lib\capstone.lib")
    if ($RequireDriver) {
        $required += @("$kit\Include\10.0.26100.0\km\ntddk.h","$kit\Lib\10.0.26100.0\km\x64\ntoskrnl.lib",
            "$kit\build\10.0.26100.0\WindowsDriver.common.targets","$kit\bin\10.0.26100.0\x64\stampinf.exe",
            "$vs\MSBuild\Microsoft\VC\v170\Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0\Toolset.props")
    }
    foreach ($path in $required) { if (-not (Test-Path -LiteralPath $path)) { throw "Missing build prerequisite: $path" } }
    foreach ($path in @($env:NTWARDEN_MSBUILD,$env:NTWARDEN_VCVARS)) {
        if (-not ([IO.Path]::GetFullPath($path)).StartsWith([IO.Path]::GetFullPath($vs)+'\',[StringComparison]::OrdinalIgnoreCase)) {
            throw 'MSBuild and vcvars must belong to the same selected VS17 installation'
        }
    }
    if ((Get-Item $env:NTWARDEN_MSBUILD).VersionInfo.FileMajorPart -ne 17) { throw 'Selected MSBuild must be VS2022/17.x' }
    $script:MSBuild = $env:NTWARDEN_MSBUILD
    $script:BuildProperties = @('/p:Configuration=Release','/p:Platform=x64','/p:WindowsTargetPlatformVersion=10.0.26100.0',
        "/p:VCToolsVersion=$env:NTWARDEN_VCTOOLS_VERSION",'/p:VcpkgEnabled=false','/p:VcpkgEnableManifest=false',
        "/p:VcpkgInstalledX64=$env:NTWARDEN_VCPKG_X64",'/v:minimal','/nologo')
    $script:BuildToolchain = [ordered]@{ VisualStudio=$vs; MSBuild=$script:MSBuild; Vcvars=$env:NTWARDEN_VCVARS;
        MSVC=$env:NTWARDEN_VCTOOLS_VERSION; SDK='10.0.26100.0'; VcpkgInstalledX64=$env:NTWARDEN_VCPKG_X64;
        CompilerVersion=(Get-Item "$vc\bin\Hostx64\x64\cl.exe").VersionInfo.FileVersion;
        MSBuildVersion=(Get-Item $script:MSBuild).VersionInfo.FileVersion;
        LinkerVersion=(Get-Item "$vc\bin\Hostx64\x64\link.exe").VersionInfo.FileVersion;
        SdkResourceCompilerVersion=(Get-Item "$kit\bin\10.0.26100.0\x64\rc.exe").VersionInfo.FileVersion;
        WdkStampInfVersion= if(Test-Path "$kit\bin\10.0.26100.0\x64\stampinf.exe") { (Get-Item "$kit\bin\10.0.26100.0\x64\stampinf.exe").VersionInfo.FileVersion } else { $null };
        ImageOS=$env:ImageOS; ImageVersion=$env:ImageVersion }
}
