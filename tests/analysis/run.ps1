param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
if (-not $SkipBuild) {
    & 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe' "$PSScriptRoot\production.vcxproj" /p:Configuration=Release /p:Platform=x64 /p:VcpkgEnableManifest=false /v:minimal /nologo
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    & 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe' "$PSScriptRoot\analysis.vcxproj" /p:Configuration=Release /p:Platform=x64 /p:VcpkgEnableManifest=false /v:minimal /nologo
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
& "$PSScriptRoot\out\analysis.exe"
exit $LASTEXITCODE
