param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
if (-not $SkipBuild) {
 & 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe' "$PSScriptRoot\performance.vcxproj" /p:Configuration=Release /p:Platform=x64 /p:VcpkgEnabled=false /p:VcpkgEnableManifest=false /v:minimal /nologo
 if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
& "$PSScriptRoot\bin\performance.exe"
exit $LASTEXITCODE
