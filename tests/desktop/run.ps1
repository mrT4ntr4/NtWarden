param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
if (-not $SkipBuild) {
 & 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe' "$PSScriptRoot\desktop.vcxproj" /p:Configuration=Release /p:Platform=x64 /p:VcpkgEnableManifest=false /p:VcpkgEnabled=false /v:minimal /nologo
 if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
& "$PSScriptRoot\out\desktop.exe"
exit $LASTEXITCODE
