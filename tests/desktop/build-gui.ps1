$ErrorActionPreference = 'Stop'
& 'C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe' "$PSScriptRoot\..\..\NtWarden\NtWarden.vcxproj" /p:Configuration=Release /p:Platform=x64 /p:VcpkgEnabled=false /p:VcpkgEnableManifest=false "/p:VcpkgInstalledX64=$PSScriptRoot\..\..\vcpkg_installed\x64-windows-static\x64-windows-static" "/p:SolutionDir=$PSScriptRoot\..\..\" "/p:ForceImportBeforeCppTargets=$PSScriptRoot\build-isolation.props" /v:minimal /nologo
exit $LASTEXITCODE
