$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\..\scripts\build-common.ps1"
Initialize-BuildEnvironment
& $MSBuild "$RepoRoot\NtWarden\NtWarden.vcxproj" @BuildProperties "/p:SolutionDir=$RepoRoot\" "/p:ForceImportBeforeCppTargets=$PSScriptRoot\build-isolation.props"
exit $LASTEXITCODE
