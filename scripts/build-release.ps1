param([string]$LogDirectory = "$PSScriptRoot\..\artifacts\verification\build")
. "$PSScriptRoot\build-common.ps1"
Initialize-BuildEnvironment -RequireDriver
$LogDirectory = [IO.Path]::GetFullPath($LogDirectory)
$artifactRoot = [IO.Path]::GetFullPath("$RepoRoot\artifacts")+'\'
if (-not $LogDirectory.StartsWith($artifactRoot,[StringComparison]::OrdinalIgnoreCase)) { throw 'Verification build paths must stay within repository artifacts' }
$output = [IO.Path]::GetFullPath("$LogDirectory\output")+'\'
$intermediate = [IO.Path]::GetFullPath("$LogDirectory\obj")+'\'
foreach ($path in @($output,$intermediate)) {
    if (-not $path.StartsWith($artifactRoot,[StringComparison]::OrdinalIgnoreCase)) { throw "Build path escaped artifacts: $path" }
    if ((Test-Path -LiteralPath $path) -and (Get-ChildItem -LiteralPath $path -Force | Select-Object -First 1)) {
        throw "Use a fresh verification directory; refusing existing output/intermediates: $path"
    }
}
New-Item -ItemType Directory -Force $LogDirectory | Out-Null
$BuildToolchain | ConvertTo-Json | Set-Content "$LogDirectory\toolchain.json"
[ordered]@{ OutDir=$output; IntDirRoot=$intermediate; FreshDirectories=$true } | ConvertTo-Json | Set-Content "$LogDirectory\paths.json"
& $MSBuild "$RepoRoot\NtWarden.sln" @BuildProperties /m:1 /t:Rebuild /p:SignMode=Off /p:EnableTestSign=false /p:RunInf2Cat=false "/p:VerificationOutputRoot=$output" "/p:VerificationIntermediateRoot=$intermediate" "/p:ForceImportAfterCppProps=$PSScriptRoot\release-build.props" "/bl:$LogDirectory\release-x64.binlog" 2>&1 | Tee-Object "$LogDirectory\build.log"
$code = $LASTEXITCODE
"EXIT_CODE=$code" | Tee-Object "$LogDirectory\build.log" -Append
exit $code
