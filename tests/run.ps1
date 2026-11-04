param([string]$LogDirectory = "$PSScriptRoot\..\artifacts\regressions")
. "$PSScriptRoot\..\scripts\build-common.ps1"
Initialize-BuildEnvironment
$LogDirectory = [IO.Path]::GetFullPath($LogDirectory)
New-Item -ItemType Directory -Force $LogDirectory | Out-Null
$BuildToolchain | ConvertTo-Json | Set-Content "$LogDirectory\toolchain.json"
$results = @()
Push-Location $RepoRoot
try {
    foreach ($suite in @('package','driver','install','collectors','analysis','remote','desktop','performance')) {
        $log = Join-Path $LogDirectory "$suite.log"
        $suiteArguments = @()
        if ($suite -eq 'package') { $suiteArguments = @('-ArtifactDirectory', (Join-Path $LogDirectory 'package-fixtures')) }
        & pwsh -NoProfile -File "$PSScriptRoot\$suite\run.ps1" @suiteArguments 2>&1 | Tee-Object -FilePath $log
        $code = $LASTEXITCODE
        "EXIT_CODE=$code" | Tee-Object -FilePath $log -Append
        $results += [pscustomobject]@{ Suite=$suite; ExitCode=$code; Log=$log }
        $results | ConvertTo-Json | Set-Content "$LogDirectory\results.json"
    }
} finally { Pop-Location }
$results | Format-Table
if ($results | Where-Object ExitCode -NE 0) { exit 1 }
exit 0
