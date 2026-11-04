param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$OutputFile,
    [ValidateRange(5,3600)][int]$Seconds = 60,
    [ValidateRange(1,10)][int]$SampleSeconds = 1
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this GUI-only measurement from a non-elevated PowerShell session.'
}
$Executable = (Resolve-Path -LiteralPath $Executable).Path
$OutputFile = [IO.Path]::GetFullPath($OutputFile)
New-Item -ItemType Directory -Force (Split-Path $OutputFile -Parent) | Out-Null
$start = [Diagnostics.ProcessStartInfo]::new($Executable)
$start.WorkingDirectory = Split-Path $Executable -Parent
$start.UseShellExecute = $false
$watch = [Diagnostics.Stopwatch]::StartNew()
$process = [Diagnostics.Process]::Start($start)
$samples = @()
try {
    $inputIdle = $process.WaitForInputIdle(30000)
    $startupMs = $watch.Elapsed.TotalMilliseconds
    $process.Refresh()
    $lastCpu = $process.TotalProcessorTime.TotalMilliseconds
    $lastTime = $watch.Elapsed.TotalMilliseconds
    $end = $watch.Elapsed.TotalSeconds + $Seconds
    while (-not $process.HasExited -and $watch.Elapsed.TotalSeconds -lt $end) {
        Start-Sleep -Seconds $SampleSeconds
        if ($process.HasExited) { break }
        $process.Refresh()
        $time = $watch.Elapsed.TotalMilliseconds
        $cpu = $process.TotalProcessorTime.TotalMilliseconds
        $oneCore = 100 * ($cpu-$lastCpu) / ($time-$lastTime)
        $samples += [pscustomobject]@{ ElapsedMs=$time; CpuPercentOneCore=$oneCore;
            CpuPercentMachine=$oneCore/[Environment]::ProcessorCount; WorkingSetBytes=$process.WorkingSet64;
            PrivateBytes=$process.PrivateMemorySize64; Threads=$process.Threads.Count }
        $lastCpu=$cpu; $lastTime=$time
    }
    [ordered]@{ Executable=$Executable; Sha256=(Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash;
        PID=$process.Id; StartedUtc=$process.StartTime.ToUniversalTime().ToString('o');
        InputIdleReached=$inputIdle; LaunchToInputIdleOrTimeoutMs=$startupMs;
        FrameTimes='Unavailable: no frame telemetry/trace dependency is installed by this helper';
        Responsiveness='Manual: record tab/refresh input and delayed-result behavior separately';
        Samples=$samples; Measurement='Only the process launched by this helper; unchanged VM conditions must be recorded manually'
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutputFile
} finally {
    if (-not $process.HasExited) {
        $null=$process.CloseMainWindow()
        if (-not $process.WaitForExit(5000)) { Write-Warning "Measured PID $($process.Id) remains open; close it manually." }
    }
    $process.Dispose()
}
