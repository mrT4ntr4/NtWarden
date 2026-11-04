param([switch]$RequireDriver)
. "$PSScriptRoot\build-common.ps1"
Initialize-BuildEnvironment -RequireDriver:$RequireDriver
$BuildToolchain | ConvertTo-Json
