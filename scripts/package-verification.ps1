param([string]$Destination = "$PSScriptRoot\..\artifacts\verification", [string]$ReleaseDirectory)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$Destination = [IO.Path]::GetFullPath($Destination)
New-Item -ItemType Directory -Force "$Destination\final" | Out-Null
if (-not $ReleaseDirectory) { $ReleaseDirectory = Join-Path $Destination 'build\output' }
$release = [IO.Path]::GetFullPath($ReleaseDirectory)
foreach ($name in @('NtWarden.exe','WinSysServer.exe','WinSys.lib','KWinSys.sys','NtWarden.pdb','WinSysServer.pdb','WinSys.pdb','KWinSys.pdb')) {
    Copy-Item -LiteralPath (Join-Path $release $name) -Destination "$Destination\final\$name"
}
Copy-Item -LiteralPath "$release\res" -Destination "$Destination\final" -Recurse -Force
Copy-Item -LiteralPath "$repo\scripts\measure-gui.ps1" -Destination "$Destination\final"
Copy-Item -LiteralPath "$repo\BUILDING.md" -Destination "$Destination\final"
$scratch = Join-Path $repo '.superpowers\sdd\2026-11-03-fixes-and-vm-performance'
if (Test-Path -LiteralPath $scratch) {
    # Preserve the baseline and all task/review evidence, including later updates.
    New-Item -ItemType Directory -Force "$Destination\evidence-sdd" | Out-Null
    Get-ChildItem -LiteralPath $scratch -Force | Copy-Item -Destination "$Destination\evidence-sdd" -Recurse -Force
}
$commit = & git -C $repo rev-parse HEAD
if ($LASTEXITCODE) { throw 'Cannot capture source commit' }
$commit = $commit.Trim()
$status = @(& git -C $repo status --porcelain=v1 --untracked-files=all)
if ($LASTEXITCODE) { throw 'Cannot capture source status' }
& git -C $repo diff --binary "--output=$Destination\source-working-tree.patch" HEAD
if ($LASTEXITCODE) { throw 'Cannot capture source diff' }
$trackedFiles = @(& git -C $repo diff --name-only HEAD)
if ($LASTEXITCODE) { throw 'Cannot capture tracked source paths' }
$untrackedFiles = @(& git -C $repo ls-files --others --exclude-standard)
if ($LASTEXITCODE) { throw 'Cannot capture untracked source paths' }
$sourceFiles = @($trackedFiles + $untrackedFiles | Sort-Object -Unique | ForEach-Object {
    $path = Join-Path $repo $_
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        [ordered]@{ Path=$_; Sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
    }
})
foreach ($path in $untrackedFiles) {
    $target = Join-Path "$Destination\source-untracked" $path
    New-Item -ItemType Directory -Force (Split-Path $target -Parent) | Out-Null
    Copy-Item -LiteralPath (Join-Path $repo $path) -Destination $target -Force
}
$files = @(Get-ChildItem "$Destination\final" -Recurse -File | ForEach-Object {
    [ordered]@{ Path=[IO.Path]::GetRelativePath($Destination,$_.FullName); Bytes=$_.Length;
        Sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
})
[ordered]@{ CreatedUtc=[DateTime]::UtcNow.ToString('o'); SourceCommit=$commit; SourceDirty=($status.Count -gt 0);
    SourceStatus=$status; SourceFiles=$sourceFiles; Configuration='Release|x64'; Signing='Off'; Inf2Cat=$false;
    VcpkgBaseline='f7a181aa3697287f1397033aaf1568281cd38148';
    VcpkgInstalledX64=$env:NTWARDEN_VCPKG_X64; ReleaseDirectory=$release; Files=$files;
    Limits=@('Hosted PR CI unexecuted unless Actions evidence is supplied','No VM/GUI runtime measurement performed by packaging',
        'No driver loaded/installed or security/certificate changes','Dirty source status includes changes since SourceCommit; hashes identify exact artifacts')
} | ConvertTo-Json -Depth 6 | Set-Content "$Destination\manifest.json"
