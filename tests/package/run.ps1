param([string]$ArtifactDirectory = "$PSScriptRoot\..\..\artifacts\package-regressions", [string]$BaselineRef)
$ErrorActionPreference='Stop'
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$fixture=Join-Path ([IO.Path]::GetFullPath($ArtifactDirectory)) ('package-fixture-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force "$fixture\scripts","$fixture\release\res","$fixture\hooks" | Out-Null
$realGit=(Get-Command git -CommandType Application | Select-Object -First 1).Source
function Run-Git { & $realGit -C $fixture -c "core.hooksPath=$fixture/hooks" @args; if($LASTEXITCODE) { throw "Fixture git failed: $args" } }
if($BaselineRef) {
 & $realGit -C $root show "${BaselineRef}:scripts/package-verification.ps1" | Set-Content "$fixture\scripts\package-verification.ps1"
 if($LASTEXITCODE) { throw 'Cannot read baseline package script' }
} else { Copy-Item "$root\scripts\package-verification.ps1" "$fixture\scripts\package-verification.ps1" }
'' | Set-Content "$fixture\scripts\measure-gui.ps1"
'fixture build documentation' | Set-Content "$fixture\BUILDING.md"
"release/
package*/
reconstruction/
hooks/" | Set-Content "$fixture\.gitignore"
foreach($name in @('staged.txt','unstaged.txt','combined.txt')) { 'base' | Set-Content "$fixture\$name" }
[IO.File]::WriteAllBytes("$fixture\binary.bin",[byte[]](0,1,2,3))
Run-Git init --quiet
Run-Git config core.autocrlf false
Run-Git add .
Run-Git -c user.name=Fixture -c user.email=fixture@example.invalid commit --quiet --no-gpg-sign -m baseline
'staged' | Set-Content "$fixture\staged.txt"
'indexed' | Set-Content "$fixture\combined.txt"
[IO.File]::WriteAllBytes("$fixture\binary.bin",[byte[]](0,2,4,255))
Run-Git add staged.txt combined.txt binary.bin
'unstaged' | Set-Content "$fixture\unstaged.txt"
'combined' | Set-Content "$fixture\combined.txt"
'untracked' | Set-Content "$fixture\untracked.txt"
foreach($name in @('NtWarden.exe','WinSysServer.exe','WinSys.lib','KWinSys.sys','NtWarden.pdb','WinSysServer.pdb','WinSys.pdb','KWinSys.pdb')) { "fixture $name" | Set-Content "$fixture\release\$name" }
'fixture resource' | Set-Content "$fixture\release\res\fixture.txt"
& "$fixture\scripts\package-verification.ps1" -Destination "$fixture\package" -ReleaseDirectory "$fixture\release"
Run-Git archive --format=zip "--output=$fixture/package/head.zip" HEAD
Expand-Archive "$fixture\package\head.zip" "$fixture\reconstruction"
& $realGit -C "$fixture\reconstruction" init --quiet
if($LASTEXITCODE) { throw 'Cannot initialize isolated reconstruction repository' }
$failures=0
& $realGit -C "$fixture\reconstruction" apply --binary "$fixture\package\source-working-tree.patch"
if($LASTEXITCODE) { ++$failures; Write-Output "FAIL captured patch cannot reconstruct HEAD" }
if(Test-Path "$fixture\package\source-untracked") { Get-ChildItem "$fixture\package\source-untracked" -Force | Copy-Item -Destination "$fixture\reconstruction" -Recurse }
$manifest=Get-Content -Raw "$fixture\package\manifest.json" | ConvertFrom-Json
foreach($name in @('staged.txt','unstaged.txt','combined.txt','binary.bin','untracked.txt')) {
 $expected=(Get-FileHash "$fixture\$name").Hash
 $actual=(Get-FileHash "$fixture\reconstruction\$name").Hash
 $record=@($manifest.SourceFiles | Where-Object Path -eq $name)
 if($expected -ne $actual -or $record.Count -ne 1 -or $record[0].Sha256 -ne $expected) { ++$failures; Write-Output "FAIL source reconstruction/hash $name" }
 else { Write-Output "PASS source reconstruction/hash $name" }
}
# Inject a failing Git boundary while executing the real package script. No Git
# process is redirected outside this temporary repository.
foreach($failurePoint in @('rev-parse','status','--binary','--name-only','ls-files')) {
 function git {
  if($args -contains $failurePoint) { $global:LASTEXITCODE=17; return }
  & $realGit @args
  $global:LASTEXITCODE=$LASTEXITCODE
 }
 $rejected=$false
 try { & "$fixture\scripts\package-verification.ps1" -Destination "$fixture\package-error-$($failurePoint.TrimStart('-'))" -ReleaseDirectory "$fixture\release" }
 catch { $rejected=$true }
 Remove-Item Function:\git
 if(!$rejected) { ++$failures; Write-Output "FAIL checked git exit $failurePoint" } else { Write-Output "PASS checked git exit $failurePoint" }
}
Write-Output "FIXTURE=$fixture"
Write-Output "FAILURES=$failures"
if($failures) { exit 1 }



exit 0
