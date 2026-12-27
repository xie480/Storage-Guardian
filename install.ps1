param(
    [string]$SkillRoot = (Join-Path $HOME '.agents\skills'),
    [switch]$CheckOnly
)
$ErrorActionPreference = 'Stop'
$cli = Join-Path $PSScriptRoot 'guardian.py'
& python -B -c 'import sys,struct;sys.exit(int(sys.version_info < (3,13) or struct.calcsize("P") != 8))'
if ($LASTEXITCODE) { throw 'Requires 64-bit Python 3.13+' }
& git --version
if ($LASTEXITCODE) { throw 'Requires Git for Windows' }
& python -B $cli --help | Out-Null
if ($LASTEXITCODE) { throw 'CLI import failed' }
$target = Join-Path $SkillRoot 'storage-guardian'
if ($CheckOnly) { Write-Output $target; return }
if (Test-Path -LiteralPath $target) { throw 'Destination already exists' }
New-Item -ItemType Directory -Path $target | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'skill\storage-guardian\SKILL.md') -Destination $target
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'skill\storage-guardian\references') -Destination $target -Recurse
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'config.example.json') -Destination $target
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'LICENSE') -Destination $target
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'NOTICE.md') -Destination $target
[IO.File]::WriteAllText((Join-Path $target 'cli.txt'),$cli)
Write-Output $target
