# 仅限本人交互授权后运行。列目录使用 /L，不复制、移动或清理内容。
$ErrorActionPreference = "Stop"
$root = "D:\AIStudio\StorageGuardian"
$out = Join-Path $root ("volume-" + [DateTime]::Now.ToString("yyyyMMdd-HHmmss"))
New-Item -ItemType Directory -Path $out | Out-Null
$bin = Join-Path $env:SystemRoot "System32"
& "$bin\fsutil.exe" volume allocationreport C: | Out-File "$out\allocation.txt" -Encoding utf8
& "$bin\fsutil.exe" volume diskfree C: | Out-File "$out\free.txt" -Encoding utf8
& "$bin\fsutil.exe" fsinfo ntfsinfo C: | Out-File "$out\ntfs.txt" -Encoding utf8
& "$bin\fsutil.exe" usn queryjournal C: | Out-File "$out\journal.txt" -Encoding utf8
& "$bin\vssadmin.exe" list shadowstorage /for=C: | Out-File "$out\vss.txt" -Encoding utf8
foreach ($path in @('C:\Program Files\WindowsApps','C:\System Volume Information','C:\Windows\Temp','C:\Recovery','C:\ProgramData\Packages','C:\Windows\SystemTemp','C:\$Recycle.Bin')) {
    $name = Split-Path $path -Leaf
    & "$bin\robocopy.exe" $path $out /L /B /E /XJ /SL /R:0 /W:0 /BYTES /NFL /NDL /NJH /NP | Out-File "$out\$name.txt" -Encoding utf8
}
"finished" | Out-File "$out\done.txt" -Encoding utf8
