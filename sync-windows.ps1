# On the UAE computer: carries the signing files between Windows' Downloads and Ubuntu, so that TeamViewer's file transfer only sees Downloads.
$down = (New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path
$x = '\\wsl.localhost\Ubuntu-24.04\home\prateek\asmh-exchange'
if (-not (Test-Path $x)) { Write-Host "NOT READY: $x is not there"; return }
Write-Host "WINDOWS READY. Leave this window open. Files appear in $down"
$seen = @{}
while ($true) {
  Get-ChildItem -Include "free-sign-*.json", "e07-sign-*.json", "heldout-aggregate.json", "heldout-summary.json" -Path "$x\*" -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTimeUtc -gt (Get-Date).ToUniversalTime().AddHours(-6) } | ForEach-Object {                        # files of earlier runs stay where they are
    $mark = "$($_.Name) $($_.LastWriteTimeUtc.Ticks)"
    if (-not $seen[$mark]) {
      Copy-Item $_.FullName $down -Force; $seen[$mark] = $true
      Write-Host "$(Get-Date -Format HH:mm:ss) $($_.Name) is in Downloads: copy it to the Mac with TeamViewer"
    }
  }
  Get-ChildItem -Path "$down\*" -Include "free-answers-*.json", "e07-answers-*.json", "heldout-result.json" -ErrorAction SilentlyContinue | ForEach-Object {
    $n = $_.Name
    try {
      if ((Get-Content $_.FullName -Raw -ErrorAction Stop).TrimEnd().EndsWith('}')) {
        Move-Item $_.FullName (Join-Path $x $n) -Force -ErrorAction Stop
        Write-Host "$(Get-Date -Format HH:mm:ss) $n went to Ubuntu"
      }
    } catch { }
  }
  Start-Sleep -Seconds 2
}
