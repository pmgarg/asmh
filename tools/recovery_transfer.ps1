# The Windows side of tools/recovery_transfer.py (CR-0087 clause 11): lets the owner's Mac, and no other address, reach the transfer
# in Ubuntu for as long as it runs, and takes that away again. In PowerShell "as administrator", in one line:
#   & ([scriptblock]::Create((wsl -d Ubuntu -u root cat /opt/asmh-zones/src/tools/recovery_transfer.ps1 | Out-String)))
# With -Later at its end when the Mac has the copy of the keys already and only the backup is new.
param([string]$Distro = 'Ubuntu', [int]$Port = 8022, [switch]$Later)
$ErrorActionPreference = 'Stop'
$rule = 'asmh-transfer'
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'

function Get-Policy([string]$Name) {
    if (Test-Path $policy) { (Get-ItemProperty -Path $policy).$Name } else { $null }
}
function Set-Policy([string]$Name, $Value) {
    if (-not (Test-Path $policy)) { New-Item -Path $policy -Force | Out-Null }
    if ($null -eq $Value) { Remove-ItemProperty -Path $policy -Name $Name -ErrorAction SilentlyContinue }
    else { Set-ItemProperty -Path $policy -Name $Name -Value $Value -Type DWord }
}
function Get-Remote {
    @(Get-NetTCPConnection -LocalPort 3389 -State Established -ErrorAction SilentlyContinue)
}
function Get-Way {
    @(netsh interface portproxy show v4tov4 | Select-String -Pattern "^\s*(\S+)\s+$Port\s" | ForEach-Object { $_.Matches[0].Groups[1].Value })
}
function Close-Way {
    foreach ($at in Get-Way) { netsh interface portproxy delete v4tov4 listenaddress=$at listenport=$Port | Out-Null }
    Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ((Get-Way).Count + @(Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue).Count) { Write-Host '== WINDOWS IS NOT CLOSED: send me this line' -ForegroundColor Red }
    else { Write-Host '== CLOSED in Windows: no rule, no way to Ubuntu' }
}

$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'STOP: open PowerShell with "Run as administrator"'
}

# Remote Desktop may share a folder of the Mac and the clipboard. The folder: never again. The clipboard: not while this runs.
$clip = Get-Policy 'fDisableClip'
$fresh = ($clip -ne 1) -or ((Get-Policy 'fDisableCdm') -ne 1)
Set-Policy 'fDisableCdm' 1
Set-Policy 'fDisableClip' 1
try {
    if ($fresh -and (Get-Remote).Count -gt 0) {
        Write-Host '== Remote Desktop closes now so that it shares no folder and no clipboard. Connect again: this window goes on by itself.'
        Start-Sleep -Seconds 6
        tsdiscon
        while ((Get-Remote).Count -gt 0) { Start-Sleep -Seconds 1 }
        while ((Get-Remote).Count -eq 0) { Start-Sleep -Seconds 1 }
        Start-Sleep -Seconds 5
    }
    $remote = Get-Remote | Select-Object -First 1
    if ($remote) { $mac = $remote.RemoteAddress; $windows = $remote.LocalAddress }
    else {
        $mac = Read-Host 'The address of the Mac (on the Mac: ipconfig getifaddr en0)'
        $windows = Read-Host 'The address of this computer in the same network (ipconfig)'
    }
    $mac = $mac -replace '^::ffff:', ''; $windows = $windows -replace '^::ffff:', ''
    foreach ($x in $mac, $windows) {
        if ($x -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw "STOP: $x is no address of the kind 192.168.1.20: send me this line" }
    }
    $ubuntu = (wsl -d $Distro -u root ip -4 -o addr show eth0 | Out-String) -replace '(?s)^.*?inet ([\d.]+)/.*$', '$1'
    if ($ubuntu -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or $ubuntu -eq $windows) { throw "STOP: Ubuntu's address is not a separate one ($ubuntu): send me this line" }
    try {
        Close-Way | Out-Null
        Start-Service iphlpsvc
        netsh interface portproxy add v4tov4 listenaddress=$windows listenport=$Port connectaddress=$ubuntu connectport=$Port | Out-Null
        New-NetFirewallRule -Name $rule -DisplayName 'ASMH transfer to the Mac' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $Port -LocalAddress $windows -RemoteAddress $mac | Out-Null
        Write-Host "== Open for $mac only, until this ends"
        $more = @(); if ($Later) { $more = @('--later') }
        wsl -d $Distro -u root --cd / /opt/asmh-zones/venv/bin/python -I -B /opt/asmh-zones/src/tools/recovery_transfer.py paid --show $windows --listen $ubuntu --port $Port @more
        if ($LASTEXITCODE -ne 0) { Write-Host '== It did not finish. Send me the lines above from STOP or REFUSED on.' -ForegroundColor Red }
        else { Write-Host '== ALL DONE' -ForegroundColor Green }
    }
    finally { Close-Way }
}
finally {
    Set-Policy 'fDisableClip' $clip
    if ($clip -ne 1) { Write-Host '== The clipboard is shared again from your next connection on. Never copy a passphrase while you are connected. Folders stay unshared.' }
}
