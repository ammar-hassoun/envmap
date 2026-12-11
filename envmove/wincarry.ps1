# EnvMap Move: this Windows was moved powered off to another hypervisor.
# There Windows sees each network card as a new one, and the static settings
# of the cards it had stay with cards that are no longer there (10 December
# 2026: Windows Server 2025 from ESXi to Proxmox came up on 169.254.x.x).
# At this start, before anyone signs in, the settings are put on the card
# with the same address (EnvMap keeps every card's address), the card that
# is gone is removed so its name is free, and this card takes that name.
# Then this script takes itself away. What it did is in
# C:\Windows\Temp\envmap-move-network.log.
# Written for Windows PowerShell 2.0 and later: netsh, WMI and the registry.
$ErrorActionPreference = 'Continue'
$log = Join-Path $env:windir 'Temp\envmap-move-network.log'
function Say($t) { Add-Content -Path $log -Value ((Get-Date).ToString('s') + ' ' + $t) }
function Norm($m) { return ([string]$m -replace '[^0-9A-Fa-f]', '').ToUpper() }

# the VM's cards, written by EnvMap: each card's address, the name the old
# host's firmware gives it (VMware: Ethernet0 for ethernet0) and Proxmox's
# slot for it (net0 to net5: 18 to 23), where known
$cards = @(
#CARDS#
)
$gp = Join-Path $env:windir 'System32\GroupPolicy'
$here = Join-Path $gp 'Machine\Scripts\Startup'
$netKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}'
$tcpKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces'
$nbtKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'

function Done {
    # this script's registration is taken back: the files as they were, with a
    # higher computer version, so Windows reads them again at its next start
    foreach ($f in @('scripts.ini', 'gpt.ini')) {
        $p = if ($f -eq 'gpt.ini') { Join-Path $gp $f } else { Join-Path $gp "Machine\Scripts\$f" }
        $before = "$p.envmap-before"
        if (Test-Path $before) {
            $t = [IO.File]::ReadAllText($before)
            if ($f -eq 'gpt.ini' -and $t -match '(?m)^Version=(\d+)') {
                $v = [int64]$matches[1]
                $comp = (($v % 65536) + 2) % 65536
                $t = $t -replace '(?m)^Version=\d+', ('Version=' + (($v - ($v % 65536)) + $comp))
                [IO.File]::WriteAllText($p, $t, [Text.Encoding]::ASCII)
            } else {
                Copy-Item $before $p -Force
            }
            Remove-Item $before -Force
        } else {
            Remove-Item $p -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-Item (Join-Path $here 'envmap-move-network.cmd') -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $here 'envmap-move-network.ps1') -Force -ErrorAction SilentlyContinue
    Say 'done: this script and its registration removed'
}

# VMware gives its e1000e and vmxnet3 cards a PCI serial number made of the
# card's address: its first three bytes, FF FF (or FF FE), its last three. It
# ends the device's ID, in one byte order or the other.
function AddressIn($inst, $mac) {
    $last = ([string]$inst).Split('\')[-1].ToUpper()
    $m = Norm $mac
    if ($m.Length -ne 12) { return $false }
    $b = @(); for ($i = 0; $i -lt 12; $i += 2) { $b += $m.Substring($i, 2) }
    foreach ($mid in @('FFFF', 'FFFE')) {
        $fwd = $m.Substring(0, 6) + $mid + $m.Substring(6)
        $rev = $b[5] + $b[4] + $b[3] + $mid.Substring(2, 2) + $mid.Substring(0, 2) + $b[2] + $b[1] + $b[0]
        if ($last.Contains($fwd) -or $last.Contains($rev)) { return $true }
    }
    return $false
}

# a device ID that ends in its place on its bus (Proxmox's cards: &90 is device 18)
function SlotOf($inst) {
    $last = ([string]$inst).Split('\')[-1]
    if ($last -match '&([0-9A-Fa-f]{2})$') {
        $v = [Convert]::ToInt32($matches[1], 16)
        if (($v % 8) -eq 0) { return [int][math]::Floor($v / 8) }
    }
    return -1
}

$pnpReady = $false
function RemoveDevice($inst) {
    if (-not $inst) { return 'its device ID is not recorded' }
    if (@(Get-WmiObject Win32_NetworkAdapter | Where-Object { $_.PNPDeviceID -eq $inst }).Count) { return 'it is present' }
    $why = ''
    try {
        if (-not $script:pnpReady) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class EnvmapGoneDevice {
    [StructLayout(LayoutKind.Sequential)]
    public struct SP_DEVINFO_DATA { public int cbSize; public Guid ClassGuid; public int DevInst; public IntPtr Reserved; }
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern IntPtr SetupDiCreateDeviceInfoList(IntPtr classGuid, IntPtr parent);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool SetupDiOpenDeviceInfo(IntPtr set, string id, IntPtr parent, int flags, ref SP_DEVINFO_DATA data);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiCallClassInstaller(int function, IntPtr set, ref SP_DEVINFO_DATA data);
    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    public static int Remove(string id) {
        IntPtr set = SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
        if (set == new IntPtr(-1)) return Marshal.GetLastWin32Error();
        try {
            SP_DEVINFO_DATA d = new SP_DEVINFO_DATA();
            d.cbSize = Marshal.SizeOf(d);
            if (!SetupDiOpenDeviceInfo(set, id, IntPtr.Zero, 0, ref d)) return Marshal.GetLastWin32Error();
            if (!SetupDiCallClassInstaller(5, set, ref d)) return Marshal.GetLastWin32Error();   // DIF_REMOVE
            return 0;
        } finally { SetupDiDestroyDeviceInfoList(set); }
    }
}
'@
            $script:pnpReady = $true
        }
        $r = [EnvmapGoneDevice]::Remove($inst)
        if ($r -eq 0) { return '' }
        $why = "SetupAPI error $r"
    } catch { $why = "$_" }
    $out = & pnputil.exe /remove-device "$inst" 2>&1
    if ($LASTEXITCODE -eq 0) { return '' }
    return "$why; pnputil: $out"
}

function Rename($a, $want) {
    $cur = $a.NetConnectionID
    if ($cur -eq $want) { return '' }
    $why = ''
    if (Get-Command Rename-NetAdapter -ErrorAction SilentlyContinue) {
        try { Rename-NetAdapter -Name $cur -NewName $want -ErrorAction Stop; return '' } catch { $why = "$_" }
    }
    $out = & netsh interface set interface "name=$cur" "newname=$want" 2>&1
    if ($LASTEXITCODE -eq 0) { return '' }
    return "$why $out"
}

Say 'started'
$present = @(Get-WmiObject Win32_NetworkAdapter | Where-Object { $_.GUID -and $_.MACAddress })
# Windows names a new card only once its driver is up: wait for the cards EnvMap named
for ($i = 0; $i -lt 60; $i++) {
    $missing = @($cards | Where-Object { $m = Norm $_.Mac; -not ($present | Where-Object { (Norm $_.MACAddress) -eq $m }) })
    if ($missing.Count -eq 0) { break }
    Start-Sleep -Seconds 2
    $present = @(Get-WmiObject Win32_NetworkAdapter | Where-Object { $_.GUID -and $_.MACAddress })
}
$here_guids = @{}
foreach ($a in $present) { $here_guids[$a.GUID.ToUpper()] = $a }

# the cards that are gone and had static IPv4 settings
$old = @()
foreach ($k in @(Get-ChildItem $netKey -ErrorAction SilentlyContinue)) {
    $g = $k.PSChildName.ToUpper()
    if ($g -notmatch '^\{[0-9A-F-]+\}$' -or $here_guids.ContainsKey($g)) { continue }
    $p = Get-ItemProperty (Join-Path $tcpKey $g) -ErrorAction SilentlyContinue
    if (-not $p -or $p.EnableDHCP -ne 0) { continue }
    $ips = @($p.IPAddress | Where-Object { $_ -and $_ -ne '0.0.0.0' })
    if ($ips.Count -eq 0) { continue }
    $c = Get-ItemProperty (Join-Path $k.PSPath 'Connection') -ErrorAction SilentlyContinue
    $old += New-Object PSObject -Property @{ Guid = $g; Name = [string]$c.Name; Inst = [string]$c.PnPInstanceId;
                                             P = $p; Ips = $ips; Card = $null; How = '' }
}
Say ('cards gone with static settings: ' + (($old | ForEach-Object { $_.Name + ' ' + ($_.Ips -join ',') + ' [' + $_.Inst + ']' }) -join '; '))

# which card each was, from the surest evidence to the least; never a guess
$free = New-Object System.Collections.ArrayList
foreach ($c in $cards) { [void]$free.Add($c) }
function Pair($o, $hits, $how) {
    if (@($hits).Count -ne 1) { return }
    $o.Card = @($hits)[0]; $o.How = $how; $free.Remove($o.Card)
}
foreach ($o in $old) { Pair $o @($free | Where-Object { AddressIn $o.Inst $_.Mac }) 'its address is in its device ID' }
foreach ($o in @($old | Where-Object { -not $_.Card })) {
    $s = SlotOf $o.Inst
    if ($s -lt 18 -or $s -gt 23) { continue }
    if (@($old | Where-Object { (SlotOf $_.Inst) -eq $s }).Count -ne 1) { continue }
    Pair $o @($free | Where-Object { $_.Slot -eq $s }) "it sat in Proxmox's slot $s"
}
foreach ($o in @($old | Where-Object { -not $_.Card })) {
    if (-not $o.Name) { continue }
    Pair $o @($free | Where-Object { $_.Name -and $_.Name -eq $o.Name }) "the old host named it $($o.Name)"
}
$left = @($old | Where-Object { -not $_.Card })
if ($left.Count -eq 1 -and $free.Count -eq 1) { Pair $left[0] @($free[0]) 'it was the only card left, and so was this one' }

foreach ($o in $old) {
    if (-not $o.Card) { Say "not carried: which card $($o.Name) ($($o.Ips -join ',')) was cannot be told; set it on the card yourself"; continue }
    $mac = $o.Card.Mac
    $a = $present | Where-Object { (Norm $_.MACAddress) -eq (Norm $mac) } | Select-Object -First 1
    if (-not $a) { Say "not carried: no card with address $mac here for $($o.Name)"; continue }
    $ng = $a.GUID.ToUpper()
    $np = Get-ItemProperty (Join-Path $tcpKey $ng) -ErrorAction SilentlyContinue
    if ($np -and $np.EnableDHCP -eq 0 -and @($np.IPAddress | Where-Object { $_ -and $_ -ne '0.0.0.0' }).Count) {
        Say "not carried: $($a.NetConnectionID) has static settings of its own"; continue
    }
    Say "$($o.Name) is the card $mac here: $($o.How)"
    $idx = $a.InterfaceIndex
    $mask = @($o.P.SubnetMask)
    $gws = @($o.P.DefaultGateway | Where-Object { $_ })
    $gwm = @($o.P.DefaultGatewayMetric)
    $first = @('interface', 'ipv4', 'set', 'address', "name=$idx", 'source=static', "address=$($o.Ips[0])", "mask=$($mask[0])")
    if ($gws.Count) { $first += @("gateway=$($gws[0])", "gwmetric=$(if ($gwm.Count -and $gwm[0]) { $gwm[0] } else { 0 })") }
    $out = & netsh @first 2>&1
    Say "netsh $($first -join ' '): $out"
    for ($i = 1; $i -lt $o.Ips.Count; $i++) {
        $out = & netsh interface ipv4 add address "name=$idx" "address=$($o.Ips[$i])" "mask=$($mask[$i])" 2>&1
        Say "add address $($o.Ips[$i]): $out"
    }
    for ($i = 1; $i -lt $gws.Count; $i++) {
        $out = & netsh interface ipv4 add address "name=$idx" "gateway=$($gws[$i])" "gwmetric=$(if ($gwm.Count -gt $i) { $gwm[$i] } else { 0 })" 2>&1
        Say "add gateway $($gws[$i]): $out"
    }
    $dns = @(([string]$o.P.NameServer) -split '[, ]+' | Where-Object { $_ })
    for ($i = 0; $i -lt $dns.Count; $i++) {
        if ($i -eq 0) { $out = & netsh interface ipv4 set dnsservers "name=$idx" source=static "address=$($dns[0])" register=primary validate=no 2>&1 }
        else { $out = & netsh interface ipv4 add dnsservers "name=$idx" "address=$($dns[$i])" "index=$($i + 1)" validate=no 2>&1 }
        Say "dns $($dns[$i]): $out"
    }
    # what netsh does not say: the DNS suffix and registration, the card's MTU, NetBIOS
    foreach ($v in @('Domain', 'RegistrationEnabled', 'RegisterAdapterName', 'MTU')) {
        $val = $o.P.$v
        if ($val -ne $null -and "$val" -ne '') {
            Set-ItemProperty (Join-Path $tcpKey $ng) -Name $v -Value $val -ErrorAction SilentlyContinue
        }
    }
    $nb = Get-ItemProperty (Join-Path $nbtKey "Tcpip_$($o.Guid)") -ErrorAction SilentlyContinue
    if ($nb -and $nb.NetbiosOptions -ne $null) {
        Set-ItemProperty (Join-Path $nbtKey "Tcpip_$ng") -Name NetbiosOptions -Value $nb.NetbiosOptions -ErrorAction SilentlyContinue
    }
    # the card that is gone lets go of the address ("already assigned to another adapter")
    Set-ItemProperty (Join-Path $tcpKey $o.Guid) -Name EnableDHCP -Value 1 -ErrorAction SilentlyContinue
    Set-ItemProperty (Join-Path $tcpKey $o.Guid) -Name IPAddress -Value ([string[]]@('0.0.0.0')) -Type MultiString -ErrorAction SilentlyContinue
    Say "carried: $($o.Name) $($o.Ips -join ',') onto the card $mac (interface $idx)"
    # and is removed, which is what frees its name for this card
    $why = RemoveDevice $o.Inst
    if ($why) { Say "the old card's device was not removed ($why): this card keeps the name $($a.NetConnectionID)"; continue }
    Say "the old card's device removed: $($o.Inst)"
    if ($o.Name) {
        $why = Rename $a $o.Name
        if ($why) { Say "this card keeps the name $($a.NetConnectionID): $why" } else { Say "this card is called $($o.Name) again" }
    }
}
Done
