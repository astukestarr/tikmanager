<#
  TikManager network collector - agent.
  Runs on a schedule (installed by install-collector.ps1). Sweeps the local network with ping + ARP + reverse-DNS, and
  (optionally) SNMP v2c for device names, ARP tables and VLANs, then reports to TikManager -> IPAM under the client this
  collector's key belongs to. Windows PowerShell 5.1+ - no modules required.
  Optional, when turned on for this collector in TikManager:
    - Microsoft DHCP: scopes, usage, gateways, reservations, leases, failover (needs the DhcpServer PowerShell module -
      run the collector on the DHCP server, or install RSAT DHCP tools and add this computer to the "DHCP Users" group).
    - Active Directory: domain, domain controllers, sites and their subnets, computer accounts (read with built-in .NET
      classes as this computer's account - no RSAT needed; the box must be joined to the domain). Users aren't read.
  Updates itself from TikManager when a newer agent is offered.

  SNMP self-test:  powershell -File agent.ps1 -SelfTest   (checks the BER encode/decode round-trips; no network)
#>
param([switch]$SelfTest)
$ErrorActionPreference = "Stop"
$Base = "C:\ProgramData\TikManagerCollector"
$AgentVersion = "1.3.0"

function Log($m) { try { Add-Content -Path (Join-Path $Base "collector.log") -Value ("{0}  {1}" -f (Get-Date -Format s), $m) } catch {} }

# ===== SNMP v2c over raw UDP (hand-rolled BER - no modules) ==========================================================
function Enc-Len([int]$n) {
  if ($n -lt 0x80) { return , [byte]$n }
  $b = @(); $x = $n
  while ($x -gt 0) { $b = , ([byte]($x -band 0xFF)) + $b; $x = [math]::Floor($x / 256) }
  return @([byte](0x80 -bor $b.Count)) + $b
}
function Enc-TLV([byte]$tag, [byte[]]$val) { return @([byte]$tag) + (Enc-Len $val.Count) + $val }
function Enc-Int([int]$v) {
  $b = @(); $x = $v
  if ($x -eq 0) { $b = @([byte]0) }
  else { while ($x -gt 0) { $b = , ([byte]($x -band 0xFF)) + $b; $x = [math]::Floor($x / 256) }; if ($b[0] -ge 0x80) { $b = @([byte]0) + $b } }
  return Enc-TLV 0x02 ([byte[]]$b)
}
function Enc-OID([string]$oid) {
  $p = @($oid.TrimStart('.').Split('.') | ForEach-Object { [int]$_ })
  $b = @([byte](40 * $p[0] + $p[1]))
  for ($i = 2; $i -lt $p.Count; $i++) {
    $v = $p[$i]
    if ($v -lt 0x80) { $b += [byte]$v }
    else {
      $s = @([byte]($v -band 0x7F)); $v = [math]::Floor($v / 128)
      while ($v -gt 0) { $s = @([byte](($v -band 0x7F) -bor 0x80)) + $s; $v = [math]::Floor($v / 128) }
      $b += $s
    }
  }
  return Enc-TLV 0x06 ([byte[]]$b)
}
function Enc-Str([string]$s) { return Enc-TLV 0x04 ([System.Text.Encoding]::ASCII.GetBytes($s)) }
function New-SnmpPdu([byte]$pduTag, [string]$community, [string]$oid, [int]$reqid) {
  $vb = Enc-TLV 0x30 ((Enc-OID $oid) + @([byte]0x05, [byte]0x00))   # OID + NULL
  $vblist = Enc-TLV 0x30 $vb
  $pdu = Enc-TLV $pduTag ((Enc-Int $reqid) + (Enc-Int 0) + (Enc-Int 0) + $vblist)
  return Enc-TLV 0x30 ((Enc-Int 1) + (Enc-Str $community) + $pdu)   # version 1 = SNMPv2c
}
function Read-TLV([byte[]]$b, [ref]$i) {
  $tag = $b[$i.Value]; $i.Value++
  $len = $b[$i.Value]; $i.Value++
  if ($len -band 0x80) { $n = $len -band 0x7F; $len = 0; for ($k = 0; $k -lt $n; $k++) { $len = ($len * 256) + $b[$i.Value]; $i.Value++ } }
  $r = [pscustomobject]@{ tag = $tag; start = $i.Value; len = $len }
  $i.Value += $len
  return $r
}
function Decode-OID([byte[]]$b, [int]$start, [int]$len) {
  $p = @(); $i = $start; $end = $start + $len
  $first = $b[$i]; $i++
  $p += [int]([math]::Floor($first / 40)); $p += [int]($first % 40)
  while ($i -lt $end) {
    $v = 0
    while ($true) { $v = ($v * 128) + ($b[$i] -band 0x7F); $more = $b[$i] -band 0x80; $i++; if (-not $more) { break } }
    $p += $v
  }
  return ($p -join '.')
}
function Snmp-Query([string]$ip, [string]$community, [byte]$pduTag, [string]$oid, [int]$timeoutMs = 900) {
  $req = New-SnmpPdu $pduTag $community $oid (Get-Random -Minimum 1 -Maximum 2147483000)
  $udp = New-Object System.Net.Sockets.UdpClient
  try {
    $udp.Client.ReceiveTimeout = $timeoutMs
    $udp.Connect($ip, 161)
    [void]$udp.Send([byte[]]$req, $req.Length)
    $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $resp = $udp.Receive([ref]$ep)
  } catch { return $null } finally { $udp.Close() }
  if (-not $resp) { return $null }
  try {
    $i = 0; $msg = Read-TLV $resp ([ref]$i); $i = $msg.start   # into the message SEQUENCE
    $ver = Read-TLV $resp ([ref]$i); $i = $ver.start + $ver.len
    $com = Read-TLV $resp ([ref]$i); $i = $com.start + $com.len
    $pdu = Read-TLV $resp ([ref]$i); $i = $pdu.start
    $rid = Read-TLV $resp ([ref]$i); $i = $rid.start + $rid.len
    $err = Read-TLV $resp ([ref]$i); $i = $err.start + $err.len
    $idx = Read-TLV $resp ([ref]$i); $i = $idx.start + $idx.len
    $vbl = Read-TLV $resp ([ref]$i); $i = $vbl.start
    $vb = Read-TLV $resp ([ref]$i); $j = $vb.start
    $oidT = Read-TLV $resp ([ref]$j)
    $valT = Read-TLV $resp ([ref]$j)
    return [pscustomobject]@{
      oid   = (Decode-OID $resp $oidT.start $oidT.len)
      tag   = $valT.tag
      bytes = if ($valT.len -gt 0) { $resp[$valT.start..($valT.start + $valT.len - 1)] } else { @() }
    }
  } catch { return $null }
}
function Snmp-GetString([string]$ip, [string]$community, [string]$oid) {
  $r = Snmp-Query $ip $community 0xA0 $oid
  if (-not $r -or $r.tag -in 0x80, 0x81, 0x82) { return $null }
  return ([System.Text.Encoding]::ASCII.GetString([byte[]]$r.bytes)).Trim()
}
function Snmp-Walk([string]$ip, [string]$community, [string]$base) {
  $out = @(); $cur = $base
  for ($n = 0; $n -lt 4000; $n++) {
    $r = Snmp-Query $ip $community 0xA1 $cur   # GetNextRequest
    if (-not $r -or $r.tag -in 0x80, 0x81, 0x82) { break }
    if (-not ($r.oid -eq $base -or $r.oid.StartsWith("$base."))) { break }
    $out += $r; $cur = $r.oid
  }
  return $out
}

if ($SelfTest) {
  # round-trip the encoder/decoder against a hand-built response (no network): sysName.0 = "sw-core"
  $name = "sw-core"
  $vb = Enc-TLV 0x30 ((Enc-OID "1.3.6.1.2.1.1.5.0") + (Enc-Str $name))
  $vbl = Enc-TLV 0x30 $vb
  $pdu = Enc-TLV 0xA2 ((Enc-Int 7) + (Enc-Int 0) + (Enc-Int 0) + $vbl)
  $msg = [byte[]](Enc-TLV 0x30 ((Enc-Int 1) + (Enc-Str "public") + $pdu))
  $i = 0; $m = Read-TLV $msg ([ref]$i); $i = $m.start
  $v = Read-TLV $msg ([ref]$i); $i = $v.start + $v.len
  $c = Read-TLV $msg ([ref]$i); $i = $c.start + $c.len
  $p = Read-TLV $msg ([ref]$i); $i = $p.start
  $r1 = Read-TLV $msg ([ref]$i); $i = $r1.start + $r1.len
  $e1 = Read-TLV $msg ([ref]$i); $i = $e1.start + $e1.len
  $x1 = Read-TLV $msg ([ref]$i); $i = $x1.start + $x1.len
  $l = Read-TLV $msg ([ref]$i); $i = $l.start
  $b1 = Read-TLV $msg ([ref]$i); $j = $b1.start
  $o = Read-TLV $msg ([ref]$j); $val = Read-TLV $msg ([ref]$j)
  $gotOid = Decode-OID $msg $o.start $o.len
  $gotName = [System.Text.Encoding]::ASCII.GetString($msg[$val.start..($val.start + $val.len - 1)])
  $ok = ($gotOid -eq "1.3.6.1.2.1.1.5.0") -and ($gotName -eq $name)
  Write-Host ("SNMP self-test: oid=$gotOid name=$gotName -> " + ($(if ($ok) { "PASS" } else { "FAIL" })))
  exit ($(if ($ok) { 0 } else { 1 }))
}
# ====================================================================================================================

try { $cfg = Get-Content (Join-Path $Base "config.json") -Raw | ConvertFrom-Json } catch { Log "no config.json: $_"; exit 1 }
$server  = ([string]$cfg.server).TrimEnd("/")
if ($server -notmatch '^https://' -and $server -notmatch '^http://(localhost|127\.0\.0\.1)(:|/|$)') {
  Log "refusing to report to $server - TikManager's address must start with https:// (the collector key would travel unencrypted)"; exit 1
}

# The enroll key is stored DPAPI-encrypted (LocalMachine scope) as `key_enc`. Decrypt it here (we run as SYSTEM, same
# scope the installer used). Installs made before this version wrote the key in the clear as `key`; when we find one we
# migrate it in place - lock the folder ACL and rewrite config.json with the encrypted key, dropping the clear copy -
# so old collectors become safe at rest the next time the agent runs, with no reinstall.
Add-Type -AssemblyName System.Security
$key = $null
if ($cfg.key_enc) {
  try { $key = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect(
                 [Convert]::FromBase64String($cfg.key_enc), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)) }
  catch { Log "couldn't decrypt key_enc (was config.json copied from another machine?): $_"; exit 1 }
} elseif ($cfg.key) {
  $key = [string]$cfg.key
  try {
    icacls $Base /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" 2>$null | Out-Null
    $enc = [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect(
             [Text.Encoding]::UTF8.GetBytes($key), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine))
    @{ server = $server; key_enc = $enc; enc = "dpapi-localmachine"; interval = $cfg.interval } |
      ConvertTo-Json | Set-Content -Path (Join-Path $Base "config.json") -Encoding UTF8
    Log "migrated config.json to an encrypted key and locked the folder ACL"
  } catch { Log "key migration failed (continuing with the current key): $_" }
} else {
  Log "no key in config.json"; exit 1
}
$headers = @{ Authorization = "Bearer $key"; "X-Agent-Version" = $AgentVersion }

# 1) scan ranges + SNMP settings from TikManager; empty ranges -> the box's own IPv4 subnets (nothing bigger than /22)
$ranges = @(); $snmpOn = $false; $communities = @(); $rc = $null
try {
  $rc = Invoke-RestMethod -Uri "$server/api/collector/config" -Headers $headers -TimeoutSec 30
  if ($rc.ranges) { $ranges = @($rc.ranges) }
  if ($rc.snmp -and $rc.snmp.enabled) { $snmpOn = $true; $communities = @($rc.snmp.communities) }
} catch { Log "config fetch failed: $_" }

# 1b) self-update: TikManager offers its agent version; fetch the newer agent.ps1 for the NEXT run (this run carries on
# with the code it started with). The new file must parse as PowerShell before it replaces this one.
function Update-Agent($latest) {
  try {
    if (-not $latest -or ([version]$latest -le [version]$AgentVersion)) { return }
    $new = Join-Path $Base "agent.ps1.new"
    Invoke-WebRequest -Uri "$server/collector/agent.ps1" -OutFile $new -UseBasicParsing -TimeoutSec 60
    $errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($new, [ref]$null, [ref]$errs)
    if ($errs -and $errs.Count) { Remove-Item $new -Force; Log "downloaded agent $latest doesn't parse - kept $AgentVersion"; return }
    if ((Get-Content $new -Raw) -notmatch ('\$AgentVersion = "' + [regex]::Escape($latest) + '"')) { Remove-Item $new -Force; Log "downloaded agent isn't version $latest - kept $AgentVersion"; return }
    Move-Item $new (Join-Path $Base "agent.ps1") -Force
    Log "agent updated $AgentVersion -> $latest (used from the next run)"
  } catch { Log "agent update failed: $_" }
}
if ($rc -and $rc.agent_version) { Update-Agent ([string]$rc.agent_version) }

# 1c) Microsoft DHCP (optional): every scope with its usage, gateway, reservations and leases, from each DHCP server
function Read-Dhcp($cfgDhcp) {
  $out = @{ servers = @(); errors = @() }
  if (-not (Get-Module -ListAvailable -Name DhcpServer)) {
    $out.errors += "The DhcpServer PowerShell module isn't on this computer - run the collector on the DHCP server, or install the RSAT DHCP tools."
    return $out
  }
  Import-Module DhcpServer -ErrorAction SilentlyContinue
  $names = @($cfgDhcp.servers | Where-Object { $_ })
  if ($names.Count -eq 0) {
    if (Get-Service -Name DHCPServer -ErrorAction SilentlyContinue) { $names = @($env:COMPUTERNAME) }
    else { try { $names = @(Get-DhcpServerInDC -ErrorAction Stop | ForEach-Object { $_.DnsName }) } catch { $out.errors += "No DHCP server here and none found in Active Directory: $_" } }
  }
  $budget = 50000   # leases reported in all (keeps the report a sensible size)
  foreach ($srv in ($names | Select-Object -First 10)) {
    $s = @{ name = [string]$srv; scopes = @(); failover = @(); error = $null }
    try {
      $stats = @{}; foreach ($st in (Get-DhcpServerv4ScopeStatistics -ComputerName $srv -ErrorAction Stop)) { $stats[[string]$st.ScopeId] = $st }
      foreach ($sc in (Get-DhcpServerv4Scope -ComputerName $srv -ErrorAction Stop | Select-Object -First 500)) {
        $id = [string]$sc.ScopeId; $st = $stats[$id]
        $gw = $null; try { $gw = @((Get-DhcpServerv4OptionValue -ComputerName $srv -ScopeId $id -OptionId 3 -ErrorAction Stop).Value)[0] } catch {}
        $res = @(); try { $res = @(Get-DhcpServerv4Reservation -ComputerName $srv -ScopeId $id -ErrorAction Stop | Select-Object -First 2000 | ForEach-Object {
          @{ ip = [string]$_.IPAddress; mac = ([string]$_.ClientId -replace '-', ':').ToUpper(); name = [string]$_.Name; description = [string]$_.Description } }) } catch {}
        $leases = @(); if ($budget -gt 0) { try { $leases = @(Get-DhcpServerv4Lease -ComputerName $srv -ScopeId $id -ErrorAction Stop | Select-Object -First ([math]::Min(5000, $budget)) | ForEach-Object {
          @{ ip = [string]$_.IPAddress; mac = ([string]$_.ClientId -replace '-', ':').ToUpper(); hostname = [string]$_.HostName; state = [string]$_.AddressState
             expires = if ($_.LeaseExpiryTime) { ([DateTimeOffset]$_.LeaseExpiryTime).ToUnixTimeSeconds() } else { $null } } }) } catch {}; $budget -= $leases.Count }
        $s.scopes += @{ scope_id = $id; mask = [string]$sc.SubnetMask; name = [string]$sc.Name; start = [string]$sc.StartRange; end = [string]$sc.EndRange
                        state = [string]$sc.State; lease_hours = [math]::Round($sc.LeaseDuration.TotalHours, 1); gateway = [string]$gw
                        in_use = if ($st) { [int]$st.InUse } else { $null }; free = if ($st) { [int]$st.Free } else { $null }
                        reserved = if ($st) { [int]$st.Reserved } else { $null }; reservations = $res; leases = $leases }
      }
      try { $s.failover = @(Get-DhcpServerv4Failover -ComputerName $srv -ErrorAction Stop | ForEach-Object {
        @{ name = [string]$_.Name; partner = [string]$_.PartnerServer; mode = [string]$_.Mode; state = [string]$_.State; scopes = @($_.ScopeId | ForEach-Object { [string]$_ }) } }) } catch {}
    } catch { $s.error = "$_" }
    $out.servers += $s
  }
  return $out
}

# 1d) Active Directory (optional): read as this computer's account with .NET (no RSAT). Computers, not users.
function Read-AD {
  $out = @{ errors = @() }
  try {
    if (-not (Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $out.errors += "This computer isn't joined to a domain."; return $out }
    $dom = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
    $out.domain = $dom.Name; $out.forest = $dom.Forest.Name
    $out.functional_level = [string]$dom.DomainMode
    $out.dcs = @($dom.DomainControllers | ForEach-Object { @{ name = $_.Name; ip = [string]$_.IPAddress; os = [string]$_.OSVersion; site = [string]$_.SiteName
                                                           roles = @($_.Roles | ForEach-Object { [string]$_ }) } })
    $out.sites = @($dom.Forest.Sites | ForEach-Object { @{ name = $_.Name; subnets = @($_.Subnets | ForEach-Object { @{ cidr = [string]$_.Name; location = [string]$_.Location } }) } })
    $ds = New-Object System.DirectoryServices.DirectorySearcher
    $ds.SearchRoot = New-Object System.DirectoryServices.DirectoryEntry("LDAP://" + $dom.Name)
    $ds.Filter = "(objectCategory=computer)"; $ds.PageSize = 1000; $ds.SizeLimit = 20000
    foreach ($p in "name", "dnshostname", "operatingsystem", "operatingsystemversion", "lastlogontimestamp", "whencreated", "useraccountcontrol", "description", "distinguishedname") { [void]$ds.PropertiesToLoad.Add($p) }
    $out.computers = @(foreach ($r in $ds.FindAll()) {
      $pp = $r.Properties; $v = { param($k) if ($pp[$k] -and $pp[$k].Count) { $pp[$k][0] } else { $null } }
      $ll = & $v "lastlogontimestamp"; $wc = & $v "whencreated"; $uac = & $v "useraccountcontrol"
      @{ name = [string](& $v "name"); dns = [string](& $v "dnshostname"); os = [string](& $v "operatingsystem"); os_version = [string](& $v "operatingsystemversion")
         last_logon = if ($ll) { [DateTimeOffset]::FromFileTime([int64]$ll).ToUnixTimeSeconds() } else { $null }
         created = if ($wc) { ([DateTimeOffset]$wc).ToUnixTimeSeconds() } else { $null }
         disabled = [bool]($uac -band 2); description = [string](& $v "description")
         ou = (([string](& $v "distinguishedname")) -replace '^CN=[^,]+,', '') }
    })
  } catch { $out.errors += "$_" }
  return $out
}
if (-not $ranges -or $ranges.Count -eq 0) {
  foreach ($a in (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    if ($a.IPAddress -like "169.254.*" -or $a.IPAddress -eq "127.0.0.1" -or $a.PrefixLength -lt 22) { continue }
    $net = ($a.IPAddress -split "\.")[0..2] -join "."; $ranges += "$net.0/24"
  }
  $ranges = @($ranges | Select-Object -Unique)
}
if ($ranges.Count -eq 0) { Log "no ranges to scan"; exit 0 }

function Expand-Cidr($cidr) {
  $p = $cidr -split "/"; if ($p.Count -ne 2) { return @() }
  $pfx = [int]$p[1]; if ($pfx -lt 22 -or $pfx -gt 32) { return @() }
  try { $ipObj = [System.Net.IPAddress]::Parse($p[0]) } catch { return @() }
  $b = $ipObj.GetAddressBytes(); [array]::Reverse($b)
  $start = [System.BitConverter]::ToUInt32($b, 0)
  $size = [uint32][math]::Pow(2, 32 - $pfx)
  $net = $start -band ([uint32]::MaxValue - ($size - 1))
  $out = New-Object System.Collections.Generic.List[string]
  for ($i = 1; $i -lt ($size - 1); $i++) {
    $cur = [uint32]($net + $i); $cb = [System.BitConverter]::GetBytes($cur); [array]::Reverse($cb)
    $out.Add(([System.Net.IPAddress]($cb)).ToString())
    if ($out.Count -ge 1024) { break }
  }
  return $out
}

# 2) async ping sweep
$alive = New-Object System.Collections.Generic.HashSet[string]
foreach ($cidr in $ranges) {
  $pending = @()
  foreach ($ip in (Expand-Cidr $cidr)) {
    $ping = New-Object System.Net.NetworkInformation.Ping
    $pending += [pscustomobject]@{ ip = $ip; task = $ping.SendPingAsync($ip, 800) }
  }
  foreach ($pr in $pending) { try { if ($pr.task.Result.Status -eq "Success") { [void]$alive.Add($pr.ip) } } catch {} }
}

# 3) ARP table -> IP to MAC (also catches hosts that don't answer ping)
$macOf = @{}
try {
  foreach ($line in (arp -a)) {
    if ($line -match "(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+dynamic") {
      $ip = $matches[1]; $macOf[$ip] = ($matches[2] -replace "-", ":").ToUpper(); [void]$alive.Add($ip)
    }
  }
} catch { Log "arp failed: $_" }

# 4) SNMP (optional): per live host, find a working community, then read sysName/sysDescr, VLANs, and the ARP table
$devices = @(); $vlans = @{}
if ($snmpOn -and $communities.Count -gt 0) {
  $probed = 0
  foreach ($ip in @($alive)) {
    if ($probed -ge 512) { break }
    $probed++
    $comm = $null; $sysName = $null
    foreach ($c in $communities) { $sysName = Snmp-GetString $ip $c "1.3.6.1.2.1.1.5.0"; if ($sysName) { $comm = $c; break } }
    if (-not $comm) { continue }   # not SNMP-reachable with our communities
    $descr = Snmp-GetString $ip $comm "1.3.6.1.2.1.1.1.0"
    $devices += [pscustomobject]@{ ip = $ip; name = $sysName; descr = $descr }
    # VLANs: dot1qVlanStaticName (vlan id = last OID subid, value = name)
    foreach ($r in (Snmp-Walk $ip $comm "1.3.6.1.2.1.17.7.1.4.3.1.1")) {
      $num = [int]($r.oid -split '\.')[-1]
      $nm = ([System.Text.Encoding]::ASCII.GetString([byte[]]$r.bytes)).Trim()
      if ($num -gt 1 -and -not $vlans.ContainsKey($num)) { $vlans[$num] = $nm }
    }
    # ARP: ipNetToMediaPhysAddress (OID tail = ifIndex + a.b.c.d, value = 6-byte MAC)
    foreach ($r in (Snmp-Walk $ip $comm "1.3.6.1.2.1.4.22.1.2")) {
      $t = $r.oid -split '\.'
      if ($t.Count -lt 4) { continue }
      $aip = ($t[($t.Count - 4)..($t.Count - 1)]) -join '.'
      if (([byte[]]$r.bytes).Count -eq 6) {
        $mac = (($r.bytes | ForEach-Object { "{0:X2}" -f $_ }) -join ':')
        if (-not $macOf.ContainsKey($aip)) { $macOf[$aip] = $mac }
        [void]$alive.Add($aip)
      }
    }
  }
}

# 5) reverse DNS (best-effort, capped)
$hosts = @(); $n = 0
foreach ($ip in $alive) {
  $name = $null
  if ($n -lt 512) { try { $name = (Resolve-DnsName -Name $ip -Type PTR -QuickTimeout -ErrorAction Stop)[0].NameHost } catch {} }
  $n++
  $hosts += [pscustomobject]@{ ip = $ip; mac = $macOf[$ip]; hostname = $name; up = $true }
}

# 6) report to TikManager
$vlanList = @($vlans.GetEnumerator() | ForEach-Object { [pscustomobject]@{ number = $_.Key; name = $_.Value } })
$payload = @{ agent_version = $AgentVersion; subnets = $ranges; hosts = $hosts; devices = $devices; vlans = $vlanList }
if ($rc -and $rc.dhcp -and $rc.dhcp.enabled) { try { $payload.dhcp = Read-Dhcp $rc.dhcp } catch { $payload.dhcp = @{ servers = @(); errors = @("$_") } } }
if ($rc -and $rc.ad -and $rc.ad.enabled) { try { $payload.ad = Read-AD } catch { $payload.ad = @{ errors = @("$_") } } }
$body = $payload | ConvertTo-Json -Depth 8 -Compress
try {
  $r = Invoke-RestMethod -Uri "$server/api/collector/report" -Method Post -Headers $headers -Body $body -ContentType "application/json" -TimeoutSec 120
  Log ("reported {0} hosts, {1} SNMP devices, {2} VLANs across {3} subnet(s) -> +{4} subnets, +{5} addresses" -f $hosts.Count, $devices.Count, $vlanList.Count, $ranges.Count, $r.subnets_added, $r.addresses_added)
  if ($payload.dhcp) { Log ("DHCP: {0} server(s), {1} scope(s){2}" -f $payload.dhcp.servers.Count, (@($payload.dhcp.servers | ForEach-Object { $_.scopes.Count }) | Measure-Object -Sum).Sum, $(if ($payload.dhcp.errors.Count) { " - " + ($payload.dhcp.errors -join "; ") } else { "" })) }
  if ($payload.ad) { Log ("AD: {0} computer(s){1}" -f @($payload.ad.computers).Count, $(if ($payload.ad.errors.Count) { " - " + ($payload.ad.errors -join "; ") } else { "" })) }
} catch { Log "report failed: $_" }
