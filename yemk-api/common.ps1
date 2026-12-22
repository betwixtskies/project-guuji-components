# yemk common.ps1 shared helpers for all yemk servers
# optional honeypot ban list. file lines: ip<TAB>expiry (UTC ticks). no file = nobody banned (hmmm vm implementation honeypots? but idk how to test without vm)
# env: F2K_BANFILE (path), F2K_BAN_MINUTES (default 1440), F2K_BAN_SAFE (comma list of IPs never banned)

function Get-F2kSafe([string]$s) {
  if ($null -eq $s) { return '' }
  if ($s.Length -gt 200) { $s = $s.Substring(0, 200) }
  return ($s -replace '[^\x20-\x7E]', '?')
}

function Test-F2kLoopBind([string]$Bind) {
  if ($Bind -eq 'localhost') { return $true }
  $t = $null
  if ([System.Net.IPAddress]::TryParse($Bind, [ref]$t)) { return [System.Net.IPAddress]::IsLoopback($t) }
  return $false
}

function Get-F2kTls {
  $p = [System.Security.Authentication.SslProtocols]::Tls12
  if ($PSVersionTable.PSVersion.Major -ge 7) {
    try { $p = $p -bor [System.Security.Authentication.SslProtocols]::Tls13 } catch {}
  }
  return $p
}

function New-F2kSsl($client, $st, $cert) {
  $ssl = New-Object System.Net.Security.SslStream($st, $false)
  $t = $ssl.AuthenticateAsServerAsync($cert, $false, (Get-F2kTls), $false)
  if (-not $t.Wait(5000)) { try { $client.Close() } catch {}; throw 'tls handshake too slow' }
  return $ssl
}

function Test-F2kBadPath([string]$p) {
  if ($p -match '[\x00-\x1F\\:]') { return $true }
  if ($p -match '~[0-9]') { return $true }
  if ($p -match '(?i)(^|/)(con|prn|aux|nul|conin\$|conout\$|com[0-9]|lpt[0-9])(\.[^/]*)?(/|$)') { return $true } # heheheheheh prn xdxd
  return $false
}

function Test-F2kExecName([string]$p) {
  $ext = [IO.Path]::GetExtension($p).ToLower()
  return (@('.ps1','.psm1','.psd1','.bat','.cmd','.vbs','.vbe','.js','.jse','.wsf','.wsh','.hta','.lnk','.url','.exe','.com','.dll','.msi','.scr','.pif','.reg','.cpl','.jar','.appref-ms') -contains $ext)
}

function Get-F2kDeny([string]$Root, [string]$Deny, [string[]]$Protect, [bool]$Write) {
  $sep = [IO.Path]::DirectorySeparatorChar
  $list = New-Object System.Collections.ArrayList
  if ($Deny -ne '') { foreach ($d in $Deny.Split('|')) { $d = $d.Trim(); if ($d -ne '') { [void]$list.Add($d) } } }
  foreach ($p in $Protect) {
    if (-not $p -or $p.Trim() -eq '') { continue }
    try { $f = [IO.Path]::GetFullPath($p.Trim()).TrimEnd($sep) } catch { continue }
    if (($f + $sep) -eq $Root) {
      if ($Write) { throw 'refusing to start: the shared folder is the yemk script folder (write mode)' }
      [Console]::WriteLine('warning: the shared folder is the yemk script folder, scripts are downloadable')
    }
    elseif (($f + $sep).StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) { [void]$list.Add($f) }
  }
  return ($list -join '|')
}

function Test-F2kLoose([string]$p) {
  try {
    $acl = Get-Acl -LiteralPath $p
    foreach ($r in $acl.Access) {
      if ($r.AccessControlType -ne 'Allow') { continue }
      try { $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { continue }
      if (@('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545') -contains $sid) {
        if ([int]$r.FileSystemRights -band (0x2 -bor 0x4 -bor 0x10000 -bor 0x40000 -bor 0x80000)) { return $true }
      }
    }
  } catch {}
  return $false
}

function Set-F2kPrivateDir([string]$p) {
  try {
    $acl = Get-Acl -LiteralPath $p
    $acl.SetAccessRuleProtection($true, $false)
    $ids = @([System.Security.Principal.WindowsIdentity]::GetCurrent().User, (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')))
    foreach ($id in $ids) {
      $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
      $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $p -AclObject $acl
  } catch {}
}
# a.b.c.d/nn
function Test-F2kCidr($ip, [string]$cidr) {
  $parts = $cidr.Split('/')
  if ($parts.Length -ne 2) { return $false }
  $net = $null
  if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$net)) { return $false }
  $bits = 0
  if (-not [int]::TryParse($parts[1], [ref]$bits) -or $bits -lt 0 -or $bits -gt 32) { return $false }
  $a = $ip.GetAddressBytes(); $b = $net.GetAddressBytes()
  if ($a.Length -ne 4 -or $b.Length -ne 4) { return $false }
  $full = [int][Math]::Floor($bits / 8); $rem = $bits % 8
  for ($i = 0; $i -lt $full; $i++) { if ($a[$i] -ne $b[$i]) { return $false } }
  if ($rem -gt 0) {
    $mask = (0xFF -shl (8 - $rem)) -band 0xFF
    if (($a[$full] -band $mask) -ne ($b[$full] -band $mask)) { return $false }
  }
  return $true
}
function Test-F2kAllowed($ep, [string]$Allow) {
  try {
    $ip = $ep.Address
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return $true }
    if (Test-F2kBanned $ip.ToString()) { return $false }
    $s = $ip.ToString()
    if ($Allow -ne '') {
      foreach ($a in $Allow.Split(',')) {
        $a = $a.Trim()
        if ($a -eq '') { continue }
        if ($a.Contains('/')) { if (Test-F2kCidr $ip $a) { return $true } }
        elseif ($a.EndsWith('.')) { if ($s.StartsWith($a)) { return $true } }
        elseif ($s -eq $a) { return $true }
      }
      return $false
    }
    $b = $ip.GetAddressBytes()
    if ($b.Length -ne 4) { return $false }
    if ($b[0] -eq 10) { return $true }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $true }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return $true }
    return $false
  } catch { return $false }
}
function Use-F2kTry($bad, [string]$who) {
  $m = $bad.SyncRoot
  [System.Threading.Monitor]::Enter($m)
  try {
    if ($bad.Count -gt 2000) { $bad.Clear() }
    $r = $bad[$who]
    if ($r -and ((Get-Date) - $r.t).TotalMinutes -gt 10) { $bad.Remove($who); $r = $null }
    $n = 0; if ($r) { $n = $r.n }
    if ($n -ge 6) { return $false }
    $bad[$who] = @{ n = $n + 1; t = Get-Date }
    return $true
  } finally { [System.Threading.Monitor]::Exit($m) }
}
function Get-F2kBanFile {
  if ($env:F2K_BANFILE) { return $env:F2K_BANFILE }
  return (Join-Path $PSScriptRoot 'honeypot-bans.txt')
}
function Enter-F2kBanLock {
  $m = New-Object System.Threading.Mutex($false, 'Global\f2k-shrine-banfile')
  $got = $false
  try { $got = $m.WaitOne(3000) } catch [System.Threading.AbandonedMutexException] { $got = $true }
  if (-not $got) { try { $m.Dispose() } catch {}; return $null }
  return $m
}
function Exit-F2kBanLock($m) {
  if (-not $m) { return }
  try { $m.ReleaseMutex() } catch {}
  try { $m.Dispose() } catch {}
}
function Test-F2kBanned([string]$ip) {
  try {
    $f = Get-F2kBanFile
    if (-not (Test-Path -LiteralPath $f)) { return $false }
    $now = [DateTime]::UtcNow.Ticks
    $lock = Enter-F2kBanLock
    try { $lines = [IO.File]::ReadAllLines($f) } finally { Exit-F2kBanLock $lock }
    foreach ($l in $lines) {
    $p = $l.Split("`t")
    $t = [long]0
    if ($p.Length -ge 2 -and $p[0] -eq $ip -and [long]::TryParse($p[1], [ref]$t) -and $t -gt $now) { return $true }
    }
  } catch {}
  return $false
}
function Add-F2kBan([string]$ip, [string]$why) {
  $lock = $null
  try {
    $a = $null
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$a)) { return }
    if ([System.Net.IPAddress]::IsLoopback($a)) { return }
    if ($env:F2K_BAN_SAFE -and (($env:F2K_BAN_SAFE.Split(',') | ForEach-Object { $_.Trim() }) -contains $ip)) { return }
    $min = 1440
    if ($env:F2K_BAN_MINUTES -and $env:F2K_BAN_MINUTES -match '^[0-9]{1,7}$') { $min = [int]$env:F2K_BAN_MINUTES }
    $f = Get-F2kBanFile
    $lock = Enter-F2kBanLock
    if (-not $lock) { return }
    $now = [DateTime]::UtcNow.Ticks
    $keep = New-Object System.Collections.ArrayList
    if (Test-Path -LiteralPath $f) {
      foreach ($l in [IO.File]::ReadAllLines($f)) {
        $p = $l.Split("`t")
        $t = [long]0
        if ($p.Length -ge 2 -and $p[0] -ne $ip -and [long]::TryParse($p[1], [ref]$t) -and $t -gt $now) { [void]$keep.Add($l) }
      }
    }
    [void]$keep.Add($ip + "`t" + ($now + [TimeSpan]::FromMinutes($min).Ticks))
    while ($keep.Count -gt 5000) { $keep.RemoveAt(0) }
    $tmp = $f + '.' + $PID + '.tmp'
    [IO.File]::WriteAllLines($tmp, [string[]]$keep)
    Move-Item -LiteralPath $tmp -Destination $f -Force
    [Console]::WriteLine((Get-Date -Format 'HH:mm:ss') + ' honeypot: banned ' + $ip + ' for ' + $min + ' min (' + (Get-F2kSafe $why) + ')')
  } catch {} finally { Exit-F2kBanLock $lock }
}

function Write-F2kLog([string]$line) {
  [Console]::WriteLine((Get-Date -Format 'HH:mm:ss') + ' ' + $line)
  $f = $env:F2K_LOGFILE
  if (-not $f) { return }
  $m = $null
  try {
    $m = New-Object System.Threading.Mutex($false, 'Global\f2k-shrine-logfile')
    $got = $false
    try { $got = $m.WaitOne(1000) } catch [System.Threading.AbandonedMutexException] { $got = $true }
    if (-not $got) { return }
    try {
      if ((Test-Path -LiteralPath $f) -and ((Get-Item -LiteralPath $f).Length -gt 5MB)) { Move-Item -LiteralPath $f -Destination ($f + '.1') -Force }
      [IO.File]::AppendAllText($f, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $line + [Environment]::NewLine)
    } finally { try { $m.ReleaseMutex() } catch {} }
  } catch {} finally { if ($m) { try { $m.Dispose() } catch {} } }
}

function Get-F2kNatKey([string]$n) {
  return [regex]::Replace($n.ToLower(), '[0-9]+', { param($m) $m.Value.PadLeft(12, '0') })
}

function Get-F2kEntries([string]$dir, [string]$Deny, [bool]$deep, [bool]$withDirs, [int]$max) {
  $out = New-Object System.Collections.ArrayList
  $stack = New-Object System.Collections.Stack
  $stack.Push(@($dir, 0))
  while ($stack.Count -gt 0 -and $out.Count -lt $max) {
    $e = $stack.Pop(); $d = $e[0]; $lvl = $e[1]
    $items = @(Get-ChildItem -LiteralPath $d -ErrorAction SilentlyContinue | Where-Object { -not (Test-F2kDenied $_.FullName $Deny) -and -not ([int]$_.Attributes -band 0x406) -and ($_.Name -notmatch '[\x00-\x1F]') } | Sort-Object { Get-F2kNatKey $_.Name })
    foreach ($i in $items) {
      if ($out.Count -ge $max) { break }
      if ($i.PSIsContainer) { if ($withDirs) { [void]$out.Add($i) } }
      else { [void]$out.Add($i) }
    }
    if ($deep -and $lvl -lt 8) {
      $dirs = @($items | Where-Object { $_.PSIsContainer })
      for ($k = $dirs.Count - 1; $k -ge 0; $k--) { $stack.Push(@($dirs[$k].FullName, ($lvl + 1))) }
    }
  }
  return $out
}

function Test-F2kSame([string]$a, [string]$b) {
  $h = [System.Security.Cryptography.SHA256]::Create()
  $x = $h.ComputeHash([Text.Encoding]::UTF8.GetBytes($a))
  $y = $h.ComputeHash([Text.Encoding]::UTF8.GetBytes($b))
  $d = 0
  for ($i = 0; $i -lt 32; $i++) { $d = $d -bor ($x[$i] -bxor $y[$i]) }
  return ($d -eq 0)
}

function Read-F2kLine($r, $sw) {
  $sb = New-Object System.Text.StringBuilder
  while ($sb.Length -lt 4096) {
    if ($sw -and $sw.Elapsed.TotalSeconds -gt 6) { throw 'too slow' }
    $c = $r.Read()
    if ($c -lt 0) { if ($sb.Length -eq 0) { return $null } else { break } }
    if ($c -eq 10) { break }
    if ($c -ne 13) { [void]$sb.Append([char]$c) }
  }
  if ($sb.Length -ge 4096) { throw 'line too long' }
  return $sb.ToString()
}

function Test-F2kLink([string]$p, [string]$Root) {
  $cur = $p
  while ($cur -and $cur.Length -gt $Root.Length) {
    if ((Test-Path -LiteralPath $cur) -and ([IO.File]::GetAttributes($cur) -band [IO.FileAttributes]::ReparsePoint)) { return $true }
    $cur = [IO.Path]::GetDirectoryName($cur)
  }
  return $false
}

function Test-F2kHidden([string]$p, [string]$Root) {
  $cur = $p
  while ($cur -and $cur.Length -gt $Root.Length) {
    if ((Test-Path -LiteralPath $cur) -and ([int][IO.File]::GetAttributes($cur) -band 0x406)) { return $true }
    $cur = [IO.Path]::GetDirectoryName($cur)
  }
  return $false
}

function Test-F2kDenied([string]$p, [string]$Deny) {
  if ($Deny -eq '') { return $false }
  $sep = [IO.Path]::DirectorySeparatorChar
  $full = [IO.Path]::GetFullPath($p).TrimEnd($sep)
  foreach ($d in $Deny.Split('|')) {
    $d = $d.Trim()
    if ($d -eq '') { continue }
    $dFull = [IO.Path]::GetFullPath($d).TrimEnd($sep)
    if ($full -eq $dFull -or $full.StartsWith($dFull + $sep, [StringComparison]::OrdinalIgnoreCase)) { return $true }
  }
  return $false
}
function Get-F2kBad($bad, [string]$who) {
  $m = $bad.SyncRoot
  [System.Threading.Monitor]::Enter($m)
  try {
    $rec = $bad[$who]
    if ($rec -and ((Get-Date) - $rec.t).TotalMinutes -gt 10) { $bad.Remove($who); $rec = $null }
    return $rec
  } finally { [System.Threading.Monitor]::Exit($m) }
}
function Add-F2kBad($bad, [string]$who) {
  if ($bad.Count -gt 2000) { $bad.Clear() }
  $n = 0; $r = $bad[$who]; if ($r) { $n = $r.n }
  $bad[$who] = @{ n = $n + 1; t = Get-Date }
}

function Get-F2kCert([string]$Dir, [string]$Bind) {
  New-Item -ItemType Directory -Force -Path $Dir | Out-Null
  $names = @('localhost')
  if ($env:COMPUTERNAME -and $env:COMPUTERNAME.Trim() -ne '') { $names += $env:COMPUTERNAME.Trim() }
  $ips = @('127.0.0.1')
  try {
    foreach ($a in [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName())) {
      if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $ips += $a.ToString() }
    }
  } catch {}
  $one = $null
  if ([System.Net.IPAddress]::TryParse($Bind, [ref]$one) -and $one.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $ips += $one.ToString() }
  $ips = @($ips | Select-Object -Unique)
  if ($env:F2K_TLS_NAMES) {
  foreach ($n in $env:F2K_TLS_NAMES.Split(',')) {
    $n = $n.Trim(); if ($n -eq '') { continue }
    if ($n -match '^[0-9.]+$') { $ips += $n } else { $names += $n }
    }
  }
  $names = @($names | Select-Object -Unique)
  $cert = $null
  foreach ($c in (Get-ChildItem 'Cert:\CurrentUser\My')) {
    if ($c.Subject -eq 'CN=f2k-shrine' -and $c.HasPrivateKey -and $c.NotAfter -gt (Get-Date).AddDays(30)) { $cert = $c; break }
  }
  if (-not $cert) {
    $san = 'DNS=' + ($names -join '&DNS=')
    foreach ($ip in $ips) { $san += '&IPAddress=' + $ip }
    $sanExt = '2.5.29.17={text}' + $san
    $ekuExt = '2.5.29.37={text}1.3.6.1.5.5.7.3.1'
    $cert = New-SelfSignedCertificate -Subject 'CN=f2k-shrine' -FriendlyName 'f2k-shrine TLS' -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -KeyUsage DigitalSignature,KeyEncipherment -NotAfter (Get-Date).AddYears(2) -TextExtension @($ekuExt, $sanExt)
    [Console]::WriteLine('Note: a new certificate was issued. Every client that pinned the old one must re-trust the new fingerprint below.')
  }
  $txt = ''
  foreach ($e in $cert.Extensions) { if ($e.Oid.Value -eq '2.5.29.17') { $txt = $e.Format($false) } }
  foreach ($ip in $ips) {
    if (-not ([regex]::IsMatch($txt, '(?<![0-9.])' + [regex]::Escape($ip) + '(?![0-9.])'))) { [Console]::WriteLine('note: certificate does not list ' + $ip + ' (type tls reset in the f2k terminal to re-issue)') }
  }
  $h = [System.Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData)
  $fp = ($h | ForEach-Object { $_.ToString('X2') }) -join ':'
  [void](Export-Certificate -Cert $cert -FilePath (Join-Path $Dir 'f2k-shrine.cer') -Force)
  [IO.File]::WriteAllText((Join-Path $Dir 'fingerprint.txt'), $fp)
  $tlsText = '1.2'
  if ((Get-F2kTls) -ne [System.Security.Authentication.SslProtocols]::Tls12) { $tlsText = '1.2/1.3' }
  [Console]::WriteLine('TLS ' + $tlsText + ' on. Certificate SHA-256: ' + $fp)
  return $cert
}
