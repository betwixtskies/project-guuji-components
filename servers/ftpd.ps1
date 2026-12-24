# yemk ftpd.ps1 read-only FTP server (read/write only in root mode). needs common.ps1 in the same folder (again).
# env: F2K_USER F2K_PASS F2K_NOAUTH F2K_ROOT F2K_HONEYPOT F2K_PROTECT (extra paths to hide, | separated)
#      F2K_MAX_UPLOAD_MB (default 2048)  F2K_MIN_FREE_MB (default 512)
param([string]$Root = '.', [int]$Port = 2121, [string]$Bind = '127.0.0.1', [int]$PasvMin = 0, [int]$PasvMax = 0, [string]$PasvIp = '', [string]$Allow = '', [string]$Deny = '', [switch]$AllowPlain)
$ErrorActionPreference = 'Stop'
$commonText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'common.ps1'))
. ([scriptblock]::Create($commonText))
$env:F2K_BANFILE = (Get-F2kBanFile)

$user = $env:F2K_USER; $pass = $env:F2K_PASS; $noauth = ($env:F2K_NOAUTH -eq '1')
Remove-Item Env:F2K_PASS -ErrorAction SilentlyContinue
$sep = [IO.Path]::DirectorySeparatorChar
$Root = [IO.Path]::GetFullPath($Root).TrimEnd($sep) + $sep
$bad = [hashtable]::Synchronized(@{})
$rootMode = ($env:F2K_ROOT -eq '1')
$isLan = ($Bind -eq 'lan' -or $Bind -eq 'any' -or $Bind -eq '0.0.0.0')
$isLoopBind = (Test-F2kLoopBind $Bind)
$maxUpMb = 2048; if ($env:F2K_MAX_UPLOAD_MB -match '^[0-9]{1,6}$') { $maxUpMb = [int]$env:F2K_MAX_UPLOAD_MB }
$minFreeMb = 512; if ($env:F2K_MIN_FREE_MB -match '^[0-9]{1,6}$') { $minFreeMb = [int]$env:F2K_MIN_FREE_MB }

if (-not $noauth -and ([string]::IsNullOrEmpty($user) -or [string]::IsNullOrEmpty($pass))) { throw 'refusing to start: no user/password set' }
if (-not $noauth -and -not $isLoopBind -and $pass.Length -lt 12) { throw 'refusing to start: password must be at least 12 characters when not bound to loopback' }
if ($noauth -and $rootMode -and -not $isLoopBind) { throw 'refusing to start: anonymous write access is only allowed on a loopback bind' }
if (-not $isLoopBind -and -not $AllowPlain) { throw 'refusing to start: FTP is unencrypted. Use -AllowPlain only on a trusted LAN.' }
if ($rootMode -and (Test-F2kLoose $PSScriptRoot)) { [Console]::WriteLine('WARNING: the script folder is writable by other users (as in, user profiles/everyone). Fix its permissions.') }
$protect = @($PSScriptRoot, (Get-F2kBanFile))
if ($env:F2K_PROTECT) { $protect += @($env:F2K_PROTECT.Split('|')) }
$Deny = Get-F2kDeny $Root $Deny $protect $rootMode

if ($isLan) { $bindIp = [System.Net.IPAddress]::Any }
elseif ($Bind -eq '127.0.0.1' -or $Bind -eq 'localhost') { $bindIp = [System.Net.IPAddress]::Loopback }
else { $bindIp = [System.Net.IPAddress]::Parse($Bind) }
$listener = [System.Net.Sockets.TcpListener]::new($bindIp, $Port)
$listener.Start()
$authText = 'no password'
if (-not $noauth) { $authText = "user '$user'" }
$modeText = '(read-only)'
if ($rootMode) { $modeText = '(READ/WRITE, root)' }
[Console]::WriteLine("f2k FTP listening on $($listener.LocalEndpoint)  root=$Root  auth=$authText  $modeText")

$maxWorkers = 16
$maxQueue = 32
$maxPerIp = 6
$cfg = @{ Root = $Root; Deny = $Deny; user = $user; pass = $pass; noauth = $noauth; rootMode = $rootMode; isLan = $isLan; Bind = $Bind
          PasvMin = $PasvMin; PasvMax = $PasvMax; PasvIp = $PasvIp; maxUpMb = $maxUpMb; minFreeMb = $minFreeMb; bad = $bad; sep = $sep; commonText = $commonText
          stat = [hashtable]::Synchronized(@{ pre = 0 }) }
		  
$worker = {
  param($client, $cep, $cfg)
  $ErrorActionPreference = 'Stop'
  if (-not $script:ready) { . ([scriptblock]::Create($cfg.commonText)); $script:ready = $true }
  $Root = $cfg.Root; $Deny = $cfg.Deny; $user = $cfg.user; $pass = $cfg.pass; $noauth = $cfg.noauth
  $rootMode = $cfg.rootMode; $Bind = $cfg.Bind; $PasvMin = $cfg.PasvMin; $PasvMax = $cfg.PasvMax; $PasvIp = $cfg.PasvIp
  $maxUpMb = $cfg.maxUpMb; $minFreeMb = $cfg.minFreeMb; $bad = $cfg.bad; $sep = $cfg.sep
  $crlf = [string][char]13 + [string][char]10
  $enc = New-Object System.Text.UTF8Encoding($false)
  $script:pasv = $null
  $script:rnfr = $null
  $script:isLan = $cfg.isLan
  $cl = $client
  $stat = $cfg.stat
  $script:counted = $false
  [System.Threading.Monitor]::Enter($stat.SyncRoot)
  try { if ($stat.pre -ge 4) { $full = $true } else { $stat.pre = $stat.pre + 1; $full = $false } } finally { [System.Threading.Monitor]::Exit($stat.SyncRoot) }
  if ($full) { try { $cl.Close() } catch {}; return }
  $script:counted = $true
  function Free-Pre { if ($script:counted) { $script:counted = $false; [System.Threading.Monitor]::Enter($stat.SyncRoot); try { $stat.pre = $stat.pre - 1 } finally { [System.Threading.Monitor]::Exit($stat.SyncRoot) } } }
  $ep = $cep
  $script:isLocal = [System.Net.IPAddress]::IsLoopback($ep.Address)
  $ipq = $ep.Address.ToString()

  function Get-LanIp {
    try {
      $s = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork,[System.Net.Sockets.SocketType]::Dgram,[System.Net.Sockets.ProtocolType]::Udp)
      $s.Connect('8.8.8.8', 80); $ip = $s.LocalEndPoint.Address.ToString(); $s.Close()
      if ($ip -and $ip -ne '0.0.0.0') { return $ip }
    } catch {}
    try {
      $ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -ne '127.0.0.1' } | Select-Object -First 1).IPAddress
      if ($ip) { return $ip }
    } catch {}
    return '127.0.0.1'
  }
  function New-PasvListener($ip) {
    if ($PasvMin -gt 0 -and $PasvMax -ge $PasvMin) {
      foreach ($p in ($PasvMin..$PasvMax | Sort-Object { Get-Random })) {
        try { $l = [System.Net.Sockets.TcpListener]::new($ip, $p); $l.ExclusiveAddressUse = $true; $l.Start(); return $l } catch {}
      }
      throw 'no free passive port'
    }
    $l = [System.Net.Sockets.TcpListener]::new($ip, 0); $l.ExclusiveAddressUse = $true; $l.Start(); return $l
  }
  function Send($s, [string]$t) { $b = $enc.GetBytes($t + $crlf); $s.Write($b, 0, $b.Length) }
  function Read-FtpLine($r) {
    $sb = New-Object System.Text.StringBuilder
    $t = $null
    while ($true) {
      $c = $r.Read()
      if ($c -lt 0) { if ($sb.Length -eq 0) { return $null } else { return $sb.ToString() } }
      if ($null -eq $t) { $t = [Diagnostics.Stopwatch]::StartNew() } elseif ($t.Elapsed.TotalSeconds -gt 15) { throw 'line too slow' }
      if ($c -eq 10) { break }
      if ($c -ne 13) { [void]$sb.Append([char]$c) }
      if ($sb.Length -gt 4096) { throw 'line too long' }
    }
    return $sb.ToString()
  }
  function SendDenied($s) { if ($script:isLocal) { Send $s '550 Denied' } else { Send $s '550 No such file or directory' } }
  function VPath([string]$cur, [string]$arg) {
    if ($arg.StartsWith('/')) { $p = $arg } else { $p = $cur.TrimEnd('/') + '/' + $arg }
    $parts = New-Object System.Collections.ArrayList
    foreach ($s in $p.Split('/')) {
      if ($s -eq '' -or $s -eq '.') { continue }
      if ($s -eq '..') { if ($parts.Count -gt 0) { $parts.RemoveAt($parts.Count - 1) } }
      else { [void]$parts.Add($s) }
    }
    return '/' + ($parts -join '/')
  }
  function RealPath([string]$v) {
    if (Test-F2kBadPath $v) { throw 'denied' }
    $r = [IO.Path]::GetFullPath([IO.Path]::Combine($Root, $v.TrimStart('/').Replace('/', [string]$sep)))
    if (-not ($r + $sep).StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) { throw 'outside root' }
    if (Test-F2kLink $r $Root) { throw 'link' }
    if (Test-F2kHidden $r $Root) { throw 'hidden' }
    if (Test-F2kDenied $r $Deny) { throw 'denied' }
    return $r
  }
  # >= 40 KB per 10s window
  function CopyBounded($src, $dst, [long]$limit) {
    $buf = New-Object byte[] 65536
    $total = 0L; $wb = 0L; $win = [Diagnostics.Stopwatch]::StartNew()
    while (($n = $src.Read($buf, 0, $buf.Length)) -gt 0) {
      $dst.Write($buf, 0, $n)
      $total += $n; $wb += $n
      if ($limit -gt 0 -and $total -gt $limit) { throw 'too large' }
      if ($win.Elapsed.TotalSeconds -ge 10) { if ($wb -lt 40960) { throw 'too slow' }; $wb = 0L; $win.Restart() }
    }
  }
  function Audit([string]$what, [string]$arg) { [Console]::WriteLine((Get-Date -Format 'HH:mm:ss') + ' ' + $ipq + ' ' + $what + ' ' + (Get-F2kSafe $arg)) }
  function OpenData($ns) {
    if (-not $script:pasv) { Send $ns '425 Use PASV first'; return $null }
    Send $ns '150 Opening data connection'
    $want = $cl.Client.RemoteEndPoint.Address
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $dc = $null
    while ($sw.Elapsed.TotalSeconds -lt 15) {
      if ($script:pasv.Pending()) {
        $t = $script:pasv.AcceptTcpClient()
        $same = $false
        try { $same = $t.Client.RemoteEndPoint.Address.Equals($want) } catch {}
        if ($same) { $dc = $t; break }
        try { $t.Close() } catch {}
        continue
      }
      Start-Sleep -Milliseconds 40
    }
    try { $script:pasv.Stop() } catch {}
    $script:pasv = $null
    if (-not $dc) { Send $ns '425 Data connection timed out'; return $null }
    return $dc
  }
  function DoList($ns, [string]$cwd, [string]$arg, [bool]$names, [bool]$mlsd = $false) {
    $target = $cwd
    $a2 = ($arg -replace '^(?:-[A-Za-z0-9]+\s*)+', '').Trim()
    if ($a2) { $target = VPath $cwd $a2 }
    try { $r = RealPath $target } catch { SendDenied $ns; return }
    if (-not (Test-Path -LiteralPath $r -PathType Container)) { Send $ns '550 No such directory'; return }
    $dc = OpenData $ns
    if ($null -eq $dc) { return }
    $ds = $dc.GetStream(); $ds.WriteTimeout = 30000
    $ci = [Globalization.CultureInfo]::InvariantCulture
    $rows = foreach ($i in (Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
      if ((Test-F2kDenied $i.FullName $Deny) -or ([int]$i.Attributes -band 0x406) -or ($i.Name -match '[\x00-\x1F]')) { continue }
      $when = $i.LastWriteTime.ToString('MMM dd HH:mm', $ci)
      if ($mlsd) { $mt = $i.LastWriteTimeUtc.ToString('yyyyMMddHHmmss', $ci); if ($i.PSIsContainer) { 'type=dir;modify=' + $mt + '; ' + $i.Name } else { 'type=file;size=' + $i.Length + ';modify=' + $mt + '; ' + $i.Name } }
      elseif ($names) { $i.Name }
      elseif ($i.PSIsContainer) { 'drwxr-xr-x 1 ftp ftp 0 ' + $when + ' ' + $i.Name }
      else { '-rw-r--r-- 1 ftp ftp ' + $i.Length + ' ' + $when + ' ' + $i.Name }
    }
    $txt = ''
    if ($rows) { $txt = (@($rows) -join $crlf) + $crlf }
    $good = $true
    try { $b = $enc.GetBytes($txt); $ds.Write($b, 0, $b.Length) } catch { $good = $false } finally { try { $ds.Close() } catch {}; try { $dc.Close() } catch {} }
    if ($good) { Send $ns '226 Transfer complete' } else { Send $ns '426 Transfer aborted' }
  }
  function DoRetr($ns, [string]$cwd, [string]$arg) {
    try { $r = RealPath (VPath $cwd $arg) } catch { SendDenied $ns; return }
    if (-not (Test-Path -LiteralPath $r -PathType Leaf)) { Send $ns '550 No such file'; return }
    try { $fs = [IO.File]::OpenRead($r) } catch { Send $ns '550 Cannot open file'; return }
    try {
      $dc = OpenData $ns
      if ($null -eq $dc) { return }
      $ds = $dc.GetStream(); $ds.WriteTimeout = 30000
      $good = $true
      try { CopyBounded $fs $ds 0 } catch { $good = $false } finally { try { $ds.Close() } catch {}; try { $dc.Close() } catch {} }
      if ($good) { Send $ns '226 Transfer complete' } else { Send $ns '426 Transfer aborted' }
    } finally { $fs.Close() }
  }
  function DoStor($ns, [string]$cwd, [string]$arg, [bool]$append) {
    try { $r = RealPath (VPath $cwd $arg) } catch { SendDenied $ns; return }
    if (Test-F2kExecName $r) { Send $ns '550 That file type is not allowed'; return }
    if ($r.EndsWith('.f2k-part', [StringComparison]::OrdinalIgnoreCase)) { Send $ns '550 That name is not allowed'; return }
    if (Test-Path -LiteralPath $r -PathType Container) { Send $ns '550 That is a folder'; return }
    if (-not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($r)) -PathType Container)) { Send $ns '550 No such directory'; return }
    $room = [long]$maxUpMb * 1MB
    if ($append -and (Test-Path -LiteralPath $r -PathType Leaf)) { $room = $room - (Get-Item -LiteralPath $r).Length }
    if ($room -le 0) { Send $ns '552 File too large'; return }
    try {
      $free = ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($r))).AvailableFreeSpace - ([long]$minFreeMb * 1MB)
      if ($free -le 0) { Send $ns '452 Not enough disk space'; return }
      if ($free -lt $room) { $room = $free }
    } catch {}
    $dc = OpenData $ns
    if ($null -eq $dc) { return }
    $ds = $dc.GetStream(); $ds.ReadTimeout = 30000; $ds.WriteTimeout = 30000
    $dest = $r + '.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.f2k-part'; $fm = [IO.FileMode]::Create
    if ($append) { $dest = $r; $fm = [IO.FileMode]::Append }
    try { $fs = [IO.File]::Open($dest, $fm, [IO.FileAccess]::Write) } catch { $dc.Close(); Send $ns '550 Cannot write file'; return }
    $good = $true
    try { CopyBounded $ds $fs $room } catch { $good = $false } finally { $fs.Close(); $ds.Close(); $dc.Close() }
    if (-not $append) {
      if ($good) { try { Move-Item -LiteralPath $dest -Destination $r -Force } catch { $good = $false } }
      if (-not $good) { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue }
    }
    if ($good) { Audit 'STOR' $arg; Send $ns '226 Transfer complete' } else { Send $ns '426 Transfer aborted' }
  }

  try {
    $ns = $cl.GetStream()
    $ns.ReadTimeout = 30000; $ns.WriteTimeout = 30000
    $sr = New-Object IO.StreamReader($ns, $enc)
    $cwd = '/'; $authed = $noauth; $gotUser = ''; $done = $false; $fails = 0
    if ($authed) { Free-Pre }
    $script:rnfr = $null
    $sess = [Diagnostics.Stopwatch]::StartNew(); $lastAct = [Diagnostics.Stopwatch]::StartNew(); $preCmds = 0
    Send $ns '220 f2k FTP ready'
    while (-not $done) {
      $line = Read-FtpLine $sr
      if ($null -eq $line) { break }
      if (-not $authed) { $preCmds++; if ($preCmds -gt 12 -or $sess.Elapsed.TotalSeconds -gt 45) { try { Send $ns '421 Too slow' } catch {}; break } }
      if ($lastAct.Elapsed.TotalSeconds -gt 120) { try { Send $ns '421 Idle timeout' } catch {}; break } # reminds me of cars xd
      $sp = $line.IndexOf(' ')
      if ($sp -gt 0) { $cmd = $line.Substring(0, $sp).ToUpper(); $arg = $line.Substring($sp + 1) } else { $cmd = $line.ToUpper(); $arg = '' }
      if ($cmd -ne 'NOOP') { $lastAct.Restart() }
      if ($cmd -eq 'XPWD') { $cmd = 'PWD' }
      if ($cmd -ne 'RNTO' -and $cmd -ne 'RNFR') { $script:rnfr = $null }
      if (-not $authed -and @('USER', 'PASS', 'QUIT', 'FEAT', 'SYST', 'OPTS') -notcontains $cmd) { Send $ns '530 Please login with USER and PASS'; continue }
      switch ($cmd) {
        'USER' { $gotUser = $arg; if ($noauth) { Send $ns '230 Logged in' } else { Send $ns '331 Password required' } }
		'PASS' {
		  if (-not $noauth -and -not (Use-F2kTry $bad $ipq)) { Send $ns '530 Too many tries'; $done = $true }
		  else {
			$okUser = Test-F2kSame $gotUser $user
			$okPass = Test-F2kSame $arg $pass
			if ($noauth -or ($okUser -and $okPass)) { $bad.Remove($ipq); $authed = $true; Free-Pre; $ns.ReadTimeout = 60000; Send $ns '230 Logged in' }
			else {
			  Start-Sleep -Milliseconds 500
			  Send $ns '530 Login incorrect'
			  [Console]::WriteLine('rejected: bad login from ' + $ipq)
			  $fails++
			  if ($env:F2K_HONEYPOT -eq '1' -and -not $script:isLocal -and $gotUser -ne $user -and $gotUser -match '(?i)^(root|admin|administrator|test|oracle|ubuntu|pi|guest|ftp|anonymous)$') { Add-F2kBan $ipq 'ftp decoy user'; $done = $true }
			  if ($fails -ge 3) { $done = $true }
			}
		  }
		}
        'SYST' { Send $ns '215 UNIX Type: L8' }
        'FEAT' { Send $ns ('211-Features:' + $crlf + ' SIZE' + $crlf + ' MLST type*;size*;modify*;' + $crlf + '211 End') }
        'OPTS' { Send $ns '200 OPTS command successful' }
        'NOOP' { Send $ns '200 OK' }
        'TYPE' { Send $ns '200 Type set to I' }
        'MODE' { Send $ns '200 Mode set to S' }
        'STRU' { Send $ns '200 Structure set to F' }
        'EPSV' { Send $ns '500 EPSV not supported, use PASV' }
        'MLSD' { DoList $ns $cwd $arg $false $true }
        'PWD'  { Send $ns ('257 "' + $cwd + '" is the current directory') }
        'CWD'  {
          try {
            $v = VPath $cwd $arg; $r = RealPath $v
            if (Test-Path -LiteralPath $r -PathType Container) { $cwd = $v; Send $ns '250 OK' } else { Send $ns '550 No such directory' }
          } catch { SendDenied $ns }
        }
        'CDUP' { $cwd = VPath $cwd '..'; Send $ns '250 OK' }
        'PASV' {
          if ($script:pasv) { try { $script:pasv.Stop() } catch {} }
          if ($script:isLan) { $pip = [System.Net.IPAddress]::Any; $rip = Get-LanIp }
          elseif ($Bind -eq '127.0.0.1' -or $Bind -eq 'localhost') { $pip = [System.Net.IPAddress]::Loopback; $rip = '127.0.0.1' }
          else { $pip = [System.Net.IPAddress]::Parse($Bind); $rip = $Bind }
          if ($PasvIp) { $rip = $PasvIp }
          try { $script:pasv = New-PasvListener $pip } catch { Send $ns '425 No passive port free'; continue }
          $pt = $script:pasv.LocalEndpoint.Port
          if ($rip -notmatch '^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$') { Send $ns '425 Cannot build passive address'; continue }
          $p = $rip.Split('.')
          Send $ns ('227 Entering Passive Mode (' + $p[0] + ',' + $p[1] + ',' + $p[2] + ',' + $p[3] + ',' + [int][Math]::Floor($pt / 256) + ',' + ($pt % 256) + ')')
        }
        'LIST' { DoList $ns $cwd $arg $false }
        'NLST' { DoList $ns $cwd $arg $true }
        'RETR' { DoRetr $ns $cwd $arg }
        'SIZE' {
          try { $r = RealPath (VPath $cwd $arg); if (Test-Path -LiteralPath $r -PathType Leaf) { Send $ns ('213 ' + (Get-Item -LiteralPath $r).Length) } else { Send $ns '550 No such file' } } catch { SendDenied $ns }
        }
        'QUIT' { Send $ns '221 Bye'; $done = $true }
        { @('STOR', 'APPE', 'DELE', 'MKD', 'XMKD', 'RMD', 'XRMD', 'RNFR', 'RNTO') -contains $_ } {
          if (-not $rootMode) { Send $ns '550 Read-only server' }
          else {
            try {
              if ($cmd -eq 'STOR' -or $cmd -eq 'APPE') { DoStor $ns $cwd $arg ($cmd -eq 'APPE') }
              elseif ($cmd -eq 'DELE') {
                $r = RealPath (VPath $cwd $arg)
                if (Test-Path -LiteralPath $r -PathType Leaf) { Remove-Item -LiteralPath $r -Force; Audit 'DELE' $arg; Send $ns '250 Deleted' } else { Send $ns '550 No such file' }
              }
              elseif ($cmd -eq 'MKD' -or $cmd -eq 'XMKD') {
                $v = VPath $cwd $arg; $r = RealPath $v
                [void][IO.Directory]::CreateDirectory($r); Audit 'MKD' $arg; Send $ns ('257 "' + $v + '" created')
              }
              elseif ($cmd -eq 'RMD' -or $cmd -eq 'XRMD') {
                $r = RealPath (VPath $cwd $arg)
                if (($r.TrimEnd($sep) + $sep) -eq $Root) { Send $ns '550 Cannot remove the shared folder' }
                elseif (Test-Path -LiteralPath $r -PathType Container) { [IO.Directory]::Delete($r, $false); Audit 'RMD' $arg; Send $ns '250 Removed' }
                else { Send $ns '550 No such directory' }
              }
              elseif ($cmd -eq 'RNFR') {
                $r = RealPath (VPath $cwd $arg)
                if (($r.TrimEnd($sep) + $sep) -eq $Root) { Send $ns '550 Cannot rename the shared folder' }
                elseif (Test-Path -LiteralPath $r) { $script:rnfr = $r; Send $ns '350 Ready for RNTO' } else { Send $ns '550 Not found' }
              }
              elseif ($cmd -eq 'RNTO') {
                if (-not $script:rnfr) { Send $ns '503 Send RNFR first' }
                else {
                  $r = RealPath (VPath $cwd $arg)
                  if (Test-F2kExecName $r) { Send $ns '550 That file type is not allowed' }
                  elseif ($r.EndsWith('.f2k-part', [StringComparison]::OrdinalIgnoreCase)) { Send $ns '550 That name is not allowed' }
                  elseif (Test-Path -LiteralPath $r) { Send $ns '550 Target already exists' }
                  else { Move-Item -LiteralPath $script:rnfr -Destination $r; Audit 'RNTO' $arg; Send $ns '250 Renamed' }
                  $script:rnfr = $null
                }
              }
            } catch { Send $ns '550 Denied or failed' }
          }
        }
        default { Send $ns '502 Not implemented' }
      }
    }
  } catch {
    [Console]::WriteLine('session ended: ' + (Get-F2kSafe $_.Exception.Message))
  } finally {
    try { $cl.Close() } catch {}
    Free-Pre
	if ($script:pasv) { try { $script:pasv.Stop() } catch {}; $script:pasv = $null }
  }
}
$workerText = $worker.ToString()

$pool = [runspacefactory]::CreateRunspacePool(1, $maxWorkers)
$pool.Open()
$jobs = New-Object System.Collections.ArrayList

try {
  while ($true) {
    foreach ($j in @($jobs)) {
      if ($j.H.IsCompleted) {
        try { [void]$j.P.EndInvoke($j.H) } catch {}
        try { $j.P.Dispose() } catch {}
        $jobs.Remove($j)
      }
    }
    if (-not $listener.Pending()) { Start-Sleep -Milliseconds 20; continue }
    try { $cl = $listener.AcceptTcpClient() } catch { Start-Sleep -Milliseconds 200; continue }
    try {
      $ep = $cl.Client.RemoteEndPoint
      if (-not $ep) { throw 'gone' }
      if (-not (Test-F2kAllowed $ep $Allow)) { throw 'not allowed' }
      $ipq = $ep.Address.ToString()
      $rec = Get-F2kBad $bad $ipq
      if ($rec -and $rec.n -ge 6) { throw 'locked out' }
      if ($jobs.Count -ge $maxQueue) { throw 'busy' }
      $same = 0; foreach ($j in $jobs) { if ($j.ip -eq $ipq) { $same++ } }
      if ($same -ge $maxPerIp) { throw 'too many from one address' }
    } catch { try { $cl.Close() } catch {}; continue }
    $ps = [powershell]::Create()
    $ps.RunspacePool = $pool
    [void]$ps.AddScript($workerText).AddArgument($cl).AddArgument($ep).AddArgument($cfg)
    [void]$jobs.Add(@{ P = $ps; H = $ps.BeginInvoke(); ip = $ipq })
  }
} finally {
  $listener.Stop()
  try { $pool.Close(); $pool.Dispose() } catch {}
}