# yemk api.ps1 local json API bridge to foobar2000. needs common.ps1 in the same folder. if you somehow don't idfk anymore. i don't want to write an integrity checker yet
# -AllowPlain: permit plain http on a non-loopback bind (the bearer token travels in cleartext!)
param([string]$Dir, [int]$Port = 8765, [string]$Bind = '127.0.0.1', [string]$TlsDir = '', [string]$Allow = '', [switch]$AllowPlain)
$ErrorActionPreference = 'Stop'
$commonText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'common.ps1'))
. ([scriptblock]::Create($commonText))
$env:F2K_BANFILE = (Get-F2kBanFile)

$token = $env:F2K_TOKEN
Remove-Item Env:F2K_TOKEN -ErrorAction SilentlyContinue
if ([string]::IsNullOrEmpty($token) -or $token.Length -lt 16) { throw 'refusing to start: token missing or shorter than 16 characters' }
$isLoopBind = (Test-F2kLoopBind $Bind)
$rootMode = ($env:F2K_ROOT -eq '1')
if (-not $isLoopBind -and -not $rootMode) { throw 'refusing to start: permission denied.' }
if ($TlsDir -eq '' -and -not $isLoopBind) {
  if (-not $AllowPlain) { throw 'refusing to start: plain http on a non-loopback bind sends the token in cleartext. Use -TlsDir, or pass -AllowPlain if you accept that.' }
  [Console]::WriteLine('WARNING: plain http on a non-loopback bind. The token travels unencrypted.')
}
$bad = [hashtable]::Synchronized(@{})
$inDir = Join-Path $Dir 'in'
$outDir = Join-Path $Dir 'out'
$newIn = -not (Test-Path -LiteralPath $inDir)
$newOut = -not (Test-Path -LiteralPath $outDir)
New-Item -ItemType Directory -Force -Path $inDir | Out-Null
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
if ($newIn) { Set-F2kPrivateDir $inDir }
if ($newOut) { Set-F2kPrivateDir $outDir }
if ((Test-F2kLoose $inDir) -or (Test-F2kLoose $outDir)) { [Console]::WriteLine('WARNING: the IPC folder is writable by other users (Users/Everyone); anyone local could control foobar2000.') }
if (Test-F2kLoose $PSScriptRoot) { throw 'refusing to start: script folder is writable by other users. Fix permissions.' }
$readCmds = @('status','np','lyrics','playlists','search')
$writeCmds = @('play','pause','toggle','stop','next','prev','volume','seek')
$okPat = @{ v = '^[0-9]{1,3}$'; to = '^[0-9]{1,7}([.][0-9]{1,3})?$'; by = '^[+-]?[0-9]{1,6}([.][0-9]{1,3})?$'; n = '^[0-9]{1,4}$'; q = '' }

function Clear-Stale {
  foreach ($d in @($inDir, $outDir)) {
    foreach ($f in (Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue)) {
      if (((Get-Date) - $f.LastWriteTime).TotalSeconds -gt 60) { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue }
    }
  }
}
Clear-Stale
$reqN = 0

$cert = $null
if ($TlsDir -ne '') { $cert = Get-F2kCert $TlsDir $Bind }
if ($Bind -eq 'lan' -or $Bind -eq 'any' -or $Bind -eq '0.0.0.0') { $bindIp = [System.Net.IPAddress]::Any }
elseif ($Bind -eq '127.0.0.1' -or $Bind -eq 'localhost') { $bindIp = [System.Net.IPAddress]::Loopback }
else { $bindIp = [System.Net.IPAddress]::Parse($Bind) }
$listener = [System.Net.Sockets.TcpListener]::new($bindIp, $Port)
$listener.Start()

$maxWorkers = 8
$maxQueue = 32
$maxPerIp = 4
$cfg = @{ token = $token; bad = $bad; cert = $cert; inDir = $inDir; outDir = $outDir; readCmds = $readCmds; writeCmds = $writeCmds; rootMode = $rootMode; okPat = $okPat; commonText = $commonText }

$worker = {
  param($client, $cep, $cfg)
  $ErrorActionPreference = 'Stop'
  if (-not $script:ready) { . ([scriptblock]::Create($cfg.commonText)); $script:ready = $true }
  $token = $cfg.token; $bad = $cfg.bad; $cert = $cfg.cert; $inDir = $cfg.inDir; $outDir = $cfg.outDir
  $readCmds = $cfg.readCmds; $writeCmds = $cfg.writeCmds; $okPat = $cfg.okPat
  $enc = New-Object System.Text.UTF8Encoding($false)
  $crlf = [string][char]13 + [string][char]10

  function Reply($st, [int]$code, [string]$body, [string]$extra) {
    $r = 'OK'
    if ($code -eq 400) { $r = 'Bad Request' } elseif ($code -eq 401) { $r = 'Unauthorized' } elseif ($code -eq 404) { $r = 'Not Found' } elseif ($code -eq 405) { $r = 'Method Not Allowed' } elseif ($code -eq 429) { $r = 'Too Many Requests' } elseif ($code -eq 500) { $r = 'Internal Server Error' } elseif ($code -eq 504) { $r = 'Gateway Timeout' }
    $b = $enc.GetBytes($body)
    $h = 'HTTP/1.1 ' + $code + ' ' + $r + $crlf + 'Content-Type: application/json; charset=utf-8' + $crlf + 'Content-Length: ' + $b.Length + $crlf + 'Cache-Control: no-store' + $crlf + 'X-Content-Type-Options: nosniff' + $crlf + 'Cross-Origin-Resource-Policy: same-origin' + $crlf + 'Connection: close' + $crlf
    if ($extra) { $h += $extra + $crlf }
    $h += $crlf
    $hb = $enc.GetBytes($h)
    $st.Write($hb, 0, $hb.Length)
    if ($b.Length -gt 0) { $st.Write($b, 0, $b.Length) }
  }

  $st = $null
  try {
    $st = $client.GetStream()
    $st.ReadTimeout = 5000
    $st.WriteTimeout = 5000
    if ($cert) { $st = New-F2kSsl $client $st $cert }
    $conn = [Diagnostics.Stopwatch]::StartNew()
    $sr = New-Object System.IO.StreamReader($st, $enc, $false, 4096, $true)
    $line = Read-F2kLine $sr $conn
    if (-not $line) { return }
    $parts = $line -split ' ', 3
    if ($parts.Length -lt 2) { Reply $st 400 '{"ok":false,"error":"bad request"}' ''; return }
    $method = $parts[0]; $target = $parts[1]
    $auth = ''; $hdrN = 0; $proxied = $false
    while ($true) {
      $hl = Read-F2kLine $sr $conn
      $hdrN++
      if ($hdrN -gt 50) { break }
      if (-not $hl) { break }
      $i = $hl.IndexOf(':')
	  if ($i -gt 0) { $hk = $hl.Substring(0, $i).Trim().ToLower(); if ($hk -eq 'cf-connecting-ip' -or $hk -eq 'cf-ray' -or $hk -eq 'x-forwarded-for') { $proxied = $true } }
      if ($i -gt 0 -and $hl.Substring(0, $i).Trim().ToLower() -eq 'authorization') { $auth = $hl.Substring($i + 1).Trim() }
    }
	if ($proxied -and -not $cfg.rootMode) { Reply $st 404 '{"ok":false,"error":"not found"}' ''; return }
    $who = $cep.Address.ToString()
    if ($auth -ne '') {
      if (-not (Use-F2kTry $bad $who)) { Reply $st 429 '{"ok":false,"error":"too many tries"}' ''; return }
    } else {
      $rec = Get-F2kBad $bad $who
      if ($rec -and $rec.n -ge 6) { Reply $st 429 '{"ok":false,"error":"too many tries"}' ''; return }
    }    
	if (-not (Test-F2kSame $auth ('Bearer ' + $token))) {
      if ($auth -ne '') {
        Start-Sleep -Milliseconds 800
      }
      Reply $st 401 '{"ok":false,"error":"missing or wrong token"}' 'WWW-Authenticate: Bearer'
      return
    }
    $bad.Remove($who)
    $q = ''; $path = $target
    $qi = $target.IndexOf('?')
    if ($qi -ge 0) { $path = $target.Substring(0, $qi); $q = $target.Substring($qi + 1) }
    if (-not $path.StartsWith('/v1/')) { Reply $st 404 '{"ok":false,"error":"use /v1/<command>"}' ''; return }
    $cmd = $path.Substring(4).Trim('/').ToLower()
    $isRead = $readCmds -contains $cmd
    $isWrite = $writeCmds -contains $cmd
    if (-not ($isRead -or $isWrite)) { Reply $st 404 '{"ok":false,"error":"unknown command"}' ''; return }
    if ($isWrite -and $method -ne 'POST') { Reply $st 405 '{"ok":false,"error":"use POST for this command"}' ''; return }
    if ($isRead -and $method -ne 'GET') { Reply $st 405 '{"ok":false,"error":"use GET for this command"}' ''; return }
    $pa = @{}; $bail = $false
    foreach ($kv in $q.Split('&')) {
      if ($kv -eq '') { continue }
      $e = $kv.IndexOf('=')
      if ($e -gt 0) {
        $k = [Uri]::UnescapeDataString($kv.Substring(0, $e).Replace('+', ' '))
        $v = [Uri]::UnescapeDataString($kv.Substring($e + 1).Replace('+', ' '))
        if ($v.Length -gt 200) { $v = $v.Substring(0, 200) }
        if ($okPat.ContainsKey($k)) {
          if ($k -eq 'q') { $v = $v -replace '[\x00-\x1F\x7F]', '' }
          elseif ($v -notmatch $okPat[$k]) { Reply $st 400 ('{"ok":false,"error":"bad value for ' + $k + '"}') ''; $bail = $true; break }
          if ($k -eq 'n' -and [int]$v -gt 100) { $v = '100' }
          $pa[$k] = $v
        }
      }
    }
    if ($bail) { return }
    $id = [guid]::NewGuid().ToString('N')
    $json = @{ cmd = $cmd; args = $pa } | ConvertTo-Json -Compress
    $tmp = Join-Path $inDir ($id + '.tmp')
    $inFile = Join-Path $inDir ($id + '.json')
    [IO.File]::WriteAllText($tmp, $json, $enc)
    Move-Item -Force $tmp $inFile
    $outFile = Join-Path $outDir ($id + '.json')
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $outFile) -and $sw.Elapsed.TotalSeconds -lt 5) { Start-Sleep -Milliseconds 40 }
    if (Test-Path -LiteralPath $outFile) {
      $body = $null
      for ($t = 0; $t -lt 5 -and $null -eq $body; $t++) {
        try { $body = [IO.File]::ReadAllText($outFile, $enc) } catch { Start-Sleep -Milliseconds 40 }
      }
      if ($null -ne $body) { Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue }
      if ($null -eq $body -or $body.Length -eq 0 -or $body.Length -gt 1048576) {
        Reply $st 500 '{"ok":false,"error":"bad answer from foobar2000"}' ''
      } else {
        $code = 200
        try { $o = $body | ConvertFrom-Json; if ($o -and $o.ok -eq $false) { $code = 400 } } catch {}
        Reply $st $code $body ''
      }
    } else {
      Remove-Item -LiteralPath $inFile -Force -ErrorAction SilentlyContinue
      Reply $st 504 '{"ok":false,"error":"foobar2000 did not answer"}' ''
    }
  } catch {
    try { if ($st -and ((-not $cert) -or ($st -is [System.Net.Security.SslStream]))) { Reply $st 500 '{"ok":false,"error":"server error"}' '' } } catch {}
  } finally {
    try { $client.Close() } catch {}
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
    try { $client = $listener.AcceptTcpClient() } catch { Start-Sleep -Milliseconds 200; continue }
    try {
      $cep = $client.Client.RemoteEndPoint
      if (-not $cep) { throw 'gone' }
      if (-not (Test-F2kAllowed $cep $Allow)) { throw 'not allowed' }
      if ($jobs.Count -ge $maxQueue) { throw 'busy' }
      $ipq = $cep.Address.ToString()
      $same = 0; foreach ($j in $jobs) { if ($j.ip -eq $ipq) { $same++ } }
      if ($same -ge $maxPerIp) { throw 'too many from one address' }
    } catch { try { $client.Close() } catch {}; continue }
    $reqN++
    if ($reqN % 50 -eq 0) { Clear-Stale }
    $ps = [powershell]::Create()
    $ps.RunspacePool = $pool
    [void]$ps.AddScript($workerText).AddArgument($client).AddArgument($cep).AddArgument($cfg)
    [void]$jobs.Add(@{ P = $ps; H = $ps.BeginInvoke(); ip = $ipq })
  }
} finally {
  $listener.Stop()
  try { $pool.Close(); $pool.Dispose() } catch {}
}