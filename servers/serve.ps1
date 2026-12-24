# yemk serve.ps1 read-only HTTP(S) file server for music (foobar2000). needs common.ps1 in the same folder (nontrivial).
# env: F2K_USER F2K_PASS F2K_NOAUTH F2K_ROOT F2K_HONEYPOT F2K_PROTECT (extra paths to hide, | separated)
# F2K_TRUST_CF=1  trust the CF-Connecting-IP header from a local cloudflared tunnel (off by default; -Tunnel turns it on)
# F2K_HOSTS       optional allowed Host names, comma separated, e.g. "*.trycloudflare.com,music.example.com"
# F2K_LOGFILE     optional log file (real client IPs, rotates at 5 MB)
# F2K_RANGE_MB    max bytes per range reply, 1-64 (default 4)
# F2K_DAILY_MB    optional per-IP daily download cap in MB (0 = off)
# -Tunnel: cloudflared mode. needs loopback bind + a password of 12+ chars, trusts CF-Connecting-IP so bans/lockouts hit the real visitor (also tricky)
# -AllowPlain: permit plain http on a non-loopback bind (credentials travel in cleartext but should be okay for local use, methinks)
# virtual urls in any folder: playlist.m3u8 (this folder), playlist-all.m3u8 (with subfolders), library.json (recursive list). also ?m3u ?m3u=r ?json (reminder)
param([string]$Root = '.', [int]$Port = 8080, [string]$Bind = '127.0.0.1', [string]$Allow = '', [string]$Deny = '', [string]$TlsDir = '', [switch]$AllowPlain, [switch]$Tunnel)
$ErrorActionPreference = 'Stop'
$commonText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'common.ps1'))
. ([scriptblock]::Create($commonText))
$env:F2K_BANFILE = (Get-F2kBanFile)

$user = $env:F2K_USER; $pass = $env:F2K_PASS; $noauth = ($env:F2K_NOAUTH -eq '1')
Remove-Item Env:F2K_PASS -ErrorAction SilentlyContinue
$bad = [hashtable]::Synchronized(@{})
$xfer = [hashtable]::Synchronized(@{})
$sep = [IO.Path]::DirectorySeparatorChar
$Root = [IO.Path]::GetFullPath($Root).TrimEnd($sep) + $sep
$isLoopBind = (Test-F2kLoopBind $Bind)
$cfTrusted = ($env:F2K_TRUST_CF -eq '1')
$rangeMb = 4; if ($env:F2K_RANGE_MB -match '^[0-9]{1,3}$') { $rangeMb = [Math]::Min(64, [Math]::Max(1, [int]$env:F2K_RANGE_MB)) }
$capBytes = 0L; if ($env:F2K_DAILY_MB -match '^[0-9]{1,7}$') { $capBytes = [long]$env:F2K_DAILY_MB * 1MB }
$hosts = @(); if ($env:F2K_HOSTS) { $hosts = @($env:F2K_HOSTS.Split(',') | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ -ne '' }) }
$mime = @{ '.html'='text/html; charset=utf-8'; '.htm'='text/html; charset=utf-8'; '.txt'='text/plain; charset=utf-8'; '.json'='application/json'; '.css'='text/css'; '.js'='application/javascript'; '.png'='image/png'; '.jpg'='image/jpeg'; '.jpeg'='image/jpeg'; '.gif'='image/gif'; '.mp3'='audio/mpeg'; '.flac'='audio/flac'; '.ogg'='audio/ogg'; '.m3u'='audio/x-mpegurl'; '.m3u8'='audio/x-mpegurl'; '.m4a'='audio/mp4'; '.mp4'='audio/mp4'; '.wav'='audio/wav'; '.opus'='audio/ogg'; '.aac'='audio/aac'; '.wma'='audio/x-ms-wma'; '.webp'='image/webp'; '.mka'='audio/x-matroska'; '.ape'='audio/x-ape'; '.wv'='audio/x-wavpack'; '.aif'='audio/aiff'; '.aiff'='audio/aiff'; '.cue'='text/plain; charset=utf-8'; '.lrc'='text/plain; charset=utf-8'; '.log'='text/plain; charset=utf-8' }

if (-not $noauth -and ([string]::IsNullOrEmpty($user) -or [string]::IsNullOrEmpty($pass))) { throw 'refusing to start: no user/password set' }
if (-not $noauth -and -not $isLoopBind -and $pass.Length -lt 12) { throw 'refusing to start: password must be at least 12 characters when not bound to loopback' }
if ($Tunnel) {
  if (-not $isLoopBind) { throw 'refusing to start: -Tunnel needs a loopback bind (cloudflared connects locally)' }
  if ($noauth) { throw 'refusing to start: -Tunnel needs a password (no F2K_NOAUTH on the internet)' }
  if ($pass.Length -lt 12) { throw 'refusing to start: -Tunnel needs a password of at least 12 characters (16+ is better for a public quick tunnel)' }
  $cfTrusted = $true
}
if ($TlsDir -eq '' -and -not $isLoopBind) {
  if (-not $AllowPlain) { throw 'refusing to start: plain http on a non-loopback bind sends credentials in cleartext. Use -TlsDir, or pass -AllowPlain if you accept that.' }
  [Console]::WriteLine('WARNING: plain http on a non-loopback bind. Passwords and files travel unencrypted.')
}
if (Test-F2kLoose $PSScriptRoot) { throw 'refusing to start: script folder is writable by other users. Fix permissions.' }
$protect = @($PSScriptRoot, (Get-F2kBanFile))
if ($env:F2K_LOGFILE) { $protect += $env:F2K_LOGFILE; $protect += ($env:F2K_LOGFILE + '.1') }
if ($env:F2K_PROTECT) { $protect += @($env:F2K_PROTECT.Split('|')) }
$Deny = Get-F2kDeny $Root $Deny $protect $false

$cert = $null
if ($TlsDir -ne '') { $cert = Get-F2kCert $TlsDir $Bind }
if ($Bind -eq 'lan' -or $Bind -eq 'any' -or $Bind -eq '0.0.0.0') { $bindIp = [System.Net.IPAddress]::Any }
elseif ($Bind -eq '127.0.0.1' -or $Bind -eq 'localhost') { $bindIp = [System.Net.IPAddress]::Loopback }
else { $bindIp = [System.Net.IPAddress]::Parse($Bind) }
$listener = [System.Net.Sockets.TcpListener]::new($bindIp, $Port)
$listener.Start()
$authText = 'no password'
if (-not $noauth) { $authText = "user '$user'" }
$tunText = ''; if ($Tunnel) { $tunText = '  tunnel=on (real IPs from CF-Connecting-IP)' }
[Console]::WriteLine("f2k HTTP listening on $($listener.LocalEndpoint)  root=$Root  auth=$authText$tunText")

$maxWorkers = 8
$maxQueue = 64
$maxPerIp = 30
$cfg = @{ Root = $Root; Deny = $Deny; user = $user; pass = $pass; noauth = $noauth; cert = $cert; cfTrusted = $cfTrusted; bad = $bad; mime = $mime; sep = $sep; commonText = $commonText
          rangeMb = $rangeMb; capBytes = $capBytes; xfer = $xfer; hosts = $hosts }

$worker = {
  param($client, $cep, $cfg)
  $ErrorActionPreference = 'Stop'
  if (-not $script:ready) { . ([scriptblock]::Create($cfg.commonText)); $script:ready = $true }
  $Root = $cfg.Root; $Deny = $cfg.Deny; $user = $cfg.user; $pass = $cfg.pass; $noauth = $cfg.noauth
  $cert = $cfg.cert; $cfTrusted = $cfg.cfTrusted; $bad = $cfg.bad; $mime = $cfg.mime; $sep = $cfg.sep
  $crlf = [string][char]13 + [string][char]10
  $enc = New-Object System.Text.UTF8Encoding($false)
  $inv = [Globalization.CultureInfo]::InvariantCulture
  $m3uExt = @('.mp3','.flac','.ogg','.m4a','.wav','.opus','.aac','.wma','.mka','.ape','.wv','.aif','.aiff') # risky for other file formats??? incompatibility issues??? idgaf as long as it works
  $webAudio = @('.mp3','.flac','.ogg','.m4a','.wav','.opus','.aac')
  function HEsc([string]$s) { return [System.Net.WebUtility]::HtmlEncode($s) }

  $script:hdrSent = $false; $script:method = ''; $script:isLocal = $false; $script:lastPath = ''
  $script:cache = 'no-store'; $script:code = 0; $script:logMsg = ''
  function ReplyHead($st, [int]$code, [string]$type, [long]$length, [string]$extra) {
    $script:code = $code
    $r = 'OK'
    if ($code -eq 401) { $r = 'Unauthorized' }
    elseif ($code -eq 403) { $r = 'Forbidden' } elseif ($code -eq 301) { $r = 'Moved Permanently' }
    elseif ($code -eq 304) { $r = 'Not Modified' }
    elseif ($code -eq 400) { $r = 'Bad Request' }
    elseif ($code -eq 404) { $r = 'Not Found' }
    elseif ($code -eq 405) { $r = 'Method Not Allowed' }
    elseif ($code -eq 206) { $r = 'Partial Content' }
    elseif ($code -eq 416) { $r = 'Range Not Satisfiable' }
    elseif ($code -eq 429) { $r = 'Too Many Requests' }
    elseif ($code -eq 500) { $r = 'Internal Server Error' }
    $h = 'HTTP/1.1 ' + $code + ' ' + $r + $crlf
    $h += 'Content-Type: ' + $type + $crlf
    $h += 'Content-Length: ' + $length + $crlf
    $h += 'Connection: close' + $crlf
    $h += 'X-Content-Type-Options: nosniff' + $crlf
    $h += 'Cache-Control: ' + $script:cache + $crlf
    $h += 'X-Frame-Options: DENY' + $crlf
    $h += 'Referrer-Policy: no-referrer' + $crlf
    $h += 'Cross-Origin-Resource-Policy: same-origin' + $crlf
    if ($type -like 'audio/*' -or $type -like 'image/*') { }
    elseif ($type -like 'text/html*') { $h += "Content-Security-Policy: default-src 'none'; media-src 'self'; img-src 'self'; style-src 'unsafe-inline'" + $crlf }
    else { $h += 'Content-Security-Policy: sandbox' + $crlf }
    $h += 'Accept-Ranges: bytes' + $crlf
    if ($extra) { $h += $extra + $crlf }
    $h += $crlf
    $hb = $enc.GetBytes($h)
    $script:hdrSent = $true
    $st.Write($hb, 0, $hb.Length)
  }
  function ReplyText($st, [int]$code, [string]$type, [string]$text, [string]$extra) {
    if ($code -eq 403 -and -not $script:isLocal) { Write-F2kLog ('hidden 403 shown as 404 for ' + (Get-F2kSafe $script:lastPath)); $code = 404; $text = 'Not found'; $type = 'text/plain' }
    $b = $enc.GetBytes($text)
    ReplyHead $st $code $type $b.Length $extra
    if ($b.Length -gt 0 -and $script:method -ne 'HEAD') { $st.Write($b, 0, $b.Length) }
  }
  function AddXfer([string]$who, [long]$n) {
    $x = $cfg.xfer
    [System.Threading.Monitor]::Enter($x.SyncRoot)
    try {
      if ($x.Count -gt 2000) { $x.Clear() }
      $d = (Get-Date).ToString('yyyyMMdd')
      $r = $x[$who]
      if (-not $r -or $r.d -ne $d) { $r = @{ d = $d; b = 0L } }
      $r.b = $r.b + $n
      $x[$who] = $r
    } finally { [System.Threading.Monitor]::Exit($x.SyncRoot) }
  }

  $st = $null
  try {
    $st = $client.GetStream()
    $conn = [Diagnostics.Stopwatch]::StartNew()
    $st.ReadTimeout = 2000
    $w = [Diagnostics.Stopwatch]::StartNew()
    while (-not $st.DataAvailable -and $w.ElapsedMilliseconds -lt 2500) { Start-Sleep -Milliseconds 20 }
    if (-not $st.DataAvailable) { return }
    $st.WriteTimeout = 10000
    if ($cert) { $st = New-F2kSsl $client $st $cert }
    $sr = New-Object System.IO.StreamReader($st, $enc, $false, 4096, $true)
    $requestLine = Read-F2kLine $sr $conn
    if (-not $requestLine) { return }
    $parts = $requestLine -split ' ', 3
    if ($parts.Length -lt 2) { ReplyText $st 400 'text/plain' 'Bad request' ''; return }
    $method = $parts[0]; $rawPath = $parts[1]; $script:lastPath = $rawPath; $script:method = $method
    $authHdr = ''; $cfIp = ''; $rangeHdr = ''; $hostHdr = ''; $inmHdr = ''; $ifrHdr = ''; $xfp = ''; $hdrN = 0
    while ($true) {
      $hl = Read-F2kLine $sr $conn
      $hdrN++
      if ($hdrN -gt 50) { break }
      if (-not $hl) { break }
      $i = $hl.IndexOf(':')
      if ($i -gt 0) {
        $k = $hl.Substring(0, $i).Trim().ToLower()
        if ($k -eq 'authorization') { $authHdr = $hl.Substring($i + 1).Trim() }
        if ($k -eq 'cf-connecting-ip') { $cfIp = $hl.Substring($i + 1).Trim() }
        if ($k -eq 'host') { $hostHdr = $hl.Substring($i + 1).Trim().ToLower() }
        if ($k -eq 'range') { $rangeHdr = $hl.Substring($i + 1).Trim() }
        if ($k -eq 'if-none-match') { $inmHdr = $hl.Substring($i + 1).Trim() }
        if ($k -eq 'if-range') { $ifrHdr = $hl.Substring($i + 1).Trim() }
        if ($k -eq 'x-forwarded-proto') { $xfp = $hl.Substring($i + 1).Trim().ToLower() }
      }
    }
    $script:isLocal = ([System.Net.IPAddress]::IsLoopback($cep.Address) -and $cfIp -eq '')
    if ($method -ne 'GET' -and $method -ne 'HEAD') {
      ReplyText $st 405 'text/plain' 'Method not allowed' ''
      return
    }
    $hostIsLocal = ($hostHdr -match '^(127[.]0[.]0[.]1|localhost|\[::1\])(:[0-9]+)?$')
    if ($noauth -and $env:F2K_ROOT -ne '1' -and -not $hostIsLocal) {
      Write-F2kLog ('rejected: host "' + (Get-F2kSafe $hostHdr) + '" from ' + $cep.Address.ToString())
      ReplyText $st 403 'text/plain' 'Forbidden' ''
      return
    }
    if ($cfg.hosts.Count -gt 0 -and -not $hostIsLocal) {
      $hn = ($hostHdr -replace ':[0-9]+$', ''); $okh = $false
      foreach ($h in $cfg.hosts) {
        if ($h.StartsWith('*.')) { if ($hn.EndsWith($h.Substring(1))) { $okh = $true } }
        elseif ($hn -eq $h) { $okh = $true }
      }
      if (-not $okh) {
        Write-F2kLog ('rejected: host "' + (Get-F2kSafe $hostHdr) + '" not in F2K_HOSTS from ' + $cep.Address.ToString())
        ReplyText $st 403 'text/plain' 'Forbidden' ''
        return
      }
    }
    $who = $cep.Address.ToString()
    $ipTry = $null
    if ($cfTrusted -and $cfIp -ne '' -and [System.Net.IPAddress]::IsLoopback($cep.Address) -and [System.Net.IPAddress]::TryParse($cfIp, [ref]$ipTry)) { $who = $ipTry.ToString() }
    if (Test-F2kBanned $who) { return }
    if ($env:F2K_HONEYPOT -eq '1') {
      if ($rawPath -match '(?i)/(\.env|\.git|\.aws|wp-login|wp-admin|phpmyadmin|xmlrpc|cgi-bin|boaform|actuator|id_rsa)') { Add-F2kBan $who 'decoy http path'; ReplyText $st 404 'text/plain' 'Not found' ''; return }
    }
    if ($authHdr -ne '' -and -not $noauth) {
      if (-not (Use-F2kTry $bad $who)) { ReplyText $st 429 'text/plain' 'Too many tries. Wait 10 minutes.' ''; return }
    } else {
      $rec = Get-F2kBad $bad $who
      if ($rec -and $rec.n -ge 6) { ReplyText $st 429 'text/plain' 'Too many tries. Wait 10 minutes.' ''; return }
    }
    if (-not $noauth) {
      $ok = $false
      if ($authHdr.StartsWith('Basic ')) {
        try {
          $d = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($authHdr.Substring(6)))
          $ok = Test-F2kSame $d ($user + ':' + $pass)
        } catch { $ok = $false }
      }
      if (-not $ok) {
        if ($authHdr -ne '') {
          Write-F2kLog ('rejected: bad login from ' + $who)
          Start-Sleep -Milliseconds 800
        }
        ReplyText $st 401 'text/plain' 'Authentication required' 'WWW-Authenticate: Basic realm="f2k"'
        return
      }
      $bad.Remove($who)
    }
    $relRaw = [Uri]::UnescapeDataString($rawPath.Split('?')[0]).TrimStart('/')
    if (Test-F2kBadPath $relRaw) { ReplyText $st 403 'text/plain' 'Forbidden' ''; return }
    $rel = $relRaw.Replace('/', [string]$sep)
    $full = [IO.Path]::GetFullPath([IO.Path]::Combine($Root, $rel))
    if (-not ($full + $sep).StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) {
      ReplyText $st 403 'text/plain' 'Forbidden' ''
      return
    }
    $wantM3u = $false; $wantJson = $false; $deep = $false
    $qs = ''; $qi = $rawPath.IndexOf('?'); if ($qi -ge 0) { $qs = $rawPath.Substring($qi + 1) }
    if (-not (Test-Path -LiteralPath $full)) {
      $leaf = [IO.Path]::GetFileName($full.TrimEnd($sep))
      if ($leaf -eq 'playlist.m3u8') { $wantM3u = $true }
      elseif ($leaf -eq 'playlist-all.m3u8') { $wantM3u = $true; $deep = $true }
      elseif ($leaf -eq 'library.json') { $wantJson = $true; $deep = $true }
      if ($wantM3u -or $wantJson) {
        $full = [IO.Path]::GetDirectoryName($full)
        if (-not $full -or -not ($full + $sep).StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) { ReplyText $st 403 'text/plain' 'Forbidden' ''; return }
      }
    }
    if ((Test-Path -LiteralPath $full) -and ((Test-F2kLink $full $Root) -or (Test-F2kHidden $full $Root))) { ReplyText $st 403 'text/plain' 'Forbidden' ''; return }
    if (Test-F2kDenied $full $Deny) { ReplyText $st 403 'text/plain' 'Forbidden' ''; return }
    $script:logMsg = $who + ' ' + $method + ' ' + (Get-F2kSafe $rawPath)
    if (Test-Path -LiteralPath $full -PathType Container) {
      if (-not ($wantM3u -or $wantJson)) {
        if ($qs -match '(^|&)m3u(=r)?(&|$)') { $wantM3u = $true; $deep = ($qs -match '(^|&)m3u=r(&|$)') }
        elseif ($qs -match '(^|&)json(=r)?(&|$)') { $wantJson = $true; $deep = ($qs -match '(^|&)json=r(&|$)') }
      }
      $dirRel = ($full.TrimEnd($sep) + $sep).Substring($Root.Length).TrimEnd($sep)
      if ($wantM3u -or $wantJson) {
        $baseLen = $full.TrimEnd($sep).Length + 1
        $urlBase = '/'
        if ($dirRel -ne '') { $urlBase = '/' + ((($dirRel.Split($sep) | Where-Object { $_ -ne '' }) | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/') + '/' }
        if ($wantM3u) {
          $scheme = 'http'; if ($cert -or $xfp -eq 'https') { $scheme = 'https' }
          $origin = ''; if ($hostHdr -match '^[a-z0-9.-]+(:[0-9]{1,5})?$') { $origin = $scheme + '://' + $hostHdr }
          $lines = New-Object System.Collections.ArrayList
          [void]$lines.Add('#EXTM3U')
          foreach ($f in @(Get-F2kEntries $full $Deny $deep $false 5000)) {
            if ($m3uExt -notcontains $f.Extension.ToLower()) { continue }
            $sub = $f.FullName.Substring($baseLen)
            $u = $origin + $urlBase + ((($sub.Split($sep)) | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/')
            [void]$lines.Add('#EXTINF:-1,' + [IO.Path]::GetFileNameWithoutExtension($f.Name))
            [void]$lines.Add($u)
          }
          ReplyText $st 200 'audio/x-mpegurl; charset=utf-8' (($lines -join $crlf) + $crlf) ''
        } else {
          $rows = foreach ($f in @(Get-F2kEntries $full $Deny $deep (-not $deep) 5000)) {
            $isDir = $f.PSIsContainer
            $sz = 0L; $tp = 'dir'; if (-not $isDir) { $sz = $f.Length; $tp = 'file' }
            [pscustomobject]@{ path = ($f.FullName.Substring($baseLen).Replace([string]$sep, '/')); type = $tp; size = $sz; modified = $f.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) }
          }
          ReplyText $st 200 'application/json; charset=utf-8' (ConvertTo-Json -InputObject @($rows) -Compress) ''
        }
        return
      }
      $idx = Join-Path $full 'index.html'
      if (Test-Path -LiteralPath $idx -PathType Leaf) {
        $full = $idx
        if ((Test-F2kLink $full $Root) -or (Test-F2kHidden $full $Root) -or (Test-F2kDenied $full $Deny)) { ReplyText $st 403 'text/plain' 'Forbidden' ''; return }
      }
      else {
        $cp = '/' + $rawPath.Split('?')[0].TrimStart([char[]]@(47,92)); if (-not $cp.EndsWith('/')) { ReplyText $st 301 'text/plain' 'Moved' ('Location: ' + $cp + '/'); return }; $base = $cp
        $items = @(Get-ChildItem -LiteralPath $full -ErrorAction SilentlyContinue | Where-Object { -not (Test-F2kDenied $_.FullName $Deny) -and -not ([int]$_.Attributes -band 0x406) -and ($_.Name -notmatch '[\x00-\x1F]') } | Sort-Object @{Expression={-not $_.PSIsContainer}}, @{Expression={Get-F2kNatKey $_.Name}})
        $html = '<html><head><meta charset="utf-8"><title>Index of ' + (HEsc $base) + '</title></head><body><h2>Index of ' + (HEsc $base) + '</h2>'
        $html += '<p><a href="playlist.m3u8">play this folder (m3u8)</a> | <a href="playlist-all.m3u8">play with all subfolders</a> | <a href="?json">json</a></p>'
        $cover = $items | Where-Object { -not $_.PSIsContainer -and $_.Name -match '(?i)^(cover|folder|front|album)\.(jpe?g|png|webp)$' } | Select-Object -First 1
        if ($cover) { $html += '<p><img src="' + (HEsc ([Uri]::EscapeDataString($cover.Name))) + '" alt="cover" style="max-width:240px;max-height:240px"></p>' }
        $html += '<ul>'
        if ($base -ne '/') { $html += '<li><a href="../">../</a></li>' }
        foreach ($i in $items) {
          $sfx = ''; if ($i.PSIsContainer) { $sfx = '/' }
          $link = [Uri]::EscapeDataString($i.Name) + $sfx
          $html += '<li><a href="' + (HEsc $link) + '">' + (HEsc ($i.Name + $sfx)) + '</a>'
          if (-not $i.PSIsContainer) {
            $iext = [IO.Path]::GetExtension($i.Name).ToLower()
            if ($webAudio -contains $iext) {
              $html += '<br><audio controls preload="none" src="' + (HEsc $link) + '"></audio>'
            }
          }
          $html += '</li>'
        }
        $html += '</ul></body></html>'
        ReplyText $st 200 'text/html; charset=utf-8' $html ''
        return
      }
    }
    elseif ($wantM3u -or $wantJson) { ReplyText $st 404 'text/plain' 'Not found' ''; return }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
      ReplyText $st 404 'text/plain' 'Not found' ''
      return
    }
    $ext = [IO.Path]::GetExtension($full).ToLower()
    $type = 'application/octet-stream'
    if ($mime.ContainsKey($ext)) { $type = $mime[$ext] }
    $fi = New-Object IO.FileInfo $full
    $etag = '"' + $fi.Length.ToString('x') + '-' + $fi.LastWriteTimeUtc.Ticks.ToString('x') + '"'
    $lastMod = $fi.LastWriteTimeUtc.ToString('r', $inv)
    $val = 'ETag: ' + $etag + $crlf + 'Last-Modified: ' + $lastMod
    $script:cache = 'private, max-age=3600'
    if ($inmHdr -ne '' -and ((@($inmHdr.Split(',') | ForEach-Object { ($_.Trim() -replace '^W/', '') })) -contains $etag)) {
      ReplyHead $st 304 $type 0 $val
      return
    }
    if ($ifrHdr -ne '' -and $ifrHdr -ne $etag -and $ifrHdr -ne $lastMod) { $rangeHdr = '' }
    if ($cfg.capBytes -gt 0) {
      $xr = $cfg.xfer[$who]
      if ($xr -and $xr.d -eq (Get-Date).ToString('yyyyMMdd') -and $xr.b -ge $cfg.capBytes) { ReplyText $st 429 'text/plain' 'Daily download limit reached. Try tomorrow.' ''; return }
    }
    $rangeCap = [long]$cfg.rangeMb * 1MB
    $sent = 0L
    $fs = [IO.File]::OpenRead($full)
    try {
      $len = $fs.Length; $start = 0L; $end = $len - 1; $code = 200; $extra = $val; $unsat = $false
      if ($rangeHdr -match '^bytes=([0-9]{0,15})-([0-9]{0,15})$' -and ($Matches[1] -ne '' -or $Matches[2] -ne '')) {
        $s1 = $Matches[1]; $e1 = $Matches[2]
        if ($s1 -eq '') {
          $suf = [long]$e1
          if ($suf -le 0 -or $len -eq 0) { $unsat = $true } else { $start = [Math]::Max(0, $len - $suf); $end = $len - 1 }
        } else {
          $start = [long]$s1
          if ($e1 -ne '') { $end = [long]$e1 }
          if ($start -ge $len) { $unsat = $true }
        }
        if (-not $unsat) {
          if ($start -le $end) {
            if ($end -ge $len) { $end = $len - 1 }
            if (($end - $start + 1) -gt $rangeCap) { $end = $start + $rangeCap - 1 }
            $code = 206; $extra = $val + $crlf + 'Content-Range: bytes ' + $start + '-' + $end + '/' + $len
          } else { $start = 0L; $end = $len - 1 }
        }
      }
      if ($unsat) {
        ReplyText $st 416 'text/plain' 'Range not satisfiable' ('Content-Range: bytes */' + $len)
        return
      }
      $send = $end - $start + 1
      ReplyHead $st $code $type $send $extra
      if ($method -eq 'GET') {
        [void]$fs.Seek($start, 'Begin')
        $buf = New-Object byte[] 65536; $left = $send
        # >= 40 KB per 10s
        $win = [Diagnostics.Stopwatch]::StartNew(); $wb = 0L
        while ($left -gt 0 -and ($n = $fs.Read($buf, 0, [int][Math]::Min($buf.Length, $left))) -gt 0) {
          $st.Write($buf, 0, $n); $left -= $n; $wb += $n; $sent += $n
          if ($win.Elapsed.TotalSeconds -ge 10) { if ($wb -lt 40960) { throw 'client too slow' }; $wb = 0L; $win.Restart() }
        }
      }
    } finally {
      $fs.Close()
      if ($cfg.capBytes -gt 0 -and $sent -gt 0) { AddXfer $who $sent }
    }
  } catch {
    try { if ($st -and -not $script:hdrSent -and ((-not $cert) -or ($st -is [System.Net.Security.SslStream]))) { ReplyText $st 500 'text/plain' 'Server error' '' } } catch {}
  } finally {
    if ($script:logMsg) { try { Write-F2kLog ($script:logMsg + ' -> ' + $script:code) } catch {} }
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
    $ps = [powershell]::Create()
    $ps.RunspacePool = $pool
    [void]$ps.AddScript($workerText).AddArgument($client).AddArgument($cep).AddArgument($cfg)
    [void]$jobs.Add(@{ P = $ps; H = $ps.BeginInvoke(); ip = $ipq })
  }
} finally {
  $listener.Stop()
  try { $pool.Close(); $pool.Dispose() } catch {}
}