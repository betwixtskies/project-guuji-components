
param([string]$Req)
$ErrorActionPreference = 'Stop'
$enc = New-Object System.Text.UTF8Encoding($false)
$dst = $Req.Substring(0, $Req.Length - 9) + '.res.json'
function Done($o) {
  [IO.File]::WriteAllText($dst + '.tmp', ($o | ConvertTo-Json -Compress -Depth 4), $enc)
  Move-Item -Force ($dst + '.tmp') $dst
}
function Get-Json($u, $hd) {
  if (-not $hd) { $hd = $h }
  $w = Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 -Headers $hd -Uri $u
  return ([System.Text.Encoding]::UTF8.GetString($w.RawContentStream.ToArray()) | ConvertFrom-Json)
}
try {
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
  $r = [IO.File]::ReadAllText($Req, $enc) | ConvertFrom-Json
  $h = @{ 'User-Agent' = 'f2k-shrine-lyrics/1.0' }
  $txt = ''; $synced = $false; $src = ''; $plain = ''; $psrc = ''
  $a = [uri]::EscapeDataString([string]$r.artist)
  $t = [uri]::EscapeDataString([string]$r.title)
  # 1) lrclib
  try {
    $base = 'https://lrclib.net/api/'
    $q = 'artist_name=' + $a + '&track_name=' + $t
    if ($r.album) { $q += '&album_name=' + [uri]::EscapeDataString([string]$r.album) }
    if ([int]$r.duration -gt 0) { $q += '&duration=' + [int]$r.duration }
    $hit = $null
    try { $hit = Get-Json ($base + 'get?' + $q) $null } catch {}
    if (-not $hit -or (-not $hit.syncedLyrics -and -not $hit.plainLyrics)) {
      $hit = $null
      $s = @(Get-Json ($base + 'search?track_name=' + $t + '&artist_name=' + $a) $null)
      foreach ($x in $s) { if ($x.syncedLyrics) { $hit = $x; break } }
      if (-not $hit) { foreach ($x in $s) { if ($x.plainLyrics) { $hit = $x; break } } }
    }
    if ($hit) {
      if ($hit.syncedLyrics) { $txt = [string]$hit.syncedLyrics; $synced = $true; $src = 'lrclib' }
      elseif ($hit.plainLyrics) { $plain = [string]$hit.plainLyrics; $psrc = 'lrclib' }
    }
  } catch {}
  # 2) NetEase (synced, unofficial API)
  if (-not $synced) {
    try {
      $nh = @{ 'User-Agent' = 'Mozilla/5.0'; 'Referer' = 'https://music.163.com/' }
      $nq = [uri]::EscapeDataString(([string]$r.artist + ' ' + [string]$r.title))
      $ns = Get-Json ('https://music.163.com/api/search/get/web?csrf_token=&type=1&limit=6&offset=0&s=' + $nq) $nh
      $pick = $null
      foreach ($x in @($ns.result.songs)) {
        $dur = [int]$r.duration
        if ($dur -le 0 -or [Math]::Abs(([double]$x.duration / 1000) - $dur) -le 4) { $pick = $x; break }
      }
      if ($pick) {
        $l = Get-Json ('https://music.163.com/api/song/lyric?id=' + $pick.id + '&lv=1&kv=1&tv=-1') $nh
        $lt = [string]$l.lrc.lyric
        if ($lt -match '[[][0-9]+:[0-9]+') { $txt = $lt; $synced = $true; $src = 'NetEase' }
      }
    } catch {}
  }
  # 3) lyrics.ovh (plain only)
  if (-not $synced -and -not $plain) {
    try {
      $o = Get-Json ('https://api.lyrics.ovh/v1/' + $a + '/' + $t) $null
      if ($o.lyrics) { $plain = [string]$o.lyrics; $psrc = 'lyrics.ovh' }
    } catch {}
  }
  if (-not $synced -and $plain) { $txt = $plain; $src = $psrc }
  if (-not $txt) { Done @{ ok = $false; error = 'no lyrics found online (tried lrclib, NetEase, lyrics.ovh)' } }
  else { Done @{ ok = $true; synced = $synced; text = $txt; src = $src } }
} catch {
  Done @{ ok = $false; error = $_.Exception.Message }
}
