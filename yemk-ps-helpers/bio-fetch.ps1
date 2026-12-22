
param([string]$Req)
$ErrorActionPreference = 'Stop'
$enc = New-Object System.Text.UTF8Encoding($false)
$dst = $Req.Substring(0, $Req.Length - 9) + '.res.json'
function Done($o) { [IO.File]::WriteAllText($dst + '.tmp', ($o | ConvertTo-Json -Compress -Depth 4), $enc); Move-Item -Force ($dst + '.tmp') $dst }
function Get-J($u) {
  $w = Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 -Headers $h -Uri $u
  return ([System.Text.Encoding]::UTF8.GetString($w.RawContentStream.ToArray()) | ConvertFrom-Json)
}
function Base($t) { $t = [string]$t; $i = $t.IndexOf(' ('); if ($i -gt 0) { $t = $t.Substring(0, $i) }; return $t }
function Norm($s) {
  $d = ([string]$s).Normalize([Text.NormalizationForm]::FormD).ToLower()
  return -join ($d.ToCharArray() | Where-Object { [char]::IsLetterOrDigit($_) })
}
function Wiki($title) {
  $j = Get-J ('https://en.wikipedia.org/api/rest_v1/page/summary/' + [uri]::EscapeDataString(([string]$title).Replace(' ', '_')))
  if ($j.type -ne 'standard' -or $j.extract.Length -le 80 -or $j.extract -notmatch $re) { return $null }
  if ((Norm (Base $j.title)) -ne $want) { return $null }
  return $j
}
try {
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
  $r = [IO.File]::ReadAllText($Req, $enc) | ConvertFrom-Json
  $h = @{ 'User-Agent' = 'f2k-shrine-bio/1.0' }
  $re = 'band|singer|musician|rapper|composer|vocalist|songwriter|duo|group|DJ|producer'
  $want = Norm $r.artist
  if (-not $want) { Done @{ ok = $false; error = 'no artist name' }; return }
  $hit = $null
  foreach ($t in @($r.names)) { try { $hit = Wiki $t } catch {}; if ($hit) { break } }
  if (-not $hit) {
    try {
      $s = Get-J ('https://en.wikipedia.org/w/api.php?action=query&list=search&format=json&srlimit=5&srsearch=' + [uri]::EscapeDataString(([string]$r.artist + ' musician band singer')))
      foreach ($x in @($s.query.search)) { try { $hit = Wiki $x.title } catch {}; if ($hit) { break } }
    } catch {}
  }
  if ($hit) { Done @{ ok = $true; src = 'Wikipedia'; title = [string]$hit.title; text = [string]$hit.extract; url = [string]$hit.content_urls.desktop.page }; return }
  try {
    $d = Get-J ('https://www.theaudiodb.com/api/v1/json/2/search.php?s=' + [uri]::EscapeDataString([string]$r.artist))
    foreach ($x in @($d.artists)) {
      if ($x -and (Norm $x.strArtist) -eq $want -and ([string]$x.strBiographyEN).Length -gt 80) {
        Done @{ ok = $true; src = 'TheAudioDB'; title = [string]$x.strArtist; text = [string]$x.strBiographyEN; url = '' }; return
      }
    }
  } catch {}
  Done @{ ok = $false; error = 'no exact match found (tried Wikipedia, TheAudioDB)' }
} catch { Done @{ ok = $false; error = $_.Exception.Message } }
