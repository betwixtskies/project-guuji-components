param([string]$q,[string]$dir)
$ErrorActionPreference='Continue'
try { [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12 } catch {}
$ok=0; $fail=0
$enc=New-Object Text.UTF8Encoding($false)
foreach($line in [IO.File]::ReadAllLines($q,$enc)){
  $p=$line.Split("`t")
  if($p.Length -lt 3){ continue }
  $key=$p[0]; $artist=$p[1]; $album=$p[2]
  $out=Join-Path $dir ($key+'.jpg')
  $found=$false
  try {
    $term=[uri]::EscapeDataString(($artist+' '+$album).Trim())
    $r=Invoke-RestMethod -UseBasicParsing -TimeoutSec 15 -Uri ('https://itunes.apple.com/search?media=music&entity=album&limit=5&term='+$term)
    foreach($x in $r.results){
      $an=[string]$x.artistName
      $good=($artist -eq '') -or ($an.ToLower().Contains($artist.ToLower())) -or ($an -ne '' -and $artist.ToLower().Contains($an.ToLower()))
      if($good -and $x.artworkUrl100){
        $u=([string]$x.artworkUrl100) -replace '100x100bb','600x600bb'
        if($u -notmatch '^https://[A-Za-z0-9.-]+\.mzstatic\.com/'){ continue }
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 20 -Uri $u -OutFile $out
        if((Get-Item -LiteralPath $out).Length -gt 1000){ $found=$true }
        break
      }
    }
  } catch {}
  if($found){ $ok++ } else {
    $fail++
    if(Test-Path -LiteralPath $out){ Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue }
    Add-Content -LiteralPath (Join-Path $dir 'misses.txt') -Value $key
  }
}
$df=Join-Path $dir 'done.flag'; Set-Content -LiteralPath ($df+'.tmp') -Value ($ok.ToString()+' '+$fail.ToString()); Move-Item -Force ($df+'.tmp') $df