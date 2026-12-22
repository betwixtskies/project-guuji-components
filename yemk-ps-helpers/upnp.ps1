
param([string]$Req)
$ErrorActionPreference = 'Stop'
$enc = New-Object System.Text.UTF8Encoding($false)
$crlf = [string][char]13 + [string][char]10
$dst = $Req.Substring(0, $Req.Length - 9) + '.res.json'
function Done($o) {
  [IO.File]::WriteAllText($dst + '.tmp', ($o | ConvertTo-Json -Compress -Depth 6), $enc)
  Move-Item -Force ($dst + '.tmp') $dst
}
function IsPrivateHost([string]$h) {
  $ip = $null
  if (-not [System.Net.IPAddress]::TryParse($h, [ref]$ip)) { return $false }
  if ($ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
  $b = $ip.GetAddressBytes()
  if ($b[0] -eq 10) { return $true }
  if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $true }
  if ($b[0] -eq 192 -and $b[1] -eq 168) { return $true }
  return $false
}
function SafeUrl([string]$u) {
  $x = $null
  if (-not [Uri]::TryCreate($u, [UriKind]::Absolute, [ref]$x)) { return $false }
  if ($x.Scheme -ne 'http') { return $false }
  return (IsPrivateHost $x.Host)
}
function Soap([string]$url, [string]$type, [string]$action, [string]$inner) {
  if (-not (SafeUrl $url)) { throw 'refused: not a private LAN http address' }
  if ($type -notmatch '^urn:schemas-upnp-org:service:(AVTransport|RenderingControl):[0-9]+$') { throw 'refused: bad service type' }
  $body = '<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:' + $action + ' xmlns:u="' + $type + '">' + $inner + '</u:' + $action + '></s:Body></s:Envelope>'
  $h = @{ SOAPACTION = ('"' + $type + '#' + $action + '"') }
  $w = Invoke-WebRequest -Uri $url -Method POST -Body $body -ContentType 'text/xml; charset="utf-8"' -Headers $h -UseBasicParsing -TimeoutSec 5 -MaximumRedirection 0
  $c = [string]$w.Content
  if ($c.Length -gt 8000) { $c = $c.Substring(0, 8000) }
  return $c
}
function Scan {
  $found = @{}
  $u = New-Object System.Net.Sockets.UdpClient
  $u.Client.ReceiveTimeout = 500
  $q = 'M-SEARCH * HTTP/1.1' + $crlf + 'HOST: 239.255.255.250:1900' + $crlf + 'MAN: "ssdp:discover"' + $crlf + 'MX: 2' + $crlf + 'ST: urn:schemas-upnp-org:device:MediaRenderer:1' + $crlf + $crlf
  $qb = $enc.GetBytes($q)
  [void]$u.Send($qb, $qb.Length, '239.255.255.250', 1900)
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt 3) {
    try {
      $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
      $d = $u.Receive([ref]$ep)
      $t = $enc.GetString($d)
      foreach ($ln in $t.Split([char]10)) {
        $ln = $ln.Trim()
        if ($ln.ToLower().StartsWith('location:')) {
          $loc = $ln.Substring(9).Trim()
          if ((SafeUrl $loc) -and ([Uri]$loc).Host -eq $ep.Address.ToString()) { $found[$loc] = 1 }
        }
      }
    } catch {}
  }
  $u.Close()
  $devs = @()
  foreach ($loc in @($found.Keys)) {
    try {
      $w = Invoke-WebRequest -Uri $loc -UseBasicParsing -TimeoutSec 4 -MaximumRedirection 0
      $rs = New-Object System.Xml.XmlReaderSettings; $rs.DtdProcessing = 'Prohibit'; $rs.XmlResolver = $null; $x = New-Object System.Xml.XmlDocument; $x.Load([System.Xml.XmlReader]::Create((New-Object System.IO.StringReader($w.Content)), $rs))
      $base = [Uri]$loc
      $name = [string]$x.GetElementsByTagName('friendlyName').Item(0).InnerText
      $udn = [string]$x.GetElementsByTagName('UDN').Item(0).InnerText
      $av = $null; $rc = $null
      foreach ($s in $x.GetElementsByTagName('service')) {
        $st = [string]$s.serviceType
        if ($st -like 'urn:schemas-upnp-org:service:AVTransport:*') { $av = $s }
        if ($st -like 'urn:schemas-upnp-org:service:RenderingControl:*') { $rc = $s }
      }
      if (-not $av) { continue }
      $avUrl = [Uri]::new($base, [string]$av.controlURL).AbsoluteUri
      if (-not ((SafeUrl $avUrl) -and ([Uri]$avUrl).Host -eq $base.Host)) { continue }
      $rcUrl = ''; $rcType = ''
      if ($rc) {
        $tmp = [Uri]::new($base, [string]$rc.controlURL).AbsoluteUri
        if ((SafeUrl $tmp) -and ([Uri]$tmp).Host -eq $base.Host) { $rcUrl = $tmp; $rcType = [string]$rc.serviceType }
      }
      $devs += @{ name = $name; udn = $udn; host = $base.Host; avUrl = $avUrl; avType = [string]$av.serviceType; rcUrl = $rcUrl; rcType = $rcType }
    } catch {}
  }
  return $devs
}
try {
  $r = [IO.File]::ReadAllText($Req, $enc) | ConvertFrom-Json
  if ($r.mode -eq 'scan') {
    $devs = @(Scan)
    Done @{ ok = $true; devices = $devs }
  }
  elseif ($r.mode -eq 'act') {
    $a = [string]$r.action
    $avu = [string]$r.avUrl; $avt = [string]$r.avType
    $rcu = [string]$r.rcUrl; $rct = [string]$r.rcType
    $id = '<InstanceID>0</InstanceID>'
    $res = @{ ok = $true; action = $a }
    if ($a -eq 'play') { [void](Soap $avu $avt 'Play' ($id + '<Speed>1</Speed>')) }
    elseif ($a -eq 'pause') { [void](Soap $avu $avt 'Pause' $id) }
    elseif ($a -eq 'stop') { [void](Soap $avu $avt 'Stop' $id) }
    elseif ($a -eq 'next') { [void](Soap $avu $avt 'Next' $id) }
    elseif ($a -eq 'previous') { [void](Soap $avu $avt 'Previous' $id) }
    elseif ($a -eq 'seturi') {
      $uri = [string]$r.uri
      if ($uri.Length -gt 1000 -or -not ($uri.StartsWith('http://') -or $uri.StartsWith('https://'))) { throw 'bad url' }
      [void](Soap $avu $avt 'SetAVTransportURI' ($id + '<CurrentURI>' + [Security.SecurityElement]::Escape($uri) + '</CurrentURI><CurrentURIMetaData></CurrentURIMetaData>'))
      if ($r.thenPlay) { [void](Soap $avu $avt 'Play' ($id + '<Speed>1</Speed>')) }
    }
    elseif ($a -eq 'volume') {
      $v = [int]$r.value
      if ($v -lt 0 -or $v -gt 100) { throw 'volume must be 0-100' }
      if ($rcu -eq '') { throw 'this device has no volume control' }
      [void](Soap $rcu $rct 'SetVolume' ($id + '<Channel>Master</Channel><DesiredVolume>' + $v + '</DesiredVolume>'))
    }
    elseif ($a -eq 'status') {
      $t1 = Soap $avu $avt 'GetTransportInfo' $id
      if ($t1 -match '<CurrentTransportState>([^<]*)<') { $res.state = $Matches[1] }
      $t2 = Soap $avu $avt 'GetPositionInfo' $id
      if ($t2 -match '<RelTime>([^<]*)<') { $res.time = $Matches[1] }
      if ($t2 -match '<TrackURI>([^<]*)<') { $res.track = $Matches[1] }
    }
    else { throw 'unknown action' }
    Done $res
  }
  else { throw 'unknown mode' }
} catch {
  Done @{ ok = $false; error = $_.Exception.Message }
}
