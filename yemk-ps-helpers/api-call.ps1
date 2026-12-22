
param([string]$Req)
$ErrorActionPreference = 'Stop'
$enc = New-Object System.Text.UTF8Encoding($false)
$dst = $Req.Substring(0, $Req.Length - 9) + '.res.json'
function Done($o) {
  [IO.File]::WriteAllText($dst + '.tmp', ($o | ConvertTo-Json -Compress -Depth 4), $enc)
  Move-Item -Force ($dst + '.tmp') $dst
}
try {
  $r = [IO.File]::ReadAllText($Req, $enc) | ConvertFrom-Json
  $sec = [int]$r.timeout
  $ms = $sec * 1000
  $nl = ''
  if ($r.nl) { $nl = [string][char]10 }
  if ($r.mode -eq 'http') {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
    $p = @{ Uri = [string]$r.url; Method = [string]$r.method; UseBasicParsing = $true; TimeoutSec = $sec }
    if ($r.method -eq 'POST') { $p.Body = $enc.GetBytes([string]$r.body); $p.ContentType = [string]$r.ctype }
    if ($r.headers) {
      $h = @{}
      foreach ($x in $r.headers) {
        $xs = [string]$x
        $i = $xs.IndexOf(':')
        if ($i -gt 0) { $h[$xs.Substring(0, $i).Trim()] = $xs.Substring($i + 1).Trim() }
      }
      $p.Headers = $h
    }
    $w = Invoke-WebRequest @p
    $b = $enc.GetString($w.RawContentStream.ToArray())
    if ($b.Length -gt 8000) { $b = $b.Substring(0, 8000) }
    Done @{ ok = $true; status = [int]$w.StatusCode; body = $b }
  }
  elseif ($r.mode -eq 'tcp') {
    $c = New-Object Net.Sockets.TcpClient
    $ar = $c.BeginConnect([string]$r.host, [int]$r.port, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne($ms)) { throw 'connect timed out' }
    $c.EndConnect($ar)
    $s = $c.GetStream()
    $s.ReadTimeout = $ms
    $s.WriteTimeout = $ms
    $b = $enc.GetBytes([string]$r.msg + $nl)
    $s.Write($b, 0, $b.Length)
    $resp = ''
    if ($r.read) { try { $buf = New-Object byte[] 4096; $n = $s.Read($buf, 0, 4096); $resp = $enc.GetString($buf, 0, $n) } catch {} }
    $c.Close()
    Done @{ ok = $true; sent = $b.Length; body = $resp }
  }
  elseif ($r.mode -eq 'udp') {
    $u = New-Object Net.Sockets.UdpClient
    $u.Client.ReceiveTimeout = $ms
    $u.Client.SendTimeout = $ms
    $b = $enc.GetBytes([string]$r.msg + $nl)
    [void]$u.Send($b, $b.Length, [string]$r.host, [int]$r.port)
    $resp = ''
    if ($r.read) { try { $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0); $d = $u.Receive([ref]$ep); $resp = $enc.GetString($d) } catch {} }
    $u.Close()
    Done @{ ok = $true; sent = $b.Length; body = $resp }
  }
  elseif ($r.mode -eq 'serial') {
    $sp = New-Object IO.Ports.SerialPort
    $sp.PortName = [string]$r.com
    $sp.BaudRate = [int]$r.baud
    $sp.ReadTimeout = $ms
    $sp.WriteTimeout = $ms
    $sp.NewLine = [string][char]10
    $sp.Open()
    $sp.WriteLine([string]$r.msg)
    $resp = ''
    if ($r.read) { try { $resp = $sp.ReadLine() } catch {} }
    $sp.Close()
    Done @{ ok = $true; sent = ([string]$r.msg).Length; body = $resp }
  }
  elseif ($r.mode -eq 'serial-list') {
    Done @{ ok = $true; ports = @([IO.Ports.SerialPort]::GetPortNames()) }
  }
  else { throw 'unknown mode' }
} catch {
  Done @{ ok = $false; error = $_.Exception.Message }
}
