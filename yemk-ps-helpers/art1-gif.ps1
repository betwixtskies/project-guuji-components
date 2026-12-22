param([string]$src,[string]$dst,[int]$maxSide=480,[double]$budget=100663296,[int]$maxFrames=400)
$ErrorActionPreference='Stop'
try {
  Add-Type -AssemblyName System.Drawing
  New-Item -ItemType Directory -Force -Path $dst | Out-Null
  $img=[System.Drawing.Image]::FromFile($src)
  $dim=New-Object System.Drawing.Imaging.FrameDimension($img.FrameDimensionsList[0])
  $n=$img.GetFrameCount($dim)
  $raw=$null
  try { $raw=$img.GetPropertyItem(20736).Value } catch { $raw=$null }
  $m=[Math]::Max($img.Width,$img.Height)
  $scale=1.0
  if($m -gt $maxSide){ $scale=$maxSide/$m }
  $w=[int][Math]::Max(1,[Math]::Round($img.Width*$scale))
  $h=[int][Math]::Max(1,[Math]::Round($img.Height*$scale))
  $keep=[int][Math]::Floor($budget/($w*$h*4))
  if($keep -gt $maxFrames){ $keep=$maxFrames }
  if($keep -lt 2){ $keep=2 }
  $step=[int][Math]::Ceiling($n/$keep)
  if($step -lt 1){ $step=1 }
  $out=0
  $delays=@()
  for($i=0;$i -lt $n;$i+=$step){
    [void]$img.SelectActiveFrame($dim,$i)
    $bmp=New-Object System.Drawing.Bitmap($w,$h,[System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g=[System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode=[System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.DrawImage($img,0,0,$w,$h)
    $g.Dispose()
    $name=('f{0:D4}.png' -f $out)
    $bmp.Save((Join-Path $dst $name),[System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    $d=0
    for($k=$i;$k -lt [Math]::Min($n,$i+$step);$k++){
      $x=10
      if($raw -ne $null -and $raw.Length -ge (($k+1)*4)){ $x=[BitConverter]::ToInt32($raw,$k*4) }
      if($x -le 1){ $x=10 }
      $d+=$x*10
    }
    $delays+=$d
    $out++
  }
  $img.Dispose()
  $meta=$out.ToString()+[Environment]::NewLine+($delays -join ',')
  Set-Content -Path (Join-Path $dst 'meta.txt') -Value $meta
  Set-Content -Path (Join-Path $dst 'done.flag') -Value 'ok'
} catch {
  try { New-Item -ItemType Directory -Force -Path $dst | Out-Null } catch {}
  Set-Content -Path (Join-Path $dst 'error.txt') -Value $_.Exception.Message
}