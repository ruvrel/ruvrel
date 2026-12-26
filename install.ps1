# Installs Ruvrel on Windows.
#   irm https://raw.githubusercontent.com/ruvrel/ruvrel/main/install.ps1 | iex
# It downloads one file, compares its SHA-256 sum, puts it in the folder ruvrel of
# your home folder, and adds that folder to your own PATH. No administrator.
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  $from = if ($env:RUVREL_FROM) { $env:RUVREL_FROM } else { 'https://github.com/ruvrel/ruvrel/releases/latest/download' }
  $cpu = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
  $file = switch ($cpu) {
    'AMD64' { 'ruvrel-windows-x64.exe' }
    'ARM64' { 'ruvrel-windows-arm64.exe' }
    default { throw "ruvrel was not installed: there is no file for this processor: $cpu" }
  }
  $dir = Join-Path $HOME 'ruvrel'
  $new = Join-Path $dir 'ruvrel-new.exe'
  $sums = Join-Path $dir 'sums.txt'
  New-Item -ItemType Directory -Force $dir | Out-Null
  try {
    Write-Host "Downloading $file"
    Invoke-WebRequest -UseBasicParsing "$from/$file" -OutFile $new
    Invoke-WebRequest -UseBasicParsing "$from/SHA256SUMS.txt" -OutFile $sums
    $line = @(Get-Content $sums | Where-Object { ($_ -split '\s+')[1] -eq $file })
    if ($line.Count -ne 1 -or ($line[0] -split '\s+')[0] -ne (Get-FileHash $new -Algorithm SHA256).Hash) {
      throw 'ruvrel was not installed: the file is not the published one (SHA-256).'
    }
    Move-Item -Force $new (Join-Path $dir 'ruvrel.exe')
  } finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $new, $sums
  }
  $path = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (($path -split ';') -notcontains $dir) {
    $all = if ($path) { $path.TrimEnd(';') + ';' + $dir } else { $dir }
    [Environment]::SetEnvironmentVariable('Path', $all, 'User')
  }
  if (($env:Path -split ';') -notcontains $dir) { $env:Path += ";$dir" }
  & (Join-Path $dir 'ruvrel.exe') version
  Write-Host "Installed in $dir"
  Write-Host 'Start with: ruvrel help'
}
