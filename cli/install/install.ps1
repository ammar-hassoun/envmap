# Installs emsh, EnvMap's Privileged Access command line, from the portal at
# @@BASE@@ -- the copy built for that portal's release (@@VERSION@@).
#
#   irm @@BASE@@/cli/install.ps1 | iex
#
# It downloads the archive for this computer, checks it against the portal's
# SHA256SUMS, puts emsh.exe in %LOCALAPPDATA%\Programs\emsh and adds that
# folder to YOUR user PATH. No administrator rights are needed or asked for.
# Set $env:EMSH_INSTALL_DIR first to install somewhere else.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Base = '@@BASE@@'
$Version = '@@VERSION@@'

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'amd64' }
  'ARM64' { 'arm64' }
  default { throw "emsh is built for x64 and ARM64 Windows; this is $($env:PROCESSOR_ARCHITECTURE)" }
}
# 32-bit PowerShell on 64-bit Windows says x86 but carries the real one here.
if ($env:PROCESSOR_ARCHITEW6432 -eq 'AMD64') { $arch = 'amd64' }
if ($env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { $arch = 'arm64' }

$name = "emsh_${Version}_windows_${arch}.zip"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("emsh-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  Write-Host "Downloading emsh $Version for windows/$arch from $Base"
  Invoke-WebRequest -UseBasicParsing -Uri "$Base/cli/download/$name" -OutFile (Join-Path $tmp $name)
  Invoke-WebRequest -UseBasicParsing -Uri "$Base/cli/download/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')

  $want = (Get-Content (Join-Path $tmp 'SHA256SUMS') | Where-Object { ($_ -split '\s+')[1] -eq $name } | ForEach-Object { ($_ -split '\s+')[0] }) | Select-Object -First 1
  if (-not $want) { throw "the portal's checksums do not list $name" }
  $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $name)).Hash.ToLower()
  if ($got -ne $want.ToLower()) { throw "the download does not match the portal's checksum (got $got, expected $want) - nothing was installed" }

  Expand-Archive -Path (Join-Path $tmp $name) -DestinationPath (Join-Path $tmp 'x') -Force
  $dir = $env:EMSH_INSTALL_DIR
  if (-not $dir) { $dir = Join-Path $env:LOCALAPPDATA 'Programs\emsh' }
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  Copy-Item (Join-Path $tmp 'x\emsh.exe') (Join-Path $dir 'emsh.exe') -Force
  & (Join-Path $dir 'emsh.exe') version | Out-Null

  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (-not (($userPath -split ';') -contains $dir)) {
    $new = if ($userPath) { "$userPath;$dir" } else { $dir }
    [Environment]::SetEnvironmentVariable('Path', $new, 'User')
    $env:Path = "$env:Path;$dir"
    Write-Host "Added $dir to your user PATH (new terminals pick it up)."
  }
  Write-Host "emsh $Version is installed: $(Join-Path $dir 'emsh.exe')"
  Write-Host ""
  Write-Host "Next:  emsh login $Base"
}
finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
