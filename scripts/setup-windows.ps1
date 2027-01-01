<#
.SYNOPSIS
Points this Windows PC at an HLCacher server: system proxy (PAC file), Windows Update, Docker and the HLCacher CA.

.DESCRIPTION
Looks at what the PC has, changes only that, and is safe to run again (also to move to a new server).
Run it in an elevated PowerShell (5.1 or 7), signed in as the user whose proxy should change.
Previous settings are saved in C:\ProgramData\hlcacher\backup first.

.PARAMETER Server
HLCacher's address, HOST or HOST:PORT, where PORT is the dashboard port (default 8080).

.PARAMETER DryRun
Show what would change, change nothing. Works without elevation.

.PARAMETER Yes
Trust the CA without asking.

.PARAMETER CaFingerprint
Trust the CA only if its SHA-256 fingerprint is this one.

.PARAMETER Skip
Parts to leave alone: proxy, winhttp, env, docker, ca. Skip winhttp on a laptop that leaves the network: Windows
Update has no fallback when the proxy is out of reach.

.PARAMETER ReplaceMirrors
Drop every other Docker registry mirror instead of keeping them as fallbacks.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\setup-windows.ps1 -Server hlcacher -DryRun
#>
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [switch]$DryRun,
    [switch]$Yes,
    [string]$CaFingerprint,
    [string[]]$Skip = @(),
    [switch]$ReplaceMirrors
)

$ErrorActionPreference = 'Stop'
$script:Warnings = 0
$Skip = @($Skip | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToLowerInvariant() })   # -File passes a,b as one string

function Step([string]$Text) { Write-Host "`n== $Text" }
function Info([string]$Text) { Write-Host "   $Text" }
function Warn([string]$Text) { Write-Host " ! $Text" -ForegroundColor Yellow; $script:Warnings++ }

$Server = ($Server -replace '^http://', '').TrimEnd('/')
if ($Server -notmatch '^[A-Za-z0-9._-]+(:\d+)?$') { throw "-Server must be a host name or IPv4 address, with an optional port: $Server" }
if ($Server -notmatch ':') { $Server = "${Server}:8080" }
$HostName = $Server.Split(':')[0]
$Web = "http://$Server"

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $DryRun -and -not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this in an elevated PowerShell (Run as administrator), or add -DryRun to see what it would do.'
}

# Straight to the server: an old proxy setting must not get in the way.
function Fetch([string]$Url) {
    $request = [Net.HttpWebRequest]::Create($Url)
    $request.Proxy = $null
    $request.Timeout = 10000
    $response = $request.GetResponse()
    try { (New-Object IO.StreamReader($response.GetResponseStream(), [Text.Encoding]::UTF8)).ReadToEnd() }
    finally { $response.Close() }
}
function Test-HLCacher([string]$Url) {
    try { (Fetch ($Url.TrimEnd('/') + '/healthz')) -match '"storage"' } catch { $false }
}

$BackupDir = Join-Path $env:ProgramData ('hlcacher\backup\' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
function Save-Backup([string]$Name, [string]$Text) {
    if (-not (Test-Path $BackupDir)) {
        New-Item -ItemType Directory -Force $BackupDir | Out-Null
        # Old proxy settings can hold passwords: administrators and SYSTEM only.
        & icacls.exe $BackupDir /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
    }
    Add-Content -Path (Join-Path $BackupDir $Name) -Value $Text -Encoding UTF8
}

Step "HLCacher at $Web"
if (-not (Test-HLCacher $Web)) { throw "No healthy HLCacher answers at $Web/healthz; nothing was changed." }
$Pac = "$Web/proxy.pac"
# The server knows which address it hands out for the proxy port (HLCacher__Pac__ProxyAddress, ProxyPort).
$ProxyAddress = (Fetch "$Web/api/bypass" | ConvertFrom-Json).proxyAddress
if ($ProxyAddress -notmatch '^[A-Za-z0-9._-]+:\d+$') { $ProxyAddress = "${HostName}:3128" }
Info "proxy $ProxyAddress"
if ($DryRun) { Info 'dry run: nothing will be changed' }

# --- CA ---------------------------------------------------------------------------------------------------------
function Install-Ca {
    if (-not (Fetch "$Web/api/tls" | ConvertFrom-Json).enabled) {
        Info 'skipped: the server has TLS interception off, so it has no CA (HLCacher__Tls__Enabled)'
        return
    }
    $pem = Fetch "$Web/ca.crt"
    $blocks = [regex]::Matches($pem, '-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----')
    if ($blocks.Count -ne 1) { Warn "CA not installed: $Web/ca.crt is not a single certificate"; return }
    $der = [Convert]::FromBase64String(($blocks[0].Groups[1].Value -replace '\s', ''))
    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (, $der)
    $sha = [Security.Cryptography.SHA256]::Create()
    $actual = ([BitConverter]::ToString($sha.ComputeHash($der)) -replace '-', '').ToLowerInvariant()

    $known = @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -like '*CN=HLCacher CA*' })
    if ($known.Thumbprint -contains $cert.Thumbprint) { Info 'already trusted'; return }
    Info "CA SHA-256 fingerprint: $actual"
    if ($CaFingerprint) {
        if (($CaFingerprint -replace '[^0-9A-Fa-f]', '').ToLowerInvariant() -ne $actual) {
            Warn 'CA not installed: its fingerprint is not the one you gave'
            return
        }
    }
    elseif (-not $Yes -and -not $DryRun) {
        Info 'It came over plain HTTP. Compare it with the Devices & TLS page, opened on a machine you trust.'
        if ((Read-Host '   Trust it for every user of this PC? [y/N]') -notmatch '^[yY]') { Warn 'CA not installed: not confirmed'; return }
    }
    if ($DryRun) { Info 'would add it to the Trusted Root store of this computer'; return }
    $store = New-Object Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
    $store.Open('ReadWrite')
    try { $store.Add($cert) } finally { $store.Close() }
    Info 'trusted'
    foreach ($old in $known) { Info "an older HLCacher CA is still trusted; remove it with: Remove-Item Cert:\LocalMachine\Root\$($old.Thumbprint)" }
}
Step 'CA certificate'
if ($Skip -contains 'ca') { Info 'skipped (-Skip)' } else { Install-Ca }

# --- System proxy (browsers and most desktop programs) -----------------------------------------------------------
function Set-SystemProxy {
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $now = Get-ItemProperty $key
    if ($now.AutoConfigURL -eq $Pac -and -not $now.ProxyEnable) { Info 'already set'; return }
    if ($now.AutoConfigURL) { Info "was using $($now.AutoConfigURL)" }
    if ($now.ProxyEnable) { Info "a manual proxy is on ($($now.ProxyServer)); turning it off" }
    if ($DryRun) { Info "would use $Pac"; return }
    Save-Backup 'system-proxy.txt' "user=$env:USERNAME`r`nAutoConfigURL=$($now.AutoConfigURL)`r`nProxyEnable=$($now.ProxyEnable)`r`nProxyServer=$($now.ProxyServer)"
    Set-ItemProperty $key AutoConfigURL $Pac
    Set-ItemProperty $key ProxyEnable 0 -Type DWord
    Info "$env:USERNAME now uses $Pac (restart open browsers)"
}
Step 'System proxy'
if ($Skip -contains 'proxy') { Info 'skipped (-Skip)' } else { Set-SystemProxy }

# --- WinHTTP (Windows Update and services) -----------------------------------------------------------------------
function Set-WinHttp {
    $before = (& netsh.exe winhttp show proxy | Out-String).Trim()
    if ($before -match "(?m)[:\s]$([regex]::Escape($ProxyAddress))\s*$") { Info 'already set'; return }
    Info ('before: ' + (($before -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -Skip 1 | ForEach-Object { $_.Trim() }) -join '; '))
    if ($DryRun) { Info "would use $ProxyAddress"; return }
    Save-Backup 'winhttp.txt' $before
    $private = @('10.*', '192.168.*') + (16..31 | ForEach-Object { "172.$_.*" })
    $bypass = (@('<local>', 'localhost', '127.*', $HostName) + $private) -join ';'
    & netsh.exe winhttp set proxy "proxy-server=$ProxyAddress" "bypass-list=$bypass" | Out-Null
    if ($LASTEXITCODE -ne 0) { Warn 'netsh did not take the WinHTTP proxy'; return }
    Info "Windows Update now uses $ProxyAddress (undo: netsh winhttp reset proxy)"
}
Step 'Windows Update (WinHTTP)'
if ($Skip -contains 'winhttp') { Info 'skipped (-Skip)' } else { Set-WinHttp }

# --- Proxy variables --------------------------------------------------------------------------------------------
function Update-ProxyVariables {
    $found = $false
    foreach ($scope in 'Machine', 'User') {
        foreach ($name in 'HTTP_PROXY', 'HTTPS_PROXY') {
            $value = [Environment]::GetEnvironmentVariable($name, $scope)
            if (-not $value) { continue }
            $found = $true
            if ($value -eq "http://$ProxyAddress") { Info "$scope ${name}: already set"; continue }
            if ($DryRun) { Info "$scope ${name}: would change to http://$ProxyAddress"; continue }
            Save-Backup 'environment.txt' "$scope $name=$value"
            [Environment]::SetEnvironmentVariable($name, "http://$ProxyAddress", $scope)
            Info "$scope ${name}: now http://$ProxyAddress"
        }
    }
    if (-not $found) { Info 'none set, none added'; return }
    $noProxy = '' + [Environment]::GetEnvironmentVariable('NO_PROXY', 'Machine') + ',' + [Environment]::GetEnvironmentVariable('NO_PROXY', 'User')
    if ($noProxy -notlike "*$HostName*") { Warn "NO_PROXY should include localhost,127.0.0.1,::1,$HostName" }
}
Step 'Proxy variables'
if ($Skip -contains 'env') { Info 'skipped (-Skip)' } else { Update-ProxyVariables }

# --- Docker -----------------------------------------------------------------------------------------------------
function Update-DockerConfig([string]$Label, [string]$File, [string]$Restart) {
    $text = ''
    if (Test-Path $File) { $text = [IO.File]::ReadAllText($File) }
    try { $config = if ($text.Trim()) { $text | ConvertFrom-Json } else { New-Object PSObject } }
    catch { Warn "$Label not changed: $File is not valid JSON"; return }
    $before = $config | ConvertTo-Json -Depth 50 -Compress

    # A mirror that turns out to be another HLCacher is the previous server: replace it. Others stay as fallbacks.
    $keep = @()
    foreach ($mirror in @($config.'registry-mirrors' | Where-Object { $_ })) {
        if ($mirror.TrimEnd('/') -eq $Web) { continue }
        if ($ReplaceMirrors) { Info "removing mirror $mirror (-ReplaceMirrors)" }
        elseif (Test-HLCacher $mirror) { Info "replacing the previous HLCacher, $mirror" }
        else { Info "keeping mirror $mirror as a fallback (-ReplaceMirrors drops it)"; $keep += $mirror }
    }
    $insecure = @($config.'insecure-registries' | Where-Object { $_ })
    if ($insecure -notcontains $Server) { $insecure += $Server }
    $config | Add-Member -Force NoteProperty 'registry-mirrors' ([string[]](@($Web) + $keep))
    $config | Add-Member -Force NoteProperty 'insecure-registries' ([string[]]$insecure)

    if (($config | ConvertTo-Json -Depth 50 -Compress) -eq $before) { Info "${Label}: already set"; return }
    $json = $config | ConvertTo-Json -Depth 50
    if ($DryRun) { Info "${Label}: would write ${File}:"; $json -split '\r?\n' | ForEach-Object { Info "  $_" }; return }
    if ($text) { Save-Backup (($Label -replace ' ', '-') + '-daemon.json') $text }
    New-Item -ItemType Directory -Force (Split-Path $File) | Out-Null
    [IO.File]::WriteAllText($File, $json)   # UTF-8 without a BOM, which Docker rejects
    Info "${Label}: wrote $File"
    Info "${Label}: restart it to use the mirror ($Restart); that stops running containers"
}
function Update-Docker {
    $found = $false
    $desktop = Join-Path $env:USERPROFILE '.docker\daemon.json'
    if ((Test-Path (Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe')) -or (Test-Path $desktop)) {
        $found = $true
        Update-DockerConfig 'Docker Desktop' $desktop 'whale menu > Restart'
    }
    if (Get-Service docker -ErrorAction SilentlyContinue) {
        $found = $true
        Update-DockerConfig 'Docker Engine' (Join-Path $env:ProgramData 'docker\config\daemon.json') 'Restart-Service docker'
    }
    if (-not $found) { Info 'skipped: no Docker here (for Docker inside WSL, run setup-linux.sh in the distribution)' }
}
Step 'Docker'
if ($Skip -contains 'docker') { Info 'skipped (-Skip)' } else { Update-Docker }

Step 'Done'
if (Test-Path $BackupDir) { Info "previous settings are in $BackupDir" }
if ($script:Warnings) { Info "$($script:Warnings) thing(s) need a look, marked ! above" }
Info "check $Web and its recent requests after the next download"
