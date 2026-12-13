@set "_self=%~f0" & @set "_args=%*" & @powershell -NoProfile -ExecutionPolicy Bypass -Command "$c=[IO.File]::ReadAllText($env:_self);$m='#__PS'+'BEGIN__';iex ($c.Substring($c.IndexOf($m)+$m.Length))" & @exit /b %errorlevel%
#__PSBEGIN__
<#
=======================================================================
 One-click DPI-bypass deployer  (GoodbyeDPI + auto-tuned desync)
 Fully idempotent: every run purges any previous setup, then installs
 from scratch. Running it twice always leaves the same end state.
=======================================================================
 Defeats SNI-based TLS blocking on campus / hostel / office networks:
 unblocks Steam, Riot/Valorant (including the friends + party list),
 Epic, Battle.net, Roblox, Minecraft, EA, Ubisoft, at ZERO added
 latency - no VPN, no proxy, traffic still goes direct.

 What it CANNOT fix: destinations killed by IP null-route (e.g. Discord
 on many Indian campus networks). Those need a real tunnel. The script
 detects and reports them separately.

 Usage:  double-click                     install (purge + fresh setup)
         Deploy-DPIBypass.cmd /uninstall  remove everything, install nothing
         Deploy-DPIBypass.cmd /allow-defender-exclusion
         Deploy-DPIBypass.cmd /purge-extras   also delete old nettest folders

 Design notes (each one cost a debugging round):
  * NEVER pass --max-payload. Chromium negotiates post-quantum key
    agreement, making its ClientHello ~1700 bytes; --max-payload makes
    GoodbyeDPI skip packets >1200, so browsers stay blocked while curl
    works. Extremely confusing failure mode.
  * Riot's friends/party list is XMPP-over-TLS on port 5223, not 443.
    GoodbyeDPI only touches 80/443 unless told, which is why the game
    launches and matchmakes while the party panel stays empty.
    Every strategy therefore carries --port 5223 --port 5222.
  * --set-ttl depends on hop count to the filtering box, so it is
    auto-tuned per network rather than hard-coded.
  * Browser checks run UNELEVATED. Chromium does not render correctly
    from an elevated shell and silently returns an empty DOM.
  * A stale WinDivert kernel service whose .sys file was deleted will
    stop GoodbyeDPI from starting. The purge removes the service too.
  * Scheduled tasks are invisible to Get-ScheduledTask when unelevated,
    so task cleanup runs elevated and falls back to schtasks.exe.
=======================================================================
#>

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

$Self       = $env:_self
$ScriptArgs = "$env:_args"
$InstallDir = Join-Path $env:ProgramData 'DPIBypass'
$BinDir     = Join-Path $InstallDir 'bin'
$LogFile    = Join-Path $InstallDir 'deploy.log'
$StateFile  = Join-Path $InstallDir 'state.json'
$TaskName   = 'DPIBypass'
$PinnedUrl  = 'https://github.com/ValdikSS/GoodbyeDPI/releases/download/0.2.2/goodbyedpi-0.2.2.zip'
$ApiUrl     = 'https://api.github.com/repos/ValdikSS/GoodbyeDPI/releases/latest'

# Handoff files live in TEMP, NOT in the install dir, so that the purge can
# wipe the install dir without destroying the retry state the parent needs.
$CandFile = Join-Path $env:TEMP 'dpibypass_candidates.txt'
$BaseFile = Join-Path $env:TEMP 'dpibypass_baseline.txt'
# Completion sentinel. The parent must NOT use "Start-Process -Wait" to wait for
# the elevated phase: -Wait puts the child in a job object and waits for every
# process in it, and the whole point of this installer is to leave goodbyedpi.exe
# running. That combination hangs forever even though the install succeeded.
$DoneFile = Join-Path $env:TEMP 'dpibypass_done.txt'

$Targets = @(
  @{ Name = 'Steam store';     Host = 'store.steampowered.com';         Port = 443 }
  @{ Name = 'Steam community'; Host = 'steamcommunity.com';             Port = 443 }
  @{ Name = 'Steam API';       Host = 'api.steampowered.com';           Port = 443 }
  @{ Name = 'Riot auth';       Host = 'auth.riotgames.com';             Port = 443 }
  @{ Name = 'Riot clientcfg';  Host = 'clientconfig.rpg.riotgames.com'; Port = 443 }
  @{ Name = 'Riot PAS';        Host = 'riot-geo.pas.si.riotgames.com';  Port = 443 }
  @{ Name = 'Riot chat/party'; Host = 'jp1.chat.si.riotgames.com';      Port = 5223 }
  @{ Name = 'Valorant site';   Host = 'playvalorant.com';               Port = 443 }
  @{ Name = 'Roblox';          Host = 'www.roblox.com';                 Port = 443 }
  @{ Name = 'Battle.net';      Host = 'battle.net';                     Port = 443 }
  @{ Name = 'Epic Games';      Host = 'api.epicgames.dev';              Port = 443 }
  @{ Name = 'Minecraft svc';   Host = 'api.minecraftservices.com';      Port = 443 }
  @{ Name = 'EA gateway';      Host = 'gateway.ea.com';                 Port = 443 }
  @{ Name = 'Ubisoft';         Host = 'public-ubiservices.ubi.com';     Port = 443 }
  @{ Name = 'Discord';         Host = 'discord.com';                    Port = 443 }
)
$Controls = @('www.google.com', 'www.microsoft.com')

# Beyond 80/443: 5223 = Riot XMPP chat (friends/party), 5222 = fallback.
$ExtraPorts = '--port 5223 --port 5222'

# ---------------------------------------------------------------- utils
function Say([string]$m, [string]$c = 'Gray') { Write-Host $m -ForegroundColor $c }
function Head([string]$m) {
  Write-Host ''
  Write-Host ('=' * 70) -ForegroundColor DarkCyan
  Write-Host "  $m" -ForegroundColor Cyan
  Write-Host ('=' * 70) -ForegroundColor DarkCyan
}
function Log([string]$m) {
  try {
    if (-not (Test-Path $InstallDir)) { New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null }
    "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $m" | Out-File $LogFile -Append -Encoding utf8
  } catch { }
}
function IsAdmin {
  ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-Tcp([string]$h, [int]$port = 443, [int]$ms = 5000) {
  $c = New-Object Net.Sockets.TcpClient
  try {
    $ar = $c.BeginConnect($h, $port, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne($ms, $false)) { return $false }
    $c.EndConnect($ar); return $true
  } catch { return $false } finally { $c.Dispose() }
}

function Test-Tls([string]$h, [int]$port = 443, [int]$ms = 7000) {
  $c = New-Object Net.Sockets.TcpClient
  try {
    $ar = $c.BeginConnect($h, $port, $null, $null)
    if (-not $ar.AsyncWaitHandle.WaitOne($ms, $false)) { return $false }
    $c.EndConnect($ar)
    $ns = $c.GetStream(); $ns.ReadTimeout = $ms; $ns.WriteTimeout = $ms
    $cb = [Net.Security.RemoteCertificateValidationCallback] { param($a, $b, $d, $e) return $true }
    $ssl = New-Object Net.Security.SslStream($ns, $false, $cb)
    try { $ssl.AuthenticateAsClient($h); return $ssl.IsAuthenticated }
    finally { $ssl.Dispose() }
  } catch { return $false } finally { $c.Dispose() }
}

function Classify {
  $res = @()
  foreach ($t in $Targets) {
    $tcp = Test-Tcp $t.Host $t.Port
    $tls = if ($tcp) { Test-Tls $t.Host $t.Port } else { $false }
    $kind = if (-not $tcp) { 'IP-BLOCKED' } elseif (-not $tls) { 'SNI-BLOCKED' } else { 'OK' }
    $res += [pscustomobject]@{ Name = $t.Name; Host = $t.Host; Port = $t.Port; Kind = $kind }
  }
  return $res
}

function Label($r) { if ($r.Port -eq 443) { return $r.Host } else { return "$($r.Host):$($r.Port)" } }

function Find-Browser {
  foreach ($p in @(
      "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
      "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
      "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
      "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
      "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe")) {
    if (Test-Path $p) { return $p }
  }
  return $null
}

# Real browser-engine check. Must run unelevated. Unique profile + unique
# output file every call: reusing either produces stale/empty results.
function Test-Browser([string]$browser, [string]$url, [int]$timeoutMs = 50000) {
  $g = [guid]::NewGuid().ToString('N')
  $o = Join-Path $env:TEMP "dpidom_$g.txt"
  $ud = Join-Path $env:TEMP "dpiprof_$g"
  try {
    Get-Process msedge, chrome, brave -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue
    Start-Sleep 2
    $p = Start-Process -FilePath $browser -PassThru -WindowStyle Hidden -RedirectStandardOutput $o `
      -ArgumentList @('--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
      '--virtual-time-budget=15000', "--user-data-dir=$ud", '--dump-dom', $url)
    if (-not $p.WaitForExit($timeoutMs)) { try { $p.Kill() } catch { } }
    Start-Sleep 2
    if (Test-Path $o) { return ([IO.File]::ReadAllText($o)).Length }
    return 0
  } catch { return -1 }
  finally {
    Remove-Item $o -Force -EA SilentlyContinue
    Remove-Item $ud -Recurse -Force -EA SilentlyContinue
  }
}

# =====================================================================
#  PURGE  (elevated only) - remove every trace of any previous setup
# =====================================================================
function Purge-OldSetup {
  Say ''
  Say 'Purging any previous setup...' 'White'
  $removed = 0

  # 1. processes (any DPI tool, from any location)
  foreach ($n in @('goodbyedpi', 'ciadpi', 'winws', 'nfqws', 'warp-plus')) {
    $p = @(Get-Process $n -EA SilentlyContinue)
    if ($p.Count -gt 0) {
      $p | Stop-Process -Force -EA SilentlyContinue
      Say ("  killed process  : {0} ({1})" -f $n, $p.Count) 'DarkGray'; $removed++
    }
  }
  Start-Sleep 3

  # 2. scheduled tasks - by known name, and by any action pointing at these
  #    tools. Enumeration only works elevated; schtasks is the fallback.
  $taskNames = @($TaskName, 'GoodbyeDPI', 'DPI-Bypass', 'DPIBypassProbe', 'GoodbyeDPI-KIIT')
  try {
    Get-ScheduledTask -EA SilentlyContinue | ForEach-Object {
      $t = $_
      foreach ($a in $t.Actions) {
        $exe = "$($a.Execute)"
        if ($exe -match 'goodbyedpi|winws|ciadpi|nfqws') { $taskNames += $t.TaskName }
      }
    }
  } catch { }
  foreach ($tn in ($taskNames | Sort-Object -Unique)) {
    $hit = $false
    try {
      if (Get-ScheduledTask -TaskName $tn -EA SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $tn -Confirm:$false -EA SilentlyContinue
        $hit = $true
      }
    } catch { }
    $r = cmd /c "schtasks /Delete /TN `"$tn`" /F 2>&1"
    if ($r -match 'SUCCESS') { $hit = $true }
    if ($hit) { Say ("  removed task    : {0}" -f $tn) 'DarkGray'; $removed++ }
  }

  # 3. WinDivert kernel services. Critical: the .sys lives inside the install
  #    folder, so deleting the folder while the service stays registered
  #    leaves a service pointing at a missing driver and the next start fails.
  $svcNames = @('WinDivert', 'WinDivert1.4', 'WinDivert14')
  try {
    $q = & sc.exe query 'type=' 'driver' 'state=' 'all' 2>&1
    foreach ($line in $q) {
      if ("$line" -match 'SERVICE_NAME:\s*(WinDivert\S*)') { $svcNames += $matches[1] }
    }
  } catch { }
  foreach ($s in ($svcNames | Sort-Object -Unique)) {
    $null = & sc.exe stop $s 2>&1
    $d = & sc.exe delete $s 2>&1
    if ("$d" -match 'SUCCESS') { Say ("  deleted service : {0}" -f $s) 'DarkGray'; $removed++ }
  }

  # 4. install directories (current + known legacy locations)
  $dirs = @($InstallDir, (Join-Path $env:ProgramData 'GoodbyeDPI'))
  Get-ChildItem 'C:\Users' -Directory -EA SilentlyContinue | ForEach-Object {
    $dirs += (Join-Path $_.FullName 'nettest\gdpi')
    if ($ScriptArgs -match '/purge-extras') { $dirs += (Join-Path $_.FullName 'nettest') }
  }
  foreach ($d in ($dirs | Sort-Object -Unique)) {
    if (Test-Path $d) {
      Remove-Item $d -Recurse -Force -EA SilentlyContinue
      if (-not (Test-Path $d)) { Say ("  deleted folder  : {0}" -f $d) 'DarkGray'; $removed++ }
      else { Say ("  COULD NOT DELETE: {0}" -f $d) 'Yellow' }
    }
  }

  # 5. shortcuts on every desktop and startup folder of every profile
  $places = @([Environment]::GetFolderPath('CommonDesktopDirectory'),
    'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp')
  Get-ChildItem 'C:\Users' -Directory -EA SilentlyContinue | ForEach-Object {
    $places += (Join-Path $_.FullName 'Desktop')
    $places += (Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')
    Get-ChildItem $_.FullName -Directory -Filter 'OneDrive*' -EA SilentlyContinue | ForEach-Object {
      $places += (Join-Path $_.FullName 'Desktop')
    }
  }
  foreach ($d in ($places | Sort-Object -Unique)) {
    foreach ($pat in @('DPI-Bypass*', '*GoodbyeDPI*')) {
      Get-ChildItem $d -Filter $pat -Force -EA SilentlyContinue | ForEach-Object {
        Remove-Item $_.FullName -Force -EA SilentlyContinue
        Say ("  deleted shortcut: {0}" -f $_.FullName) 'DarkGray'; $removed++
      }
    }
  }

  # 6. autostart registry entries
  foreach ($k in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
      'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
      'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
    $i = Get-Item $k -EA SilentlyContinue
    if (-not $i) { continue }
    foreach ($p in $i.Property) {
      $v = "$((Get-ItemProperty $k -Name $p -EA SilentlyContinue).$p)"
      if ($v -match 'goodbyedpi|winws|ciadpi|DPIBypass') {
        Remove-ItemProperty -Path $k -Name $p -Force -EA SilentlyContinue
        Say ("  removed autorun : {0}\{1}" -f $k, $p) 'DarkGray'; $removed++
      }
    }
  }

  # 7. browser crypto policy, in case an earlier experiment set it
  foreach ($k in @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKLM:\SOFTWARE\Policies\Google\Chrome')) {
    if ($null -ne (Get-ItemProperty $k -EA SilentlyContinue).PostQuantumKeyAgreementEnabled) {
      Remove-ItemProperty -Path $k -Name 'PostQuantumKeyAgreementEnabled' -Force -EA SilentlyContinue
      Say ("  reverted policy : {0}" -f $k) 'DarkGray'; $removed++
    }
  }

  Start-Sleep 2
  Say ("Purge complete - {0} item(s) removed." -f $removed) $(if ($removed -gt 0) { 'Green' } else { 'DarkGray' })
  Log "purge removed $removed items"
  return $removed
}

# =====================================================================
#  UNELEVATED PARENT: elevate -> verify in browser -> report
# =====================================================================
if (-not (IsAdmin)) {

  if ($ScriptArgs -match '/uninstall') {
    Head 'UNINSTALL - administrator rights required'
    $runId = [guid]::NewGuid().ToString('N')
    Remove-Item $DoneFile -Force -EA SilentlyContinue
    try {
      Start-Process -FilePath $Self -ArgumentList "/uninstall-elevated /run:$runId $ScriptArgs" -Verb RunAs -EA Stop
      Say 'Removing...' 'DarkGray'
      $deadline = (Get-Date).AddMinutes(5)
      while ((Get-Date) -lt $deadline) {
        Start-Sleep 2
        if (Test-Path $DoneFile) {
          $d = (Get-Content $DoneFile -Raw -EA SilentlyContinue)
          if ("$d" -like "$runId*") { break }
        }
      }
      Say 'Everything removed.' 'Green'
    } catch { Say 'Elevation declined. Nothing was changed.' 'Yellow' }
    Remove-Item $CandFile, $BaseFile, $DoneFile -Force -EA SilentlyContinue
    Say ''; Read-Host 'Press Enter to close'; exit 0
  }

  Head 'DPI BYPASS DEPLOYER  (idempotent: purge, then fresh install)'
  Say "Install location : $InstallDir"
  Say "This PC          : $env:COMPUTERNAME  ($env:USERNAME)"
  Say "Windows          : $([Environment]::OSVersion.Version)  $(if([Environment]::Is64BitOperatingSystem){'x64'}else{'x86'})"
  Say ''
  Say 'Every run removes any previous install first, so re-running is safe.' 'DarkGray'
  Say 'Your connection will drop briefly while the bypass is replaced.' 'DarkGray'

  $browser = Find-Browser
  Say ("Browser for verification: " + $(if ($browser) { Split-Path $browser -Leaf } else { 'none found' })) 'DarkGray'
  Remove-Item $CandFile, $BaseFile, $DoneFile -Force -EA SilentlyContinue

  $childBase = '/child'
  if ($ScriptArgs -match '/allow-defender-exclusion') { $childBase += ' /allow-defender-exclusion' }
  if ($ScriptArgs -match '/purge-extras') { $childBase += ' /purge-extras' }

  $state = $null
  $browserAfter = -1
  $pick = 0
  $maxTries = 4

  $shownLines = 0
  for ($try = 0; $try -lt $maxTries; $try++) {
    Head ("STEP 1/3  Purge + install + auto-tune (administrator)" + $(if ($pick -gt 0) { " - attempt $($try+1)" } else { '' }))
    Say 'A UAC prompt will appear - please approve it.' 'Yellow'

    $runId = [guid]::NewGuid().ToString('N')
    Remove-Item $DoneFile -Force -EA SilentlyContinue
    $a = "$childBase /run:$runId"
    if ($pick -gt 0) { $a = "$a /pick:$pick" }
    try {
      Start-Process -FilePath $Self -ArgumentList $a -Verb RunAs -EA Stop
    } catch {
      Say ''
      Say 'Elevation was declined or failed - nothing has been installed.' 'Red'
      Say ''; Read-Host 'Press Enter to close'; exit 1
    }

    # Poll a sentinel file instead of waiting on the process tree, and mirror the
    # elevated log so this window shows progress rather than looking frozen.
    Say 'Working (this takes a few minutes - screening up to 12 strategies)...' 'DarkGray'
    $deadline = (Get-Date).AddMinutes(25)
    $done = $null
    $shownLines = 0
    while ((Get-Date) -lt $deadline) {
      Start-Sleep 3
      if (Test-Path $LogFile) {
        $lines = @(Get-Content $LogFile -EA SilentlyContinue)
        if ($lines.Count -lt $shownLines) { $shownLines = 0 }   # log recreated by purge
        for ($i = $shownLines; $i -lt $lines.Count; $i++) { Say ('   ' + $lines[$i]) 'DarkGray' }
        $shownLines = $lines.Count
      }
      if (Test-Path $DoneFile) {
        $d = ''
        try { $d = (Get-Content $DoneFile -Raw -EA SilentlyContinue).Trim() } catch { }
        if ($d -like "$runId*") { $done = $d; break }
      }
    }
    if (-not $done) {
      Say ''
      Say 'The elevated phase did not report completion within 25 minutes.' 'Red'
      Say "Check the log: $LogFile" 'Red'
      Say ''; Read-Host 'Press Enter to close'; exit 1
    }
    Say ("Elevated phase finished: {0}" -f ($done -replace "^$runId\s*", '')) 'Green'

    $state = $null
    if (Test-Path $StateFile) { $state = Get-Content $StateFile -Raw | ConvertFrom-Json }
    if (-not $state -or -not $state.Installed) {
      $reason = if ($state) { "$($state.Reason)" } else { 'unknown' }
      Say ''
      if ($reason -eq 'nothing-sni-blocked') {
        Say 'Nothing on this network is SNI-blocked, so nothing was installed.' 'Green'
      } else {
        Say "Install did not complete (reason: $reason). See the log:" 'Red'
        Say "  $LogFile" 'Red'
      }
      Say ''; Read-Host 'Press Enter to close'; exit 1
    }

    if (-not $browser) { Say 'No browser found - skipping browser validation.' 'Yellow'; break }

    Head 'STEP 2/3  Verifying in a real browser (unelevated)'
    # Only a port-443 host is browsable; never probe the 5223 chat host.
    $probeHost = 'store.steampowered.com'
    if ($state.Tuned) {
      $web = @($state.Tuned -split ',' | Where-Object { $_ -match ':443$' } | ForEach-Object { ($_ -split ':')[0] })
      if ($web.Count -gt 0) { $probeHost = $web[0] }
    }
    Say ("Strategy under test : {0}" -f $state.Args) 'White'
    Start-Sleep 3

    # Validate the harness before trusting it. A broken check must never be
    # read as a failed strategy, or it would downgrade a working config.
    Say '  control : https://www.google.com/ ...' 'DarkGray'
    $ctlBytes = Test-Browser $browser 'https://www.google.com/'
    if ($ctlBytes -le 20000) {
      Say ("  browser check INCONCLUSIVE (control returned {0} bytes)" -f $ctlBytes) 'Yellow'
      Say '  Keeping this strategy. Open a blocked site yourself to confirm.' 'Yellow'
      $browserAfter = -1
      break
    }
    Say ("  control : OK ({0:N0} bytes)" -f $ctlBytes) 'DarkGray'
    Say ("  target  : https://{0}/ ..." -f $probeHost) 'DarkGray'
    $browserAfter = Test-Browser $browser ('https://' + $probeHost + '/')

    if ($browserAfter -gt 20000) {
      Say ("  RENDERED OK - {0:N0} bytes" -f $browserAfter) 'Green'
      break
    }

    Say ("  BROWSER FAILED - {0} bytes (TLS passed but the page did not load)" -f $browserAfter) 'Yellow'
    $cands = @()
    if (Test-Path $CandFile) { $cands = @(Get-Content $CandFile | Where-Object { $_.Trim() }) }
    if ($pick + 1 -lt $cands.Count -and $try + 1 -lt $maxTries) {
      $pick++
      Say ("  Retrying with the next ranked strategy: {0}" -f $cands[$pick]) 'Yellow'
    } else {
      Say '  No further candidates to try.' 'Red'
      break
    }
  }

  Head 'STEP 3/3  Final state'
  Start-Sleep 2
  $after = Classify
  $wasBlocked = @()
  if ($state.Tuned) { $wasBlocked = @($state.Tuned -split ',' | ForEach-Object { ($_ -split ':')[0] }) }
  $fixed = 0
  foreach ($r in $after) {
    $tag = if (($wasBlocked -contains $r.Host) -and $r.Kind -eq 'OK') { 'FIXED' }
    elseif ($r.Kind -eq 'OK') { 'ok' }
    elseif ($r.Kind -eq 'IP-BLOCKED') { 'needs VPN' }
    else { 'still blocked' }
    if ($tag -eq 'FIXED') { $fixed++ }
    $col = switch ($tag) { 'FIXED' { 'Green' } 'ok' { 'DarkGray' } 'needs VPN' { 'Red' } default { 'Yellow' } }
    Say ("  {0,-18} {1,-42} {2}" -f $r.Name, (Label $r), $tag) $col
  }

  Say ''
  Say ("Strategy        : {0}" -f $state.Args) 'White'
  Say ("Browser verified: {0}" -f $(
      if ($browserAfter -gt 20000) { "yes ($('{0:N0}' -f $browserAfter) bytes)" }
      elseif (-not $browser) { 'no browser installed' }
      elseif ($browserAfter -lt 0) { 'inconclusive - check a site yourself' }
      else { 'NO - see warning above' })) 'White'
  Say ("Services fixed  : {0} of {1} that were blocked" -f $fixed, $wasBlocked.Count) 'White'
  Say ("Autostart       : task '{0}' at boot and at logon, as SYSTEM" -f $TaskName) 'White'
  Say ("Controls        : DPI-Bypass-START / STOP / STATUS on the Desktop") 'White'
  Say ("Log             : {0}" -f $LogFile) 'DarkGray'

  $ipb = @($after | Where-Object Kind -eq 'IP-BLOCKED')
  if ($ipb.Count -gt 0) {
    Say ''
    Say 'STILL BLOCKED - IP null-routed, no DPI tool can reach these:' 'Red'
    $ipb | ForEach-Object { Say ('   - ' + $_.Host) 'Red' }
    Say 'These need a tunnel whose exit IP is not on the blocklist, e.g.' 'Yellow'
    Say 'self-hosted WireGuard on a free VPS in the nearest cloud region.' 'Yellow'
  }
  $stillSni = @($after | Where-Object Kind -eq 'SNI-BLOCKED')
  if ($stillSni.Count -gt 0) {
    Say ''
    Say 'Still SNI-blocked (try another --set-ttl via Task Scheduler):' 'Yellow'
    $stillSni | ForEach-Object { Say ('   - ' + (Label $_)) 'Yellow' }
  }

  Remove-Item $CandFile, $BaseFile, $DoneFile -Force -EA SilentlyContinue
  Say ''
  Say 'Re-run this file any time - it always purges first, so it is safe.' 'DarkGray'
  Say 'To remove everything: Deploy-DPIBypass.cmd /uninstall' 'DarkGray'
  Say ''
  Read-Host 'Press Enter to close'
  exit 0
}

# =====================================================================
#  ELEVATED CHILD
# =====================================================================
$runId = ''
if ($ScriptArgs -match '/run:([0-9a-fA-F]+)') { $runId = $matches[1] }

# Always signal completion to the waiting parent, on every exit path. Without
# this the parent would have no way to know the elevated phase ended.
function Finish([string]$status, [int]$code) {
  if ($runId) {
    try { "$runId $status" | Set-Content $DoneFile -Encoding ascii -Force } catch { }
  }
  Log "finish: $status"
  Start-Sleep 3
  exit $code
}

if ($ScriptArgs -match '/uninstall') {
  Head 'Removing everything'
  $n = Purge-OldSetup
  Say ''
  Say 'All components removed. Nothing is installed.' 'Green'
  Start-Sleep 4
  Finish 'uninstalled' 0
}

Head 'Elevated: purge, then install'
Log '--- deploy start ---'

$pickIdx = 0
if ($ScriptArgs -match '/pick:(\d+)') { $pickIdx = [int]$matches[1] }

# ---- PURGE FIRST: guarantees a clean, repeatable starting point ----
$null = Purge-OldSetup

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
Set-Content $StateFile '{"Installed":false,"Reason":"incomplete"}' -Encoding utf8

# ---- download ------------------------------------------------------
$zip = Join-Path $InstallDir 'goodbyedpi.zip'
$url = $PinnedUrl
try {
  $rel = Invoke-RestMethod -Uri $ApiUrl -Headers @{ 'User-Agent' = 'dpibypass' } -TimeoutSec 20
  $asset = $rel.assets | Where-Object { $_.name -match '\.zip$' } | Select-Object -First 1
  if ($asset) { $url = $asset.browser_download_url; Say "Latest release: $($rel.tag_name)" 'DarkGray' }
} catch { Say 'GitHub API unavailable, using pinned 0.2.2 release.' 'DarkGray' }

Say "Downloading: $url" 'DarkGray'
try { Invoke-WebRequest -Uri $url -OutFile $zip -TimeoutSec 300 -UseBasicParsing }
catch {
  Say "Download failed: $($_.Exception.Message)" 'Red'
  Log "download failed: $($_.Exception.Message)"
  @{ Installed = $false; Reason = 'download-failed' } | ConvertTo-Json | Set-Content $StateFile -Encoding utf8
  Finish 'download-failed' 1
}
$sha = (Get-FileHash $zip -Algorithm SHA256).Hash
Say ("Downloaded {0:N0} bytes  SHA256={1}" -f (Get-Item $zip).Length, $sha) 'DarkGray'
Log "downloaded $url sha256=$sha"

# ---- extract (antivirus often flags DPI tools) ---------------------
try { Expand-Archive -Path $zip -DestinationPath $BinDir -Force }
catch {
  Say ''
  Say 'EXTRACTION BLOCKED - most likely Microsoft Defender quarantined it.' 'Red'
  Say "Reason: $($_.Exception.Message)" 'DarkGray'
  if ($ScriptArgs -match '/allow-defender-exclusion') {
    Say "Adding a Defender exclusion for $InstallDir as requested." 'Yellow'
    try {
      Add-MpPreference -ExclusionPath $InstallDir -EA Stop
      Start-Sleep 3
      Expand-Archive -Path $zip -DestinationPath $BinDir -Force
      Say 'Exclusion added, extraction succeeded.' 'Green'
      Log 'defender exclusion added'
    } catch {
      Say "Still failed: $($_.Exception.Message)" 'Red'
      @{ Installed = $false; Reason = 'defender-blocked' } | ConvertTo-Json | Set-Content $StateFile -Encoding utf8
      Finish 'defender-blocked' 1
    }
  } else {
    Say 'These tools are flagged as "potentially unwanted" because they alter' 'Yellow'
    Say 'packets. That is expected, but your antivirus settings will not be' 'Yellow'
    Say 'changed without consent. To proceed, re-run as:' 'Yellow'
    Say '    Deploy-DPIBypass.cmd /allow-defender-exclusion' 'White'
    @{ Installed = $false; Reason = 'defender-blocked' } | ConvertTo-Json | Set-Content $StateFile -Encoding utf8
    Finish 'defender-blocked' 1
  }
}

$arch = if ([Environment]::Is64BitOperatingSystem) { 'x86_64' } else { 'x86' }
$exe = Get-ChildItem $BinDir -Recurse -Filter 'goodbyedpi.exe' |
Where-Object { $_.DirectoryName -match [regex]::Escape($arch) } | Select-Object -First 1
if (-not $exe) { $exe = Get-ChildItem $BinDir -Recurse -Filter 'goodbyedpi.exe' | Select-Object -First 1 }
if (-not $exe) {
  Say 'goodbyedpi.exe missing after extraction (antivirus may have removed it).' 'Red'
  @{ Installed = $false; Reason = 'exe-missing' } | ConvertTo-Json | Set-Content $StateFile -Encoding utf8
  Finish 'exe-missing' 1
}
$exePath = $exe.FullName
$workDir = $exe.DirectoryName
Say "Binary: $exePath" 'DarkGray'

function Start-Gd([string]$a) {
  Get-Process goodbyedpi -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue
  Start-Sleep 2
  try {
    $p = Start-Process -FilePath $exePath -ArgumentList $a -WorkingDirectory $workDir -PassThru -WindowStyle Hidden
    Start-Sleep 5
    if ($p.HasExited) { return $null }
    return $p
  } catch { return $null }
}

# Tie-break order. PowerShell 5's Sort-Object is not stable, so equal scores
# must be ordered explicitly or the winner is arbitrary. Mid-range TTLs first:
# too low expires before the filter, too high reaches the real server.
$prefOrder = @('--set-ttl 4', '--set-ttl 3', '--set-ttl 5', '--set-ttl 2', '--set-ttl 6',
  '--auto-ttl', '--set-ttl 7', '--set-ttl 8', '--wrong-seq', '--native-frag', '-5', '-1')
function PrefRank([string]$a) {
  for ($i = 0; $i -lt $prefOrder.Count; $i++) { if ($a -like ('*' + $prefOrder[$i] + '*')) { return $i } }
  return 999
}

$baseStrategies = @()
foreach ($ttl in 2..8) { $baseStrategies += "-f 2 -e 2 --set-ttl $ttl --reverse-frag" }
$baseStrategies += '-f 2 -e 2 --auto-ttl --reverse-frag'
$baseStrategies += '-f 2 -e 2 --wrong-seq --reverse-frag'
$baseStrategies += '-e 2 --native-frag --reverse-frag'
$baseStrategies += '-5'
$baseStrategies += '-1'
$candidates = @($baseStrategies | ForEach-Object { "$_ $ExtraPorts" })

# ---- choose a strategy --------------------------------------------
$ranked = @()
$best = $null
$tuneHosts = @()
$ipBlocked = @()

if ($pickIdx -gt 0 -and (Test-Path $CandFile)) {
  $ranked = @(Get-Content $CandFile | Where-Object { $_.Trim() })
  if ($ranked.Count -gt $pickIdx) {
    $best = $ranked[$pickIdx]
    Say ''
    Say ("Parent asked for candidate #{0} after a failed browser test:" -f $pickIdx) 'Yellow'
    Say "  $best" 'Yellow'
    Log "pick=$pickIdx -> $best"
  }
  if (Test-Path $BaseFile) {
    $tuneHosts = @(Get-Content $BaseFile | Where-Object { $_ -notmatch '^#' -and $_.Trim() })
  }
}

if (-not $best) {
  Say ''
  Say 'Measuring a clean baseline (nothing is running after the purge)...' 'White'
  $baseline = Classify
  $tuneHosts = @($baseline | Where-Object Kind -eq 'SNI-BLOCKED' | ForEach-Object { "$($_.Host):$($_.Port)" })
  $ipBlocked = @($baseline | Where-Object Kind -eq 'IP-BLOCKED' | ForEach-Object { $_.Host })
  foreach ($b in $baseline) {
    $col = switch ($b.Kind) { 'OK' { 'DarkGray' } 'SNI-BLOCKED' { 'Yellow' } default { 'Red' } }
    Say ("  {0,-42} {1}" -f (Label $b), $b.Kind) $col
  }
  Log ("baseline sni=[{0}] ip=[{1}]" -f ($tuneHosts -join ' '), ($ipBlocked -join ' '))
  $tuneHosts | Set-Content $BaseFile -Encoding ascii

  if ($tuneHosts.Count -eq 0) {
    Say ''
    Say 'Nothing is SNI-blocked here, so there is nothing to install.' 'Green'
    if ($ipBlocked.Count -gt 0) { Say ('IP null-routed (need a VPN): ' + ($ipBlocked -join ', ')) 'Red' }
    @{ Installed = $false; Reason = 'nothing-sni-blocked' } | ConvertTo-Json | Set-Content $StateFile -Encoding utf8
    Finish 'nothing-sni-blocked' 0
  }

  # Always keep the non-443 targets (Riot chat on 5223) in the screening set.
  # Taking a plain "first 6" would drop the chat host, so a strategy could
  # score a perfect pass while the friends/party list stayed broken.
  $nonWeb = @($tuneHosts | Where-Object { $_ -notmatch ':443$' })
  $webOnly = @($tuneHosts | Where-Object { $_ -match ':443$' })
  $slots = [Math]::Max(1, 6 - $nonWeb.Count)
  $tuneHosts = @($nonWeb) + @($webOnly | Select-Object -First $slots)
  Say ''
  Say ('Screening strategies against: ' + ($tuneHosts -join ', ')) 'DarkGray'
  Say 'Screening strategies (TLS handshake on the real ports):' 'White'
  $passing = @()
  foreach ($cand in $candidates) {
    $proc = Start-Gd $cand
    if (-not $proc) { Say ("  {0,-58} unsupported" -f $cand) 'DarkGray'; continue }
    $hit = 0
    foreach ($hp in $tuneHosts) {
      $parts = $hp -split ':'
      $pp = if ($parts.Count -gt 1) { [int]$parts[1] } else { 443 }
      if (Test-Tls $parts[0] $pp 6000) { $hit++ }
    }
    $ctlOk = 0
    foreach ($c in $Controls) { if (Test-Tls $c 443 6000) { $ctlOk++ } }
    try { $proc.Kill() } catch { }
    $clean = ($ctlOk -eq $Controls.Count)
    Say ("  {0,-58} {1}/{2} unblocked, controls {3}/{4}" -f $cand, $hit, $tuneHosts.Count, $ctlOk, $Controls.Count) `
    $(if ($hit -gt 0 -and $clean) { 'Green' } else { 'DarkGray' })
    Log "screen '$cand' hit=$hit/$($tuneHosts.Count) ctl=$ctlOk"
    if ($hit -gt 0 -and $clean) { $passing += [pscustomobject]@{ Args = $cand; Hit = $hit } }
  }
  Get-Process goodbyedpi -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue

  if ($passing.Count -eq 0) {
    Say ''
    Say 'No strategy improved anything on this network.' 'Red'
    Say 'The block here is probably not SNI-based - you need a tunnel/VPN.' 'Yellow'
    Log 'screening found nothing'
    @{ Installed = $false; Reason = 'no-working-strategy' } | ConvertTo-Json | Set-Content $StateFile -Encoding utf8
    Finish 'no-working-strategy' 1
  }

  $ranked = @($passing |
    Sort-Object -Property @{Expression = { $_.Hit }; Descending = $true },
    @{Expression = { PrefRank $_.Args }; Descending = $false } |
    ForEach-Object { $_.Args })
  $ranked | Set-Content $CandFile -Encoding ascii
  $best = $ranked[0]
  Say ''
  Say ("{0} strategies work. Ranked:" -f $ranked.Count) 'White'
  for ($i = 0; $i -lt $ranked.Count; $i++) { Say ("  [{0}] {1}" -f $i, $ranked[$i]) 'DarkGray' }
}

# ---- install ------------------------------------------------------
Say ''
Say "Applying: $best" 'Green'
Log "applying: $best"

# Register the task first, then launch THROUGH the scheduler. Starting the
# long-lived process directly from here would make it a descendant of this
# elevated shell, which is what hung the parent before, and it also would not
# match how the process is started at boot.
$taskOk = $false
try {
  $act = New-ScheduledTaskAction -Execute $exePath -Argument $best -WorkingDirectory $workDir
  $trg = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -AtLogOn))
  $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
  $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew
  Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trg -Principal $pri -Settings $set -Force | Out-Null
  Say ("Autostart task '{0}' registered ({1})." -f $TaskName, (Get-ScheduledTask -TaskName $TaskName).State) 'Green'
  Log 'task registered'
  $taskOk = $true
} catch {
  Say "Task registration failed: $($_.Exception.Message)" 'Yellow'
  Log "task failed: $($_.Exception.Message)"
}

$running = $false
if ($taskOk) {
  Start-ScheduledTask -TaskName $TaskName -EA SilentlyContinue
  for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep 2
    if (Get-Process goodbyedpi -EA SilentlyContinue) { $running = $true; break }
  }
}
if (-not $running) {
  Say 'Scheduler did not start it; launching directly as a fallback.' 'Yellow'
  Log 'task start failed, direct fallback'
  try {
    $null = Start-Process -FilePath $exePath -ArgumentList $best -WorkingDirectory $workDir -WindowStyle Hidden
    Start-Sleep 5
    $running = [bool](Get-Process goodbyedpi -EA SilentlyContinue)
  } catch { }
}
$pid1 = (Get-Process goodbyedpi -EA SilentlyContinue | Select-Object -First 1).Id
Say ("Bypass running: {0}  pid={1}" -f $running, $pid1) $(if ($running) { 'Green' } else { 'Red' })
Log "running=$running pid=$pid1"

# ---- desktop controls (all users only, so no duplicates appear) ----
$desk = [Environment]::GetFolderPath('CommonDesktopDirectory')
@"
@echo off
title Start DPI Bypass
powershell -NoProfile -Command "Start-Process schtasks -Verb RunAs -ArgumentList '/Run','/TN','$TaskName'"
echo Starting... check with DPI-Bypass-STATUS.cmd
timeout /t 3 >nul
"@ | Out-File (Join-Path $desk 'DPI-Bypass-START.cmd') -Encoding ascii
@"
@echo off
title Stop DPI Bypass
powershell -NoProfile -Command "Start-Process taskkill -Verb RunAs -ArgumentList '/IM','goodbyedpi.exe','/F'"
echo Stopping...
timeout /t 3 >nul
"@ | Out-File (Join-Path $desk 'DPI-Bypass-STOP.cmd') -Encoding ascii
@"
@echo off
title DPI Bypass Status
tasklist | findstr /i goodbyedpi >nul && (echo BYPASS: RUNNING) || (echo BYPASS: NOT RUNNING)
echo.
curl.exe -s -o nul -w "store.steampowered.com -> HTTP %%{http_code}\n" --max-time 10 https://store.steampowered.com/
curl.exe -s -o nul -w "auth.riotgames.com     -> HTTP %%{http_code}\n" --max-time 10 https://auth.riotgames.com/
echo.
echo Riot friends/party list uses port 5223, not 443:
powershell -NoProfile -Command "$c=New-Object Net.Sockets.TcpClient;try{$c.Connect('jp1.chat.si.riotgames.com',5223);$s=New-Object Net.Security.SslStream($c.GetStream(),$false,([Net.Security.RemoteCertificateValidationCallback]{$true}));$s.AuthenticateAsClient('jp1.chat.si.riotgames.com');if($s.IsAuthenticated){'chat 5223              -> OK'}else{'chat 5223              -> FAILED'}}catch{'chat 5223              -> BLOCKED'}finally{$c.Dispose()}"
echo.
pause
"@ | Out-File (Join-Path $desk 'DPI-Bypass-STATUS.cmd') -Encoding ascii
Say "Desktop controls written to: $desk" 'DarkGray'

Remove-Item $zip -Force -EA SilentlyContinue
@{ Installed = $true; Args = $best; Exe = $exePath; Task = $TaskName; Sha256 = $sha
  Tuned = ($tuneHosts -join ','); IpBlocked = ($ipBlocked -join ','); PickIndex = $pickIdx
  When = (Get-Date).ToString('s')
} | ConvertTo-Json | Set-Content $StateFile -Encoding utf8
Log "--- deploy ok: $best ---"
Say ''
Say 'Elevated phase complete - returning for browser verification.' 'Green'
Finish 'installed' 0
