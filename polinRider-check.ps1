<#
.SYNOPSIS
  AOT security check for the "PolinRider" developer-worm (Defender: Trojan:NPM/PolinRider.SG).

.DESCRIPTION
  READ-ONLY. This script changes, deletes, stops or uploads NOTHING. It does not need admin rights.
  Full scan of %USERPROFILE% + every fixed drive, parallelized across all CPU cores.
  Each step prints its findings immediately as it finishes.

    PASS     = no indicator found
    REVIEW   = only warnings (send the report to IT so they can confirm)
    INFECTED = at least one critical indicator (stop using npm / VS Code / dev servers, disconnect, call IT)

  It never opens or prints passwords, tokens or the contents of the malware's credential dumps;
  only file names, paths, sizes and dates are reported.

.USAGE
  Right-click > "Run with PowerShell", or in PowerShell:
      powershell -ExecutionPolicy Bypass -File .\PolinRider-Check.ps1
  Options:
      -NoGit          skip checking git branches of local repositories (rarely needed)
      -ExtraPaths     additional folders to scan, e.g. -ExtraPaths 'D:\code','E:\work'
  The report is saved to your Desktop: PolinRider-Check-<COMPUTER>-<date>.txt
#>
[CmdletBinding()]
param([switch]$NoGit, [string[]]$ExtraPaths = @())

$ErrorActionPreference = 'SilentlyContinue'
$ScriptVersion = '1.5 (2026-11-30)'
# 1.5: full scan is parallelised across every CPU core with RunspacePool. Each step prints
#      its findings in red as it completes. Output path shown at the top.
# 1.2: adds the BSC payload wallet (0x9bc1...4509), the stage-2 BSC tx hash, the publicly-known
#      related C2 IPs from the StepSecurity/SafeDep November wave, and the known forged-commit SHAs.
# 1.1: never executes npm; adds first-infection marker, 'jsbot' switch, older-variant wallet,
#      'node -e global.i=' launcher checks.
$started = Get-Date

# ---------------- output file (shown upfront) ----------------
$desk = [Environment]::GetFolderPath('Desktop'); if (-not $desk) { $desk = $env:USERPROFILE }
$outFile = Join-Path $desk ("PolinRider-Check-{0}-{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmm'))
$jsonFile = $outFile -replace '\.txt$', '.json'

# ---------------- indicators (markers stored base64-encoded so this script is not itself flagged) --------------
$Markers = @('Z2xvYmFsLm89Jzgt','Z2xvYmFsLmk9Jzgt','LypSUzI2MTAwMyov','LypDMjYwNQ==','LypDMjUwNg==','XyRfNmE1ZQ==','XyRfNTc1NQ==',
             'XyRfY2RkNg==','XyRfOGU1YQ==','XyRfNjA5Yg==','NTk2ZGNjOWZkYTg3NTMwOWZmODVlYmEwOWNmNWE5N2Q=',
             'MHgwN2IyYmYzZDZiMDgxMzE4NDg5MTA3ZDk2ZDU5MjgwNzgzZTA4MTAw','OGwlU2xqbD5KPlU2MU8sbg==','fWFZPF9vLSlMTnQoJFslXw==',
             'LWV2YWwnO2dsb2JhbC5pPQ==','OC1oaG4=','UmVxdWVzdC5fVj0nOC0=',
             'MzNmZjNlZGFmNTVhOGUwM2RjYmM3Y2I0MGQ0OThhNDk=','Z2xvYmFsLnI9cmVxdWlyZTtnbG9iYWwubT1tb2R1bGU7',
             'MHg5YmMxMzU1MzQ0YjU0ZGVkZjNlNDQyOTY5MTZlZDE1NjUzODQ0NTA5','MHg4NmZhNGIzYzE1Y2VmMjk1MTBjMDI0ODVkMDE5NTVlMmZlM2EyYmUwZDFmZjIzNTc3MDI4Y2YyNzIzNDdiYjIx',
             'U2VjLVY6IEE4','Z2xvYmFsWychJ10=','L3RtcC8uJHM=') |
           ForEach-Object { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) }
$ForgedCommits = @('1e774bb3b43361e0a91365149380b045c392f968','97e180f84e24964be92283c74ab917c002c0a9b9',
                   'b383d987cf73f27b76f2018b79b4aae6a5b4f736','8f57142a8480e1d3c9f584b2d3ba2f7ef80c1512',
                   'c26bf06c','5684075d','a35e32b6','ad56525',
                   'a99501aa','324640690e8ca92c24f31bd15525f3da1f166ded','26db5e50')
$C2IPs      = @('95.135.181.15','2.56.123.203','181.214.149.147','181.214.149.148','166.0.106.182',
                '95.135.181.84','95.135.181.151','103.179.143.219','23.27.13.72','166.88.134.75')
$ChainHosts = @('ethereum-rpc.publicnode.com','eth.drpc.org','eth-mainnet.public.blastapi.io','rpc.mevblocker.io','bsc-dataseed.binance.org','bsc-rpc.publicnode.com')
$DefenderNames = 'PolinRider|Commando\.A|ShaiHulud'
$ConfigNameRx  = '(^|\.)(next|webpack|postcss|vite|tailwind|jest|rollup|snowpack|babel|nuxt|svelte|astro|metro|karma|webpack\.prod|webpack\.dev|app|vitest)\.config\.(js|mjs|cjs|ts|mts|cts)$|^\.eslintrc\.(js|cjs)$|^gulpfile\.js$|^gruntfile\.js$'
$SkipDirRx     = '\\(node_modules|\.git|\.next|\.nuxt|dist|build|out|\.turbo|\.cache|\.venv|venv|__pycache__|target|bin|obj|Windows|Program Files|Program Files \(x86\)|ProgramData|\$Recycle\.Bin|System Volume Information|AppData|Incident-Evidence[^\\]*|Incident-Quarantine[^\\]*)$'

# Parallel jobs = one per CPU core, min 4, max 16.
$Jobs = [Math]::Max(4, [Math]::Min(16, [Environment]::ProcessorCount))

$Findings = New-Object System.Collections.Generic.List[object]
$ReportedCount = 0
function Add-Finding($Severity, $Check, $Detail, $Path = '', $When = '') {
  $Findings.Add([pscustomobject]@{ Severity = $Severity; Check = $Check; Detail = $Detail; Path = $Path; When = $When })
}
function Test-Markers([string]$text) { $Markers | Where-Object { $text.Contains($_) } }
function Read-Text($p) { try { [IO.File]::ReadAllText($p) } catch { $null } }
function Say($msg, $color = 'Gray') { Write-Host $msg -ForegroundColor $color }

function Report-Step($label) {
  $total = $Findings.Count
  if ($total -gt $script:ReportedCount) {
    $new = $total - $script:ReportedCount
    Write-Host (">>> $new new finding(s) in $label`:") -ForegroundColor Red
    for ($i = $script:ReportedCount; $i -lt $total; $i++) {
      $f = $Findings[$i]
      $col = switch ($f.Severity) { 'CRITICAL' { 'Red' } 'WARNING' { 'Yellow' } default { 'Cyan' } }
      $detail = $f.Detail; if ($detail.Length -gt 140) { $detail = $detail.Substring(0, 140) + '...' }
      Write-Host ("    [{0}] {1}: {2}" -f $f.Severity, $f.Check, $detail) -ForegroundColor $col
      if ($f.Path) { Write-Host "        path: $($f.Path)" -ForegroundColor DarkGray }
      if ($f.When) { Write-Host "        time: $($f.When)" -ForegroundColor DarkGray }
    }
  } else {
    Write-Host "    (clean)" -ForegroundColor Green
  }
  $script:ReportedCount = $total
}

Say "AOT PolinRider check $ScriptVersion  -  $env:COMPUTERNAME / $env:USERNAME  -  $(Get-Date -Format 'yyyy-MM-dd HH:mm')" 'Cyan'
Say "Read-only scan. Nothing is changed." 'Green'
Say "Report will be saved to: $outFile" 'Cyan'
Say "                         $jsonFile" 'Cyan'
Say "Parallel jobs: $Jobs. Full scan of `$USERPROFILE + every fixed drive. Each step prints findings as it finishes." 'Cyan'

# ---------------- 1. Microsoft Defender history ----------------
Say "`n[1/11] Defender detection history..." 'White'
$dets = @(Get-MpThreatDetection)
$threats = @(Get-MpThreat)
foreach ($t in $threats) {
  if ($t.ThreatName -match $DefenderNames) {
    $sev = 'CRITICAL'
    Add-Finding $sev 'Defender' "Threat recorded: $($t.ThreatName) (ID $($t.ThreatID), active=$($t.IsActive))"
    $mine = $dets | Where-Object { $_.ThreatID -eq $t.ThreatID } | Sort-Object InitialDetectionTime
    if ($mine) {
      Add-Finding $sev 'Defender' ("{0} detections, first {1}, last {2}" -f $mine.Count, $mine[0].InitialDetectionTime, $mine[-1].InitialDetectionTime)
      $mine | Select-Object -First 3 | ForEach-Object {
        $res = (($_.Resources -join ' | ') -replace "_sign='[^']+'", "_sign='<removed>'")
        if ($res.Length -gt 300) { $res = $res.Substring(0, 300) + '...' }
        Add-Finding 'INFO' 'Defender sample' $res '' $_.InitialDetectionTime
      }
    }
  }
}
try {
  $ev = Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 5000 -ErrorAction Stop |
        Where-Object { $_.Id -in 1116, 1117 -and ($_.Message -match $DefenderNames -or (Test-Markers $_.Message)) }
  if ($ev) {
    $ev = $ev | Sort-Object TimeCreated
    Add-Finding 'CRITICAL' 'Defender log' ("{0} malware events (1116/1117), first {1}, last {2}" -f $ev.Count, $ev[0].TimeCreated, $ev[-1].TimeCreated)
  }
} catch {}
Report-Step 'Step 1 (Defender)'

# ---------------- 2. Malware working folders ----------------
Say "`n[2/11] Hidden malware folders + infection marker..." 'White'
foreach ($d in "$env:USERPROFILE\.node_module", "$env:USERPROFILE\.node_modules") {
  if (Test-Path -LiteralPath $d) {
    $pj = Read-Text "$d\package.json"
    $looks = ($pj -match 'socket\.io-client' -and $pj -match 'axios')
    $sev = if ($looks) { 'CRITICAL' } else { 'WARNING' }
    $i = Get-Item -LiteralPath $d -Force
    Add-Finding $sev 'Hidden folder' ("exists; package.json lists axios+socket.io-client = $looks") $d $i.CreationTime
  }
}
try {
  $b64User = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($env:USERNAME))
  $marker = Join-Path $env:LOCALAPPDATA ("Temp\" + $b64User)
  if (Test-Path -LiteralPath $marker -PathType Leaf) {
    $raw = (Read-Text $marker).Trim()
    if ($raw -match '^\d{12,14}$') {
      $first = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$raw).LocalDateTime
      Add-Finding 'CRITICAL' 'Infection marker' "backdoor first-run marker found; first infection time = $first" $marker (Get-Item -LiteralPath $marker -Force).CreationTime
    } else {
      Add-Finding 'WARNING' 'Infection marker' "file with the backdoor marker name exists but content is not a timestamp (check manually)" $marker
    }
  }
} catch {}
if ($env:jsbot) { Add-Finding 'WARNING' 'Environment' "environment variable 'jsbot' is set (malware test switch) - report to IT" }
Report-Step 'Step 2 (hidden folders)'

# ---------------- 3. Credential dump folders ----------------
Say "`n[3/11] Credential dump folders..." 'White'
foreach ($root in "$env:USERPROFILE\.npm", "$env:LOCALAPPDATA\npm-cache", "$env:APPDATA\npm-cache") {
  Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object { $_.Name -match '\$' } | ForEach-Object {
    $files = (Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Force | ForEach-Object Name) -join ', '
    Add-Finding 'CRITICAL' 'Credential dump' "malware dump folder (contains: $files) - your saved passwords/tokens were copied. Do NOT open it; give it to IT." $_.FullName $_.CreationTime
  }
}
Report-Step 'Step 3 (credential dumps)'

# ---------------- 4. npm itself (cli.js) ----------------
Say "`n[4/11] npm installations..." 'White'
$npmRoots = @("$env:LOCALAPPDATA\nvm", "$env:APPDATA\nvm", 'C:\nvm4w', "$env:ProgramFiles\nodejs", "${env:ProgramFiles(x86)}\nodejs",
              "$env:APPDATA\npm", "$env:LOCALAPPDATA\Volta", "$env:LOCALAPPDATA\fnm_multishells", "$env:APPDATA\fnm", "$env:USERPROFILE\scoop\apps\nodejs",
              "$env:LOCALAPPDATA\pnpm", "$env:ProgramFiles\Volta") | Where-Object { Test-Path $_ }
foreach ($nodeCmd in @(Get-Command node.exe -All -ErrorAction SilentlyContinue)) {
  try {
    $nd = Split-Path $nodeCmd.Source
    $npmRoots += $nd
    $it = Get-Item -LiteralPath $nd -Force
    if ($it.LinkType -and $it.Target) { $npmRoots += @($it.Target) }
  } catch {}
}
foreach ($j in @('C:\nvm4w\nodejs')) {
  try { $it = Get-Item -LiteralPath $j -Force; if ($it.Target) { $npmRoots += @($it.Target) } } catch {}
}
$npmRoots = $npmRoots | Where-Object { $_ -and (Test-Path $_) }
$seenCli = @{}
foreach ($r in ($npmRoots | Select-Object -Unique)) {
  Get-ChildItem -LiteralPath $r -Recurse -File -Filter 'cli.js' -Force | Where-Object { $_.FullName -match '\\npm\\lib\\cli\.js$' } | ForEach-Object {
    $real = $_.FullName
    if ($seenCli.ContainsKey($real)) { return }; $seenCli[$real] = 1
    $t = Read-Text $real
    $hit = Test-Markers $t
    if ($hit) { Add-Finding 'CRITICAL' 'npm injected' "npm cli.js contains malware (every npm command runs it). Markers: $($hit -join ', ')" $real $_.LastWriteTime }
    elseif ($_.Length -gt 5000) { Add-Finding 'WARNING' 'npm cli.js size' "npm cli.js is $($_.Length) bytes (normal is under 1 KB)" $real $_.LastWriteTime }
  }
}
Report-Step 'Step 4 (npm cli.js)'

# ---------------- 5. IDEs / desktop apps injection ----------------
Say "`n[5/11] VS Code, Cursor, Antigravity, Windsurf, Discord, GitHub Desktop..." 'White'
$appRoots = @("$env:LOCALAPPDATA\Programs", $env:ProgramFiles, ${env:ProgramFiles(x86)}, "$env:LOCALAPPDATA\Discord", "$env:LOCALAPPDATA\DiscordPTB",
              "$env:LOCALAPPDATA\DiscordCanary", "$env:LOCALAPPDATA\GitHubDesktop", "$env:APPDATA\discord") | Where-Object { Test-Path $_ }
$targetRx = '@vscode\\deviceid\\dist\\index\.js$|terminal-suggest\\dist\\terminalSuggestMain\.js$|discord_desktop_core\\index\.js$|GitHubDesktop\\app-[^\\]+\\resources\\app\\main\.js$'
foreach ($r in $appRoots) {
  Get-ChildItem -LiteralPath $r -Recurse -File -Force -Include 'index.js', 'terminalSuggestMain.js', 'main.js' | Where-Object { $_.FullName -match $targetRx } | ForEach-Object {
    $hit = Test-Markers (Read-Text $_.FullName)
    if ($hit) { Add-Finding 'CRITICAL' 'App injected' "application file contains malware (runs whenever the app opens). Markers: $($hit -join ', ')" $_.FullName $_.LastWriteTime }
  }
}
foreach ($h in "$env:APPDATA\Code\User\History", "$env:APPDATA\Cursor\User\History", "$env:APPDATA\Code - Insiders\User\History") {
  if (Test-Path $h) {
    Get-ChildItem -LiteralPath $h -Recurse -File -Force | Where-Object { $_.Length -lt 3MB } | ForEach-Object {
      $hit = Test-Markers (Read-Text $_.FullName)
      if ($hit) { Add-Finding 'WARNING' 'Editor history' "editor saved a copy of an infected file (shows when infection was present)" $_.FullName $_.LastWriteTime }
    }
  }
}
Report-Step 'Step 5 (apps + editor history)'

# ---------------- 6. Running processes ----------------
Say "`n[6/11] Running processes..." 'White'
$procs = Get-CimInstance Win32_Process
foreach ($p in $procs) {
  $cl = [string]$p.CommandLine
  if ($p.Name -eq 'node.exe' -and $cl -match '^"?[^"]*node(\.exe)?"?\s+-\s*$') { Add-Finding 'CRITICAL' 'Process' "node running a hidden script from stdin ('node -') - typical of the backdoor (PID $($p.ProcessId))" $p.ExecutablePath $p.CreationDate }
  if ($cl -match 'Get-Clipboard') {
    $par = $procs | Where-Object ProcessId -eq $p.ParentProcessId
    if ($par.Name -match 'node|cmd') { Add-Finding 'CRITICAL' 'Process' "clipboard being read by a script (PID $($p.ProcessId), parent $($par.Name) $($par.ProcessId))" '' $p.CreationDate }
  }
  if ($cl -match 'urlopen' -and $cl -match 'exec\(') { Add-Finding 'CRITICAL' 'Process' "python download-and-execute command running (PID $($p.ProcessId))" '' $p.CreationDate }
  if ($p.Name -match '^node(\.exe)?$' -and $cl -match "global\.i='|global\.r=require") { Add-Finding 'CRITICAL' 'Process' "node running an inline malware stage ('node -e global.i=...') (PID $($p.ProcessId))" $p.ExecutablePath $p.CreationDate }
  if ($cl -match 'npm root -g -skipwarn|install axios socket\.io-client -skipwarn|-skipwarn') { Add-Finding 'CRITICAL' 'Process' "malware helper command running: $($cl.Substring(0,[Math]::Min(150,$cl.Length)))" '' $p.CreationDate }
}
Report-Step 'Step 6 (processes)'

# ---------------- 7. Network ----------------
Say "`n[7/11] Network connections and DNS cache..." 'White'
Get-NetTCPConnection | Where-Object { $C2IPs -contains $_.RemoteAddress } | ForEach-Object {
  $pn = ($procs | Where-Object ProcessId -eq $_.OwningProcess).Name
  Add-Finding 'CRITICAL' 'Network' "connection to attacker server $($_.RemoteAddress):$($_.RemotePort) [$($_.State)] by $pn (PID $($_.OwningProcess))" '' $_.CreationTime
}
$dns = Get-DnsClientCache | Where-Object { $e = $_.Entry; ($ChainHosts | Where-Object { $e -like "*$_*" }) -or ($C2IPs -contains $_.Data) }
foreach ($d in $dns) { Add-Finding 'WARNING' 'DNS cache' "recently looked up $($d.Entry) -> $($d.Data) (blockchain node used by the malware loader; OK only if you work with crypto/blockchain)" }
Report-Step 'Step 7 (network)'

# ---------------- 8. npm debug logs ----------------
Say "`n[8/11] npm logs..." 'White'
foreach ($l in "$env:LOCALAPPDATA\npm-cache\_logs", "$env:USERPROFILE\npm-cache\_logs", "$env:APPDATA\npm-cache\_logs", 'C:\npm-cache\_logs') {
  Get-ChildItem -LiteralPath $l -File -Filter '*.log' -Force | ForEach-Object {
    $t = Read-Text $_.FullName
    if ($t -match '-skipwarn') {
      $cwd = ([regex]::Match($t, 'verbose cwd (.+)')).Groups[1].Value.Trim()
      Add-Finding 'CRITICAL' 'npm log' "malware ran 'npm ... -skipwarn' from folder: $cwd" $_.FullName $_.LastWriteTime
    }
  }
}
Report-Step 'Step 8 (npm logs)'

# ---------------- 9. Project files (config files with hidden code) — PARALLEL ----------------
Say "`n[9/11] Scanning project folders for infected config files (PARALLEL, $Jobs workers)..." 'White'
$scanRoots = @($env:USERPROFILE) + $ExtraPaths
Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\$' -and $_.Free -ne $null } | ForEach-Object {
  $drv = $_.Root
  try { if ((New-Object IO.DriveInfo $drv).DriveType -eq 'Fixed') { $scanRoots += $drv } } catch {}
}
$scanRoots = $scanRoots | Where-Object { Test-Path $_ } | Select-Object -Unique
Say "      scanning: $($scanRoots -join ', ')" 'DarkGray'
$selfPath = $MyInvocation.MyCommand.Path

# 9a. Enumerate candidates serially (file-system I/O — fast; just walking).
$candidates = New-Object System.Collections.Generic.List[string]
$gitRepos   = New-Object System.Collections.Generic.List[string]
$visited    = @{}
function Walk([string]$dir) {
  if ($visited.ContainsKey($dir)) { return }; $visited[$dir] = 1
  if ($dir -match $SkipDirRx -and $dir -notmatch '\\AppData\\Roaming\\Code\\User') {
    if ($dir -match '\\\.git$') { $script:gitRepos.Add((Split-Path $dir)) }
    return
  }
  try { $entries = [IO.Directory]::GetFileSystemEntries($dir) } catch { return }
  foreach ($e in $entries) {
    $isDir = $false; $isLink = $false
    try { $attr = [IO.File]::GetAttributes($e); $isDir = (($attr -band [IO.FileAttributes]::Directory) -ne 0); $isLink = (($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0) } catch { continue }
    if ($isDir) { if (-not $isLink) { Walk $e } elseif ($e -match '\\\.git$') { } ; continue }
    $name = [IO.Path]::GetFileName($e)
    if ($name -notmatch $script:ConfigNameRx) { continue }
    if ($e -eq $script:selfPath) { continue }
    $script:candidates.Add($e)
  }
}
$enumStart = Get-Date
foreach ($r in $scanRoots) { Walk $r }
$enumSecs = [int]((Get-Date) - $enumStart).TotalSeconds
$cfgCount = $candidates.Count
Say "      enumerated $cfgCount candidate config files + $($gitRepos.Count) git repos in ${enumSecs}s" 'DarkGray'

# 9b. Read + marker-check candidates in parallel across $Jobs runspaces.
if ($cfgCount -gt 0) {
  $scanStart = Get-Date
  $pool = [runspacefactory]::CreateRunspacePool(1, $Jobs)
  $pool.Open()
  $workerScript = {
    param($pathList, $markers)
    foreach ($p in $pathList) {
      try {
        $t = [IO.File]::ReadAllText($p)
        if (-not $t) { continue }
        $hits = @()
        foreach ($m in $markers) { if ($t.Contains($m)) { $hits += $m } }
        $long = 0
        foreach ($line in ($t -split "`n")) { if ($line.Length -gt 2000) { $long = $long + 1 } }
        if ($hits.Count -or $long -gt 0) {
          $mt = (Get-Item -LiteralPath $p -Force).LastWriteTime
          # Emit as a single pipeline object; the runspace serializer handles PSCustomObject cleanly.
          [pscustomobject]@{ Path = $p; Markers = $hits; Long = $long; When = $mt }
        }
      } catch {}
    }
  }
  # Split candidates evenly across workers.
  $chunkSize = [Math]::Max(1, [Math]::Ceiling($cfgCount / $Jobs))
  $scanJobs = @()
  for ($i = 0; $i -lt $cfgCount; $i += $chunkSize) {
    $slice = @($candidates[$i..([Math]::Min($i + $chunkSize - 1, $cfgCount - 1))])
    $ps = [powershell]::Create().AddScript($workerScript).AddArgument($slice).AddArgument($Markers)
    $ps.RunspacePool = $pool
    $scanJobs += [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke() }
  }
  $hb = Get-Date
  while ($scanJobs | Where-Object { -not $_.Handle.IsCompleted }) {
    Start-Sleep -Milliseconds 500
    if (((Get-Date) - $hb).TotalSeconds -ge 15) {
      $done = ($scanJobs | Where-Object { $_.Handle.IsCompleted }).Count
      Say "      ... $done / $($scanJobs.Count) worker chunks finished" 'DarkGray'
      $hb = Get-Date
    }
  }
  foreach ($j in $scanJobs) {
    try {
      $chunkResults = $j.PS.EndInvoke($j.Handle)
      foreach ($r in $chunkResults) {
        # Guard against any stray non-record objects that may slip through the runspace boundary.
        if (-not $r -or -not ($r.PSObject.Properties.Name -contains 'Path')) { continue }
        if ($r.Markers -and $r.Markers.Count) {
          Add-Finding 'CRITICAL' 'Infected project file' "config file contains the malware. Markers: $($r.Markers -join ', ')" $r.Path $r.When
        } elseif ($r.Long -gt 0) {
          Add-Finding 'WARNING' 'Suspicious project file' "config file has $($r.Long) very long line(s) (>2000 chars) - check for hidden code after many spaces" $r.Path $r.When
        }
      }
    } catch {} finally { $j.PS.Dispose() }
  }
  $pool.Close(); $pool.Dispose()
  $scanSecs = [int]((Get-Date) - $scanStart).TotalSeconds
  Say "      parallel marker scan finished in ${scanSecs}s" 'DarkGray'
}
Report-Step 'Step 9 (project files)'

# ---------------- 10. Git repositories: forced updates + infected branches ----------------
Say "`n[10/11] Git repositories ($($gitRepos.Count) found; forged commit SHAs + malware markers in any ref)..." 'White'
$gitExe = Get-Command git -ErrorAction SilentlyContinue
if (-not $NoGit -and $gitExe -and $gitRepos.Count -gt 0) {
  # Parallelise across repos. Each worker calls `git` externally, so a RunspacePool is cheap.
  $pool = [runspacefactory]::CreateRunspacePool(1, $Jobs)
  $pool.Open()
  $gitWorker = {
    param($repo, $markers, $forgedShas, $configRx, $patFileContent)
    # 10a. Known forged SHAs reachable
    $hitSha = @()
    foreach ($sha in $forgedShas) {
      $t = & git -C $repo cat-file -t $sha 2>$null
      if ($t -eq 'commit') { $hitSha += $sha }
    }
    if ($hitSha.Count) {
      $show = ($hitSha | Select-Object -First 5) -join ', '
      $suffix = if ($hitSha.Count -gt 5) { ' ...' } else { '' }
      [pscustomobject]@{ Sev='CRITICAL'; Check='Forged commit in history'; Detail="repo contains known forged attacker commits (reachable by SHA even after branch cleanup): $show$suffix"; Path=$repo; When='' }
    }
    # 10b. One-shot git grep across every ref (much faster than ls-tree per file).
    $patFile = [IO.Path]::GetTempFileName()
    try {
      [IO.File]::WriteAllText($patFile, $patFileContent)
      $grepOut = & git -C $repo grep -F -f $patFile --all -l 2>$null
      if ($grepOut) {
        $bad = @($grepOut) | Select-Object -First 10
        $suffix = if (@($grepOut).Count -gt 10) { ' ...' } else { '' }
        [pscustomobject]@{ Sev='CRITICAL'; Check='Infected git ref'; Detail="file(s) at ref(s) contain malware (do NOT checkout/run): $(($bad) -join '; ')$suffix"; Path=$repo; When='' }
      }
    } finally { Remove-Item -LiteralPath $patFile -Force -ErrorAction SilentlyContinue }
  }
  $patContent = ($Markers -join "`n") + "`n"
  $gitJobs = @()
  foreach ($repo in ($gitRepos | Select-Object -Unique)) {
    $ps = [powershell]::Create().AddScript($gitWorker).
          AddArgument($repo).AddArgument($Markers).AddArgument($ForgedCommits).AddArgument($ConfigNameRx).AddArgument($patContent)
    $ps.RunspacePool = $pool
    $gitJobs += [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke() }
  }
  $hb = Get-Date
  while ($gitJobs | Where-Object { -not $_.Handle.IsCompleted }) {
    Start-Sleep -Milliseconds 500
    if (((Get-Date) - $hb).TotalSeconds -ge 15) {
      $done = ($gitJobs | Where-Object { $_.Handle.IsCompleted }).Count
      Say "      ... $done / $($gitJobs.Count) repos scanned" 'DarkGray'
      $hb = Get-Date
    }
  }
  foreach ($j in $gitJobs) {
    try {
      $res = $j.PS.EndInvoke($j.Handle)
      foreach ($r in $res) {
        if (-not $r -or -not ($r.PSObject.Properties.Name -contains 'Sev') -or -not $r.Sev) { continue }
        Add-Finding $r.Sev $r.Check $r.Detail $r.Path $r.When
      }
    } catch {} finally { $j.PS.Dispose() }
  }
  $pool.Close(); $pool.Dispose()
}
Report-Step 'Step 10 (git repos)'

# ---------------- 11. Known evidence folders (from the AOT investigation) ----------------
Say "`n[11/11] Known evidence folders..." 'White'
foreach ($p in (Get-ChildItem -LiteralPath $env:USERPROFILE, "$env:USERPROFILE\Downloads", "$env:USERPROFILE\Desktop", 'C:\' -Directory -Force | Where-Object { $_.Name -match '^Incident-(Evidence|Quarantine)' })) {
  Add-Finding 'INFO' 'Evidence folder' 'incident evidence folder present (expected only on investigated machines; excluded from scan)' $p.FullName $p.CreationTime
}
Report-Step 'Step 11 (evidence folders)'

# ---------------- Result ----------------
$crit = @($Findings | Where-Object Severity -eq 'CRITICAL')
$warn = @($Findings | Where-Object Severity -eq 'WARNING')
$status = if ($crit.Count) { 'INFECTED' } elseif ($warn.Count) { 'REVIEW' } else { 'PASS' }
$dur = [int]((Get-Date) - $started).TotalSeconds

$out = New-Object System.Text.StringBuilder
[void]$out.AppendLine("AOT PolinRider check $ScriptVersion")
[void]$out.AppendLine("Computer : $env:COMPUTERNAME   User: $env:USERNAME   OS: $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)")
[void]$out.AppendLine("Run at   : $($started.ToString('yyyy-MM-dd HH:mm:ss zzz'))   Duration: ${dur}s   Mode: Full   Parallel jobs: $Jobs")
[void]$out.AppendLine("Scanned  : $($scanRoots -join ', ')   Config files: $cfgCount   Git repos: $($gitRepos.Count)")
[void]$out.AppendLine("RESULT   : $status   (critical: $($crit.Count), warnings: $($warn.Count))")
[void]$out.AppendLine(('=' * 100))
if (-not $Findings.Count) { [void]$out.AppendLine("All checks passed. No PolinRider indicators found on this laptop.") }
foreach ($f in ($Findings | Sort-Object @{e={ @{CRITICAL=0;WARNING=1;INFO=2}[$_.Severity] }}, Check)) {
  [void]$out.AppendLine("[$($f.Severity)] $($f.Check): $($f.Detail)")
  if ($f.Path) { [void]$out.AppendLine("           path: $($f.Path)") }
  if ($f.When) { [void]$out.AppendLine("           time: $($f.When)") }
}
[void]$out.AppendLine(('=' * 100))
switch ($status) {
  'PASS'     { [void]$out.AppendLine("Nothing found. Please still send this report to IT as confirmation.") }
  'REVIEW'   { [void]$out.AppendLine("Warnings only. Send this report to IT. Don't run 'npm run dev/build' in any repo listed above until IT confirms.") }
  'INFECTED' { [void]$out.AppendLine("INFECTED: 1) Don't type or copy any passwords on this laptop. 2) Close VS Code/Cursor and stop dev servers; don't run npm. 3) Disconnect from the network (Wi-Fi off). 4) Send this report to IT from another device. 5) Change GitHub and other passwords from ANOTHER device. Don't delete anything - IT needs the evidence.") }
}
$report = $out.ToString()
$report | Out-File -FilePath $outFile -Encoding utf8
$Findings | ConvertTo-Json -Depth 3 | Out-File -FilePath $jsonFile -Encoding utf8

Write-Host ''
$color = @{ PASS = 'Green'; REVIEW = 'Yellow'; INFECTED = 'Red' }[$status]
Write-Host $report -ForegroundColor $color
Write-Host "Report saved: $outFile" -ForegroundColor Cyan
Write-Host "JSON  saved: $jsonFile" -ForegroundColor Cyan
switch ($status) { 'INFECTED' { exit 3 } 'REVIEW' { exit 2 } default { exit 0 } }
