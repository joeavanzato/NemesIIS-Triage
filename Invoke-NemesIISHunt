<#
.SYNOPSIS
    NemesIIS (CVE-2026-142748) compromise assessment for Windows IIS / classic ASP.NET servers.

.DESCRIPTION
    Read-only triage script. It does not modify, delete, quarantine or "fix" anything.
    It hunts for exploitation and post-exploitation evidence of NemesIIS across:

      1. Patch / exposure context (KBs, .NET release, legacy path handling, targetFramework, OS support)
      2. IIS W3C logs and HTTP.sys HTTPERR logs (exploit URL shapes, injected VB code,
         PoC markers, output read-back, web shell requests, IOC source IPs, >250 char paths)
      3. Temporary ASP.NET Files (generated .vb source / App_Web_*.dll containing the
         WinSxS aspnet_webadmin breakout or PoC strings)
      4. Web roots (known web shell names, generic web shell content, probes, staged LOLBins,
         recently modified server-side files)
      5. Temp / staging folders (o_xxxxxx.txt output files, miners, loaders, GodPotato, b64 staging,
         marker strings in dropped text files)
      6. Known-bad SHA-256 hashes
      7. Running processes (w3wp children, svchost outside System32, IOC names, marker command lines,
         Zoom/WINMM side-loading)
      8. Network (live connections and DNS cache vs. IOC IPs/domains)
      9. Persistence (scheduled tasks, Run keys, Startup folders, services, svc_iis* accounts,
         WMI subscriptions, non-standard IIS native modules)
     10. Defender tampering (exclusions, RTP disabled, detections)
     11. Event logs (Sysmon 1/3/11/22/23/26, Security 4688/4663/4720/4732/4698/1102,
         System 7045/104, PowerShell 4104/400, ASP.NET 1309/1310, TaskScheduler 106, Defender)
     12. Machine-key exposure context (explicit keys / AutoGenKeys that must be rotated if compromised)

    Indicator sources (December 2026): Huntress, Field Effect, Cynet, SOCRadar public reporting on
    CVE-2026-142748. IOCs age quickly - feed the latest vendor IOC CSVs in with -IocFile.

.PARAMETER Since
    Look-back start. Default 2026-12-01 (a week before disclosure on 2026-12-08).

.PARAMETER OutputDir
    Where to write Findings.csv/json, WebLogHits.csv and Summary.txt.
    Default: $env:SystemDrive\NemesIIS_Triage_<HOST>_<timestamp>

.PARAMETER LogPath
    Extra IIS log directories (in addition to those parsed from applicationHost.config).

.PARAMETER WebRoot
    Extra web root directories (in addition to physicalPath values from applicationHost.config).

.PARAMETER IocFile
    One or more text/CSV/JSON files (e.g. a vendor IoC CSV). SHA-256 hashes, IPv4 addresses and
    domains are extracted with regex (defanged "[.]" / "hxxp" is handled).

.PARAMETER MaxEvents
    Per-query cap for event log queries. Default 20000.

.PARAMETER MaxFileSizeMB
    Max size of a file to content-scan or hash. Default 25.

.EXAMPLE
    .\Invoke-NemesIISHunt.ps1

.EXAMPLE
    .\Invoke-NemesIISHunt.ps1 -Since 2026-11-15 -IocFile .\20261210_IoC_NemesIIS.csv -LogPath D:\IISLogs

.NOTES
    Run elevated, in 64-bit PowerShell 5.1+ on the IIS server.
    Exit code: 3 = Critical, 2 = High, 1 = Medium, 0 = nothing above Low.
    A clean result is NOT proof of no compromise: payloads can run fully in memory, the attacker
    can delete artefacts, and many event sources (Sysmon, 4688, 4663 SACLs, 4104) must have been
    enabled beforehand to have recorded anything.
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-01',
    [string]$OutputDir,
    [string[]]$LogPath,
    [string[]]$WebRoot,
    [string[]]$IocFile,
    [int]$MaxEvents = 20000,
    [int]$MaxFileSizeMB = 25,
    [string[]]$AllowedW3wpChildren = @('conhost.exe','csc.exe','vbc.exe','cvtres.exe','werfault.exe','php-cgi.exe','dotnet.exe','node.exe'),
    [switch]$SkipWebLogs,
    [switch]$SkipFileSystem,
    [switch]$SkipEventLogs,
    [switch]$SkipHashing,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$script:StartTime      = Get-Date
$script:MaxBytes       = [int64]$MaxFileSizeMB * 1MB

#region ---------------------------------------------------------------- IOCs
# Published network IOCs (refanged). Attacker infra rotates quickly - add current lists via -IocFile.
$script:IocIPs = New-Object 'System.Collections.Generic.HashSet[string]'
@(
    '129.226.91.205','38.102.85.181','45.39.198.18','104.243.43.115','149.104.111.71',
    '149.56.17.168','132.243.175.158','134.255.225.217','180.71.194.241','38.242.137.130',
    '59.96.60.100','45.248.9.172','45.86.68.64','179.43.175.22','38.33.137.165','2.57.122.129'
) | ForEach-Object { [void]$script:IocIPs.Add($_) }

$script:IocDomains = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
@(
    'kaquanhao.oss-cn-hongkong.aliyuncs.com','c05.45-39-198-18.sslip.io','td-pool-01.f1push-eino.workers.dev',
    'f1push-eino.workers.dev','179.43.175.22.nip.io','888317.xyz','gulf.moneroocean.stream',
    'foxxdentalpbx.mtechli.com'
) | ForEach-Object { [void]$script:IocDomains.Add($_) }

# Generic "suspicious if an IIS server resolves/contacts it" infrastructure
$script:SuspiciousDomainRx = [regex]::new('(?i)(moneroocean|\.nip\.io$|\.sslip\.io$|filebin\.net$|\.workers\.dev$|oss-cn-[a-z]+\.aliyuncs\.com$|metadata\.google\.internal$)')

$script:IocHashes = @{}
@{
    '1A7E72BA208A6BF250530FF5B7796FDA7AA23FB7DB9DDCDE0F894675B48529C0' = 'recovery-stage.ps1'
    '1E2D3265E4B6EB47F79A5B0AA7C81E809AECE78F302B328054DCE44BE4E11E96' = 'Administrator_svc.ps1'
    '3759C83512FB5E5012177285393A5DDCC3B221CA426373DA997D5DD7DC029ADB' = 'batch script "f" (netsrv miner install)'
    '5CA0E85CCAE777EE3E0FFCF3588BC7FE03229753F4E9E49331426EF7A28C1257' = 'NukeRAT bucket file (aliyuncs)'
    '904F2BA6D5A4D7D1987170F87D21B6D8C2CB32DC17BB2A3576E168EA2FD6DBB9' = 'EfsRuntime.cs.gz'
    '90A17FD47FE1042CD86AE32FBA8D9A5CCDEF6162578D9C384FE534112700FB64' = 'Invoke-ConPtyShell.ps1'
    '92E0EF107B8F1091B57D552075417D246CB2ECE5ABEF48C85DA58D63C4BB7BBD' = '"x" loader script (downloads nw.exe)'
    '99D8CAC47B4375CC521D625FDBB3EF80DD735FB0B698C79B5D43DAC1FB974820' = 'ASPX web shell'
    '9A8E9D587B570D4074F1C8317B163AA8D0C566EFD88F294D9D85BC7776352A28' = 'GodPotato-NET4.exe'
    '9B37D451A5FF56A337A5398713326E98B07F70C672E3A1FD642DFC68A016D97B' = 'Rust miner dropper (agent-windows-stable)'
    'A50D9954C0A50E5804065A8165B18571048160200249766BFA2F75D03C8CB6D0' = 'fake svchost.exe'
    '0D3F761873A729132988C52770E8AA379724E582BF37FC917C07E05BED1A7FA3' = 'tesst.json'
    '30F1D6969E87AFD2412BE26DCD1BF2327345A76F718C40BDDD5691F6123D28A2' = 'netsrv.exe'
    '29034AFDC04C9BA19B0C14C4F62AC3ADECEBD161366F4DCB511F170B47BC4FAA' = 'netsrv.exe'
    '7AE476E5512CFC5A1B8E43047FFD4E9D04B0E5D4BA80DB5E1C0F3C99F655EBFE' = 'FinalNimAgent.exe'
    'F004643FE2538EAE4051661E0A567498D46C81C934BF0E0A8EA2ED454E39CC41' = 'nw.exe (TDGate)'
    '848B00A1917641C94C516F7DF6F76CD15430067227FDCB8DBEFB75645C8F2259' = 'cve.exe'
    '64E12790CE9C2034A88F5AB07BBCE5FF7F44A0709E06B908A52DF239B0AB8CDB' = 'WINMM.dll (side-load)'
    'A976F0D51770B827DC18A34203D5553D09C95834183E8A614B648CE5F8963E01' = 'config_oegzvp.tmp'
    '958313A5D79F9746DFC993F86B27F14A5B1AFDE8828C4CE6B1A250317EB2A93E' = 'v8agent.exe (ARTEX-FLEET FleetAgent RAT)'
    '27B17A1EBE7CE651ECE0CB3A4992C8E696E0D83703613ADB97F9B1446BD65768' = 'grs.exe (GodPotato)'
}.GetEnumerator() | ForEach-Object { $script:IocHashes[$_.Key] = $_.Value }

# Legitimate, signed binary abused for side-loading: only suspicious outside a real Zoom install
$script:ContextHashes = @{ '9783CDD475C54EC21A035B5035C80329FA14BE830C71C7C133DE06ED98AD86D8' = 'zoom.exe (signed, used for WINMM.dll side-loading)' }

function Import-IocFile {
    param([string[]]$Path)
    foreach ($p in $Path) {
        if (-not (Test-Path -LiteralPath $p)) { Write-Warning "IOC file not found: $p"; continue }
        $t = Get-Content -LiteralPath $p -Raw
        $t = $t -replace '\[\.\]', '.' -replace '\(\.\)', '.' -replace '(?i)hxxp', 'http'
        $nH = 0; $nI = 0; $nD = 0
        foreach ($m in [regex]::Matches($t, '\b[a-fA-F0-9]{64}\b')) {
            $h = $m.Value.ToUpperInvariant()
            if (-not $script:IocHashes.ContainsKey($h)) { $script:IocHashes[$h] = "IOC file: $(Split-Path $p -Leaf)"; $nH++ }
        }
        foreach ($m in [regex]::Matches($t, '\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b')) {
            if ($m.Value -notmatch '^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)') {
                if ($script:IocIPs.Add($m.Value)) { $nI++ }
            }
        }
        foreach ($m in [regex]::Matches($t, '(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b')) {
            $d = $m.Value
            if ($d -match '(?i)\.(exe|dll|ps1|aspx|txt|json|gz|zip|cmd|bat|tmp|csv|cs|vb|config|xml|hta|vbs|log)$') { continue }
            if ($d -match '(?i)(microsoft\.com|windows\.com|github\.com|huntress\.com|virustotal\.com)$') { continue }
            if ($script:IocDomains.Add($d)) { $nD++ }
        }
        Write-Host "[+] Imported from $p : $nH hashes, $nI IPs, $nD domains" -ForegroundColor Cyan
    }
}
#endregion

#region ---------------------------------------------------------------- Helpers
$script:Findings  = New-Object System.Collections.Generic.List[object]
$script:FindingKeys = New-Object 'System.Collections.Generic.HashSet[string]'
$script:WebHits   = New-Object System.Collections.Generic.List[object]
$script:SevRank   = @{ 'Critical' = 4; 'High' = 3; 'Medium' = 2; 'Low' = 1; 'Info' = 0 }
$script:SevColor  = @{ 'Critical' = 'Magenta'; 'High' = 'Red'; 'Medium' = 'Yellow'; 'Low' = 'Gray'; 'Info' = 'DarkGray' }

function Add-Finding {
    param(
        [ValidateSet('Critical','High','Medium','Low','Info')][string]$Severity,
        [string]$Category,
        [string]$Indicator,
        [string]$Evidence,
        [string]$Path,
        $Time
    )
    if ($Evidence -and $Evidence.Length -gt 2000) { $Evidence = $Evidence.Substring(0,2000) + ' ...[truncated]' }
    $key = "$Category|$Indicator|$Path|$Evidence"
    if (-not $script:FindingKeys.Add($key)) { return }
    $tStr = $null
    if ($Time) { try { $tStr = ([datetime]$Time).ToString('yyyy-MM-dd HH:mm:ss') } catch { $tStr = "$Time" } }
    $obj = [pscustomobject][ordered]@{
        Severity  = $Severity
        Category  = $Category
        Indicator = $Indicator
        Path      = $Path
        Time      = $tStr
        Evidence  = $Evidence
    }
    $script:Findings.Add($obj)
    if (-not $Quiet -and $script:SevRank[$Severity] -ge 2) {
        Write-Host ("  [{0}] {1}: {2}" -f $Severity.ToUpper(), $Category, $Indicator) -ForegroundColor $script:SevColor[$Severity]
        if ($Path) { Write-Host "      $Path" -ForegroundColor DarkGray }
    }
}

function Step-Severity {
    param([string]$Severity, [int]$By = -1)
    $order = @('Info','Low','Medium','High','Critical')
    $i = [array]::IndexOf($order, $Severity) + $By
    if ($i -lt 0) { $i = 0 }; if ($i -gt 4) { $i = 4 }
    $order[$i]
}

function Write-Section { param([string]$Text) if (-not $Quiet) { Write-Host "`n=== $Text ===" -ForegroundColor Cyan } }

function Expand-PathVars {
    param([string]$Path)
    if (-not $Path) { return $null }
    $p = [Environment]::ExpandEnvironmentVariables($Path.Trim())
    if ($p -match '^%SystemDrive%') { $p = $p -replace '^%SystemDrive%', $env:SystemDrive }
    $p.TrimEnd('\')
}

function Get-FilesSafe {
    param([string]$Path, [int]$Depth = 20, [string]$Filter, [switch]$Directory)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    $p = @{ LiteralPath = $Path; Recurse = $true; Depth = $Depth; Force = $true; ErrorAction = 'SilentlyContinue' }
    if ($Filter)    { $p.Filter = $Filter }
    if ($Directory) { $p.Directory = $true } else { $p.File = $true }
    @(Get-ChildItem @p)
}

function Read-TextSafe {
    param([string]$Path, [int64]$Max = $script:MaxBytes)
    try {
        $fi = [IO.FileInfo]::new($Path)
        if (-not $fi.Exists -or $fi.Length -gt $Max -or $fi.Length -eq 0) { return $null }
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try { $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true); return $sr.ReadToEnd() }
        finally { $fs.Dispose() }
    } catch { return $null }
}

function Read-BytesSafe {
    param([string]$Path, [int64]$Max = $script:MaxBytes)
    try {
        $fi = [IO.FileInfo]::new($Path)
        if (-not $fi.Exists -or $fi.Length -gt $Max -or $fi.Length -eq 0) { return $null }
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try { $buf = New-Object byte[] $fs.Length; [void]$fs.Read($buf, 0, $buf.Length); return ,$buf }
        finally { $fs.Dispose() }
    } catch { return $null }
}

# Searches a binary for ASCII and UTF-16LE (both alignments) occurrences - .NET user strings are UTF-16LE
function Find-BinaryStrings {
    param([byte[]]$Bytes, [string[]]$Strings)
    if (-not $Bytes) { return @() }
    $views = @([Text.Encoding]::ASCII.GetString($Bytes), [Text.Encoding]::Unicode.GetString($Bytes))
    if ($Bytes.Length -gt 2) { $views += [Text.Encoding]::Unicode.GetString($Bytes, 1, $Bytes.Length - 1) }
    $hits = foreach ($s in $Strings) {
        foreach ($v in $views) { if ($v.IndexOf($s, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $s; break } }
    }
    @($hits | Select-Object -Unique)
}

function Get-Sha256 {
    param([string]$Path)
    try {
        $fi = [IO.FileInfo]::new($Path)
        if ($fi.Length -gt $script:MaxBytes) { return $null }
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        try { $sha = [Security.Cryptography.SHA256]::Create(); return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '') }
        finally { $fs.Dispose() }
    } catch { return $null }
}

function Get-EventsSafe {
    param([hashtable]$Filter, [int]$Max = $MaxEvents)
    try { @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $Max -ErrorAction Stop) } catch { @() }
}

function Get-EventsXPath {
    param([string]$LogName, [string]$XPath, [int]$Max = $MaxEvents)
    try { @(Get-WinEvent -LogName $LogName -FilterXPath $XPath -MaxEvents $Max -ErrorAction Stop) } catch { @() }
}

function Get-EventDataMap {
    param($Event)
    $h = @{}
    try {
        $x = [xml]$Event.ToXml()
        foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = $d.'#text' } }
    } catch { }
    $h
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
#endregion

#region ---------------------------------------------------------------- Shared regexes
$RxOpt = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled, CultureInvariant'

# Marker strings left by public PoCs and observed tooling (command lines, output files, script blocks)
$script:MarkerRx = [regex]::new(
    'NEMESIIS|X-NemesIIS|__NEM_|ENDNMSS|ARTEX-(?:FLEET|AVK|P5)|@@[0-9a-f]{10}:\d+:[BE]@@|ZCANARY|HELLO_PS|' +
    'Invoke-ConPtyShell|GodPotato|avkiller_2d|v8agent|FinalNimAgent|nm-helper|EdgeComponentStaging|' +
    'filebin\.net/nemesiis|f1push-eino|moneroocean|kaquanhao|sslip\.io|179\.43\.175\.22\.nip\.io|888317\.xyz|mtechli\.com|' +
    'curl/8\.5\.0.{0,80}OutFile|AutoGenKeys|aspnet_webadmin', $RxOpt)

# Credential / key / cloud-metadata hunting seen post-exploitation (weaker on its own)
$script:SecretHuntRx = [regex]::new(
    'findstr\s+/si.{0,40}(connectionString|machineKey|EncryptionKey|DecryptionKey|AWS_ACCESS_KEY_ID|password)|' +
    '169\.254\.169\.254|metadata\.google\.internal|physicalPath.{0,60}applicationHost\.config|' +
    'netsh\s+wlan\s+show\s+profiles|set\s+/a\s+\d{4,8}\s*[-+]\s*\d|echo\s+RCE:|echo\s+HG[0-9a-f]{8}|echo\s+NMT\d+', $RxOpt)

$IocIpRxText = (($script:IocIPs | ForEach-Object { [regex]::Escape($_) }) -join '|')
#endregion

#region ---------------------------------------------------------------- IIS config discovery
function Get-IisContext {
    $ctx = [pscustomobject]@{ LogDirs = @(); PhysicalPaths = @(); GlobalModules = @(); AppHostFound = $false; TempDirs = @() }
    $inetsrv = "$env:windir\System32\inetsrv"
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        Write-Warning 'Running in 32-bit PowerShell on 64-bit Windows - re-run from 64-bit PowerShell for full coverage.'
        $inetsrv = "$env:windir\Sysnative\inetsrv"
    }
    $ahcPath = Join-Path $inetsrv 'config\applicationHost.config'
    $logDirs = New-Object System.Collections.Generic.List[string]
    $phys    = New-Object System.Collections.Generic.List[string]
    $logDirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")

    if (Test-Path -LiteralPath $ahcPath) {
        try {
            [xml]$ahc = Get-Content -LiteralPath $ahcPath -Raw -ErrorAction Stop
            $ctx.AppHostFound = $true
            foreach ($n in $ahc.SelectNodes('//logFile[@directory]'))              { $logDirs.Add((Expand-PathVars $n.directory)) }
            foreach ($n in $ahc.SelectNodes('//centralW3CLogFile[@directory]'))    { $logDirs.Add((Expand-PathVars $n.directory)) }
            foreach ($n in $ahc.SelectNodes('//centralBinaryLogFile[@directory]')) { $logDirs.Add((Expand-PathVars $n.directory)) }
            foreach ($n in $ahc.SelectNodes('//virtualDirectory[@physicalPath]'))  { $phys.Add((Expand-PathVars $n.physicalPath)) }
            $ctx.GlobalModules = @(foreach ($n in $ahc.SelectNodes('//globalModules/add')) {
                [pscustomobject]@{ Name = $n.name; Image = (Expand-PathVars $n.image) } })
        } catch { Write-Warning "Could not parse applicationHost.config: $($_.Exception.Message)" }
    } else {
        Write-Warning "applicationHost.config not found at $ahcPath (is IIS installed?)"
    }

    if ($LogPath) { $LogPath | ForEach-Object { $logDirs.Add((Expand-PathVars $_)) } }
    $phys.Add("$env:SystemDrive\inetpub\wwwroot")
    $phys.Add("$env:windir\Web\RDWeb")
    $phys.Add("$env:ProgramFiles\Windows Server\Bin\WebApps")
    if ($WebRoot) { $WebRoot | ForEach-Object { $phys.Add((Expand-PathVars $_)) } }

    $ctx.LogDirs       = @($logDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
    # Drop nested duplicates so we don't scan the same tree twice
    $physU = @($phys | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
    $ctx.PhysicalPaths = @($physU | Where-Object { $cur = $_; -not ($physU | Where-Object { $_ -ne $cur -and $cur.StartsWith($_ + '\', [StringComparison]::OrdinalIgnoreCase) }) })

    # Temp folders used by w3wp identities and by the observed tooling
    $temps = New-Object System.Collections.Generic.List[string]
    @("$env:windir\Temp",
      "$env:windir\ServiceProfiles\NetworkService\AppData\Local\Temp",
      "$env:windir\ServiceProfiles\LocalService\AppData\Local\Temp",
      "$env:windir\System32\config\systemprofile\AppData\Local\Temp",
      "$env:windir\SysWOW64\config\systemprofile\AppData\Local\Temp",
      "$env:SystemDrive\temp") | ForEach-Object { $temps.Add($_) }
    Get-ChildItem -LiteralPath "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue |
        ForEach-Object { $temps.Add((Join-Path $_.FullName 'AppData\Local\Temp')) }
    $ctx.TempDirs = @($temps | Where-Object { Test-Path -LiteralPath $_ } | Sort-Object -Unique)
    $ctx
}
#endregion

#region ---------------------------------------------------------------- 1. Exposure / patch context
function Invoke-ExposureCheck {
    param($Ctx)
    Write-Section 'Exposure & patch context'

    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $osCaption = "$($os.Caption) build $($os.BuildNumber)"
    Add-Finding Info 'Context' 'Operating system' $osCaption $null $null

    if ($os.Caption -match '2012') {
        Add-Finding High 'Exposure' 'Windows Server 2012/2012 R2: no NemesIIS fix listed in Microsoft guidance - treat as vulnerable (isolate / WAF / migrate)' $osCaption $null $null
    }

    $fixKbs = @('KB5134786','KB5137295','KB5137290','KB5137289','KB5137287','KB5137284','KB5137282')
    $hf = @(Get-HotFix -ErrorAction SilentlyContinue)
    $present = @($hf | Where-Object { $fixKbs -contains $_.HotFixID })
    if ($present.Count -gt 0) {
        Add-Finding Info 'Exposure' 'December 2026 NemesIIS fix KB(s) present (patch stops new exploitation only - stolen machineKeys/web shells survive patching)' (($present | ForEach-Object { "$($_.HotFixID) installed $($_.InstalledOn)" }) -join '; ') $null $null
    } else {
        $last = $hf | Sort-Object InstalledOn -Descending -ErrorAction SilentlyContinue | Select-Object -First 3
        Add-Finding High 'Exposure' 'None of the known NemesIIS fix KBs detected - verify against the MSRC Security Update Guide for this OS/.NET combination' ("Most recent: " + (($last | ForEach-Object { "$($_.HotFixID) $($_.InstalledOn)" }) -join '; ')) $null $null
    }

    $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    if ($rel) { Add-Finding Info 'Context' '.NET Framework 4.x release key' "$rel" $null $null }

    foreach ($f in @("$env:windir\System32\inetsrv\aspnet_filter.dll",
                     "$env:windir\Microsoft.NET\Framework64\v4.0.30319\aspnet_filter.dll",
                     "$env:windir\Microsoft.NET\Framework\v4.0.30319\aspnet_filter.dll",
                     "$env:windir\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll",
                     "$env:windir\Microsoft.NET\Framework\v4.0.30319\System.Web.dll")) {
        if (Test-Path -LiteralPath $f) {
            $i = Get-Item -LiteralPath $f
            Add-Finding Info 'Context' 'Component version' ("{0} LastWrite {1:yyyy-MM-dd}" -f $i.VersionInfo.FileVersion, $i.LastWriteTime) $f $null
        }
    }

    # Carrier page the public exploit compiles through
    $carriers = @(Get-ChildItem -LiteralPath "$env:windir\WinSxS" -Directory -Filter '*aspnet_webadmin*' -ErrorAction SilentlyContinue)
    if ($carriers.Count) {
        Add-Finding Info 'Context' "WinSxS aspnet_webadmin carrier folders present ($($carriers.Count)) - consider a 4663 ReadData SACL on their default.aspx for future detection" (($carriers | Select-Object -First 3 -ExpandProperty Name) -join '; ') "$env:windir\WinSxS" $null
    }

    # Legacy path handling / targetFramework (vulnerable code path per vendor guidance)
    $cfgFiles = New-Object System.Collections.Generic.List[string]
    foreach ($fw in 'Framework64','Framework') {
        foreach ($n in 'Config\web.config','Config\machine.config','aspnet.config') {
            $p = "$env:windir\Microsoft.NET\$fw\v4.0.30319\$n"; if (Test-Path -LiteralPath $p) { $cfgFiles.Add($p) }
        }
    }
    foreach ($root in $Ctx.PhysicalPaths) {
        Get-FilesSafe -Path $root -Depth 4 -Filter 'web.config' | ForEach-Object { $cfgFiles.Add($_.FullName) }
    }
    $script:ConfigFiles = @($cfgFiles | Sort-Object -Unique)

    foreach ($cf in $script:ConfigFiles) {
        $txt = Read-TextSafe $cf
        if (-not $txt) { continue }
        if ($txt -match 'Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*true') {
            Add-Finding High 'Exposure' 'UseLegacyPathHandling=true (keeps the vulnerable legacy path handling)' 'AppContextSwitchOverrides' $cf $null
        }
        if ($cf -like '*\web.config' -and $cf -notlike "$env:windir\Microsoft.NET\*") {
            $m = [regex]::Match($txt, '<httpRuntime[^>]*targetFramework\s*=\s*"([^"]+)"', 'IgnoreCase')
            if ($m.Success) {
                $tf = $m.Groups[1].Value
                try { if ([version]($tf -replace '[^\d\.]','') -lt [version]'4.6.2') { Add-Finding Medium 'Exposure' "httpRuntime targetFramework $tf (< 4.6.2 keeps legacy path handling)" $tf $cf $null } } catch { }
            } elseif ($txt -match '<system\.web' -and $txt -notmatch '<httpRuntime[^>]*targetFramework') {
                Add-Finding Low 'Exposure' 'ASP.NET app without httpRuntime targetFramework (defaults to legacy path handling)' $null $cf $null
            }
        }
        if ($txt -match '<machineKey[^>]*validationKey\s*=\s*"(?!AutoGenerate)[0-9A-Fa-f]{16,}') {
            Add-Finding Info 'MachineKey' 'Explicit machineKey configured - must be rotated if any High/Critical finding exists (forged ViewState survives patching)' $null $cf $null
        }
    }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys') {
        Add-Finding Info 'MachineKey' 'ASP.NET AutoGenKeys present (targeted by attackers via reg query) - regenerate if compromised' $null 'HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys' $null
    }
}
#endregion

#region ---------------------------------------------------------------- 2. Web / HTTPERR logs
$script:WebPatterns = @(
    @{ N = 'Exploit path prefix /:"",1)';            S = 'Critical'; R = '/:(?:\u201D|\u201C|\uFF02|%E2%80%9[CD]|%EF%BC%82|\?|%22|"),1\)' }
    @{ N = 'Injected VB.NET code in URL';             S = 'Critical'; R = 'Shared(?:\+|\s|%20)+Sub(?:\+|\s|%20)+New|HttpContext\.Current\.Response|Sub(?:\+|\s|%20)R\(__ctrl\)|(?:#|%23)Const(?:\+|\s|%20)P=1|(?:#|%23)ExternalSource' }
    @{ N = 'NemesIIS PoC / tooling marker';           S = 'Critical'; R = 'NEMESIIS|X-NemesIIS|__NEM_|ENDNMSS|ARTEX-' }
    @{ N = 'WinSxS aspnet_webadmin carrier path';     S = 'High';     R = 'aspnet_webadmin|WinSxS' }
    @{ N = 'Triple-dot traversal (/.../)';            S = 'High';     R = '(?:/\.\.\.){3,}|(?:%2F\.\.\.){3,}' }
    @{ N = 'Cookieless token /(X(A))/';               S = 'Medium';   R = '/\(X\(A\)\)/' }
    @{ N = 'Unicode quote / line-separator in URL';   S = 'Medium';   R = '%E2%80%(?:9C|9D|A8|A9)|[\u201C\u201D\u2028\u2029]' }
    @{ N = 'Command-output read-back o_xxxxxx.txt';   S = 'High';     R = '/o_[a-z0-9]{6}\.txt' }
    @{ N = 'Known NemesIIS web shell name';            S = 'Critical'; R = '/(?:w[0-9a-f]{8}|nxw3b|_vti_[0-9a-f]{6})\.aspx' }
    @{ N = 'Probe / staged LOLBin request';           S = 'High';     R = '/zz_probe\.txt|/c\.exe(?:\s|$|\?)' }
    @{ N = 'set /a arithmetic canary';                S = 'High';     R = 'set(?:\+|\s|%20)+/a(?:\+|\s|%20)+\d{4,8}(?:-|\+|%2B)\d' }
    @{ N = 'Shell command in request';                S = 'Medium';   R = 'cmd(?:\.exe)?(?:\+|\s|%20)+/c|whoami|powershell(?:\.exe)?(?:\+|\s|%20)' }
)
foreach ($p in $script:WebPatterns) { $p.Rx = [regex]::new($p.R, $RxOpt) }

function Invoke-WebLogScan {
    param($Ctx)
    Write-Section 'IIS W3C and HTTPERR log analysis'
    $prefilterText = ($script:WebPatterns | ForEach-Object { $_.R }) -join '|'
    if ($IocIpRxText) { $prefilterText += "|(?<![\d.])(?:$IocIpRxText)(?![\d.])" }
    $prefilter = [regex]::new($prefilterText, $RxOpt)
    $sources = New-Object System.Collections.Generic.List[object]
    foreach ($d in $Ctx.LogDirs) { $sources.Add([pscustomobject]@{ Dir = $d; Kind = 'IIS' }) }
    $httperr = "$env:windir\System32\LogFiles\HTTPERR"
    if (Test-Path -LiteralPath $httperr) { $sources.Add([pscustomobject]@{ Dir = $httperr; Kind = 'HTTPERR' }) }

    $fileCount = 0; $lineCount = 0
    foreach ($src in $sources) {
        $files = @(Get-FilesSafe -Path $src.Dir -Depth 5 -Filter '*.log' | Where-Object { $_.LastWriteTime -ge $Since })
        foreach ($f in $files) {
            $fileCount++
            if (-not $Quiet) { Write-Host "  scanning $($f.FullName)" -ForegroundColor DarkGray }
            $idx = @{}; $fs = $null; $sr = $null
            try {
                $fs = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite, Delete')
                $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)
                while ($null -ne ($line = $sr.ReadLine())) {
                    if ($line.Length -eq 0) { continue }
                    if ($line[0] -eq '#') {
                        if ($line.StartsWith('#Fields:')) {
                            $idx = @{}; $flds = $line.Substring(8).Trim().Split(' ')
                            for ($i = 0; $i -lt $flds.Count; $i++) { $idx[$flds[$i]] = $i }
                        }
                        continue
                    }
                    $lineCount++
                    $pre = $prefilter.IsMatch($line)
                    if (-not $pre -and $line.Length -lt 250) { continue }

                    $parts = $line.Split(' ')
                    $get = { param($n) if ($idx.ContainsKey($n) -and $idx[$n] -lt $parts.Count) { $parts[$idx[$n]] } else { $null } }
                    $stem   = & $get 'cs-uri-stem'; if (-not $stem) { $stem = & $get 'cs-uri' }
                    $query  = & $get 'cs-uri-query'
                    $cip    = & $get 'c-ip'
                    $status = & $get 'sc-status'
                    $method = & $get 'cs-method'
                    $ua     = & $get 'cs(User-Agent)'
                    $reason = & $get 's-reason'
                    $date   = & $get 'date'; $time = & $get 'time'

                    $names = New-Object System.Collections.Generic.List[string]
                    $sev = 'Info'
                    if ($pre) {
                        foreach ($p in $script:WebPatterns) {
                            if ($p.Rx.IsMatch($line)) { $names.Add($p.N); if ($script:SevRank[$p.S] -gt $script:SevRank[$sev]) { $sev = $p.S } }
                        }
                        if ($cip -and $script:IocIPs.Contains($cip)) { $names.Add('Source IP on NemesIIS IOC list'); if ($script:SevRank['High'] -gt $script:SevRank[$sev]) { $sev = 'High' } }
                    }
                    if ($stem -and $stem.Length -ge 250) {
                        $names.Add("Long URI path ($($stem.Length) chars; >259 bypasses suspicious-path check)")
                        if ($script:SevRank['Medium'] -gt $script:SevRank[$sev]) { $sev = 'Medium' }
                    }
                    if ($names.Count -eq 0) { continue }
                    if ($names -contains 'Command-output read-back o_xxxxxx.txt' -and $status -eq '200') {
                        $names.Add('SUCCESSFUL output read-back (HTTP 200)'); $sev = 'Critical'
                    }
                    if ($src.Kind -eq 'HTTPERR') { $sev = Step-Severity $sev -1 }   # rejected by HTTP.sys before reaching ASP.NET
                    $uri = "$stem"; if ($query -and $query -ne '-') { $uri += "?$query" }
                    if (-not $stem) { $uri = $line }
                    if ($uri.Length -gt 800) { $uri = $uri.Substring(0,800) + '...' }
                    $script:WebHits.Add([pscustomobject][ordered]@{
                        Severity = $sev; Source = $src.Kind; Time = "$date $time"; ClientIP = $cip; Method = $method
                        Status = $status; Reason = $reason; UserAgent = $ua; Matches = ($names -join ' | '); Uri = $uri; File = $f.FullName
                    })
                }
            } catch {
                Write-Warning "Error reading $($f.FullName): $($_.Exception.Message)"
            } finally { if ($sr) { $sr.Dispose() }; if ($fs) { $fs.Dispose() } }
        }
    }
    Add-Finding Info 'WebLog' "Scanned $fileCount log files / $lineCount entries since $($Since.ToString('yyyy-MM-dd'))" (($Ctx.LogDirs + $httperr) -join '; ') $null $null

    # Summarise per source IP / source type
    $groups = $script:WebHits | Group-Object { "$($_.Source)|$($_.ClientIP)" }
    foreach ($g in $groups) {
        $items = $g.Group
        $top = ($items | Sort-Object { $script:SevRank[$_.Severity] } -Descending | Select-Object -First 1)
        $matchesU = ($items.Matches -split ' \| ' | Sort-Object -Unique) -join '; '
        $statuses = (($items | Group-Object Status | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ',')
        $times = @($items | ForEach-Object { $_.Time } | Sort-Object)
        $noUa = @($items | Where-Object { -not $_.UserAgent -or $_.UserAgent -eq '-' }).Count
        $ev = "hits=$($items.Count) first=$($times[0]) last=$($times[-1]) status=[$statuses] noUA=$noUa matches=[$matchesU] sample=$($top.Uri)"
        $ip = $items[0].ClientIP; if (-not $ip) { $ip = 'unknown' }
        Add-Finding $top.Severity 'WebLog' "$($items[0].Source) requests from $ip match NemesIIS exploit/post-exploit patterns" $ev $top.File $times[0]
    }
}
#endregion

#region ---------------------------------------------------------------- 3. Temporary ASP.NET Files
function Invoke-TempAspNetScan {
    param($Ctx)
    Write-Section 'Temporary ASP.NET Files (runtime compilation artefacts)'
    $dirs = New-Object System.Collections.Generic.List[string]
    foreach ($fw in 'Framework64','Framework') {
        foreach ($v in 'v4.0.30319','v2.0.50727') { $dirs.Add("$env:windir\Microsoft.NET\$fw\$v\Temporary ASP.NET Files") }
    }
    foreach ($t in $Ctx.TempDirs) { $dirs.Add((Join-Path $t 'Temporary ASP.NET Files')) }
    foreach ($cf in $script:ConfigFiles) {
        $txt = Read-TextSafe $cf
        if ($txt) { foreach ($m in [regex]::Matches($txt, '<compilation[^>]*tempDirectory\s*=\s*"([^"]+)"', 'IgnoreCase')) { $dirs.Add((Expand-PathVars $m.Groups[1].Value)) } }
    }
    $dirs = @($dirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)

    $breakoutRx = [regex]::new('#ExternalSource\(|Sub R\(__ctrl\)|#Const P=1|#If P=0', $RxOpt)
    $codeRx     = [regex]::new('Shared Sub New|HttpContext\.Current\.Response', $RxOpt)
    $carrierRx  = [regex]::new('aspnet_webadmin|Windows\\WinSxS|\.\.\.\\|\.\.\./', $RxOpt)
    $binStrings = @('NEMESIIS-RCE','X-NemesIIS','NEMESIIS','aspnet_webadmin','ENDNMSS','__NEM_')

    $vbCount = 0
    foreach ($d in $dirs) {
        foreach ($f in (Get-FilesSafe -Path $d -Depth 8)) {
            if ($f.LastWriteTime -lt $Since -and $f.CreationTime -lt $Since) { continue }
            $ext = $f.Extension.ToLowerInvariant()
            if ($ext -in '.vb','.cs','.cmdline','.out','.err','.compiled','.txt','.xml') {
                if ($ext -eq '.vb') { $vbCount++ }
                $t = Read-TextSafe $f.FullName
                if (-not $t) { continue }
                $mk = $script:MarkerRx.Match($t)
                $hasBreak = $breakoutRx.IsMatch($t); $hasCode = $codeRx.IsMatch($t); $hasCarrier = $carrierRx.IsMatch($t)
                if ($t -match 'NEMESIIS|X-NemesIIS|__NEM_') {
                    Add-Finding Critical 'TempASPNET' 'Generated source contains NemesIIS PoC marker' $mk.Value $f.FullName $f.LastWriteTime
                } elseif ($hasCarrier -and ($hasBreak -or $hasCode)) {
                    Add-Finding Critical 'TempASPNET' 'Generated source shows WinSxS/aspnet_webadmin carrier with injected code (#ExternalSource / Shared Sub New / Sub R(__ctrl))' $null $f.FullName $f.LastWriteTime
                } elseif ($hasCarrier) {
                    Add-Finding High 'TempASPNET' 'Compilation artefact references aspnet_webadmin/WinSxS carrier page' $null $f.FullName $f.LastWriteTime
                } elseif ($hasBreak -and $hasCode) {
                    Add-Finding High 'TempASPNET' 'Generated VB source with breakout constructs (#Const P=1 / Sub R(__ctrl)) and static constructor' $null $f.FullName $f.LastWriteTime
                } elseif ($mk.Success) {
                    Add-Finding High 'TempASPNET' "Compilation artefact contains suspicious marker '$($mk.Value)'" $null $f.FullName $f.LastWriteTime
                }
            } elseif ($ext -eq '.dll') {
                $b = Read-BytesSafe $f.FullName
                $hits = Find-BinaryStrings -Bytes $b -Strings $binStrings
                if ($hits.Count) {
                    $sev = 'High'; if ($hits -match 'NEMESIIS|ENDNMSS|__NEM_') { $sev = 'Critical' }
                    Add-Finding $sev 'TempASPNET' 'Compiled App_Web assembly contains NemesIIS strings' ($hits -join ', ') $f.FullName $f.LastWriteTime
                }
            }
        }
    }
    if ($vbCount -gt 0) {
        Add-Finding Low 'TempASPNET' "$vbCount VB.NET source file(s) generated since $($Since.ToString('yyyy-MM-dd')) - expected only if your apps use VB pages; correlate with w3wp->vbc.exe" $null ($dirs -join '; ') $null
    }
}
#endregion

#region ---------------------------------------------------------------- 4. Web roots
function Invoke-WebRootScan {
    param($Ctx)
    Write-Section 'Web roots (web shells, probes, staged binaries)'
    $scriptExt = '.aspx','.ashx','.asmx','.ascx','.asax','.asp','.cshtml','.vbhtml','.svc','.soap','.rem','.php','.jsp','.config','.master'
    $nameRules = @(
        @{ R = '^w[0-9a-f]{8}\.aspx$';     S = 'Critical'; N = 'NemesIIS web shell naming (w + 8 hex .aspx)' }
        @{ R = '^nxw3b\.aspx$';            S = 'Critical'; N = 'Known NemesIIS web shell (nxw3b.aspx)' }
        @{ R = '^_vti_[0-9a-f]{6}\.aspx$'; S = 'Critical'; N = 'NemesIIS web shell naming (_vti_ + 6 hex .aspx)' }
        @{ R = '^zz_probe\.txt$';          S = 'High';     N = 'Writable-directory probe file (zz_probe.txt)' }
        @{ R = '^c\.exe$';                 S = 'High';     N = 'Staged binary c.exe in web root (certutil copy observed)' }
        @{ R = '^(s\.b64|s\.tar|ncl\.b64)$'; S = 'High';   N = 'Staging/exfil archive in web root' }
    )
    $shellRules = @(
        @{ R = 'eval\s*\(\s*Request';                                                         W = 5; N = 'eval(Request...) (China Chopper style)' }
        @{ R = 'NEMESIIS|ENDNMSS|ARTEX-';                                                     W = 5; N = 'NemesIIS tooling marker' }
        @{ R = '(Process\.Start|ProcessStartInfo)';                                           W = 2; N = 'Process execution' }
        @{ R = 'Request\s*(\[|\.(Form|QueryString|Params|Headers|Item))';                     W = 1; N = 'Reads request input' }
        @{ R = '"c"\s*\+\s*"md"|"cm"\s*\+\s*"d"|"c"\s*\+\s*"m"\s*\+\s*"d"|"cmd\.e"\s*\+';      W = 3; N = 'cmd.exe built from fragments' }
        @{ R = 'FromBase64String';                                                            W = 1; N = 'Base64 decode' }
        @{ R = 'Assembly\.Load\s*\(|Activator\.CreateInstance';                               W = 2; N = 'Dynamic assembly load' }
        @{ R = 'cmd\.exe|/c\s';                                                               W = 1; N = 'cmd reference' }
        @{ R = 'Request\s*\[\s*"(c|p)"\s*\]';                                                 W = 2; N = 'Single-letter command parameter (c / p)' }
    )
    foreach ($r in $shellRules) { $r.Rx = [regex]::new($r.R, $RxOpt) }

    foreach ($root in $Ctx.PhysicalPaths) {
        if (-not $Quiet) { Write-Host "  scanning $root" -ForegroundColor DarkGray }
        foreach ($f in (Get-FilesSafe -Path $root -Depth 25)) {
            $name = $f.Name; $ext = $f.Extension.ToLowerInvariant()
            $recent = ($f.LastWriteTime -ge $Since -or $f.CreationTime -ge $Since)
            foreach ($r in $nameRules) {
                if ($name -match $r.R) { Add-Finding $r.S 'WebRoot' $r.N "Created $($f.CreationTime) Modified $($f.LastWriteTime) Size $($f.Length)" $f.FullName $f.LastWriteTime }
            }
            if ($ext -in '.exe','.ps1','.bat','.cmd','.vbs','.hta' -and $recent) {
                Add-Finding High 'WebRoot' "Recently written executable/script ($ext) in web root" "Created $($f.CreationTime)" $f.FullName $f.LastWriteTime
            }
            if ($ext -in '.aspx','.ashx','.asmx' -and $f.DirectoryName -match '\\(aspnet_client|system_web|App_Start|Config)(\\|$)' -and $recent) {
                Add-Finding High 'WebRoot' 'New server-side page in aspnet_client/system_web/App_Start/Config (observed shell drop locations)' $null $f.FullName $f.LastWriteTime
            }
            if ($ext -in $scriptExt -and $ext -ne '.config') {
                $t = Read-TextSafe $f.FullName -Max 2MB
                if ($t) {
                    $score = 0; $why = @()
                    foreach ($r in $shellRules) { if ($r.Rx.IsMatch($t)) { $score += $r.W; $why += $r.N } }
                    $oneLiner = ($t.Trim() -split "`n").Count -le 3 -and $t.Length -lt 4000 -and $t -match '<%'
                    if ($oneLiner -and $score -ge 3) { $score += 1; $why += 'Short one-line page' }
                    if ($score -ge 6)     { Add-Finding Critical 'WebRoot' 'Probable web shell (content heuristics)' ($why -join '; ') $f.FullName $f.LastWriteTime }
                    elseif ($score -ge 4) { Add-Finding High 'WebRoot' 'Possible web shell (content heuristics)' ($why -join '; ') $f.FullName $f.LastWriteTime }
                    elseif ($recent)      { Add-Finding Medium 'WebRoot' "Server-side file created/modified since $($Since.ToString('yyyy-MM-dd'))" "Created $($f.CreationTime) Modified $($f.LastWriteTime)" $f.FullName $f.LastWriteTime }
                }
            } elseif ($ext -eq '.config' -and $recent) {
                Add-Finding Medium 'WebRoot' 'web/app config modified since look-back start (check for added handlers/modules/machineKey changes)' "Modified $($f.LastWriteTime)" $f.FullName $f.LastWriteTime
            } elseif ($ext -eq '.dll' -and $f.DirectoryName -match '\\bin(\\|$)' -and $recent) {
                Add-Finding Medium 'WebRoot' 'Assembly in bin\ created/modified since look-back start (possible .NET module/backdoor)' "Modified $($f.LastWriteTime)" $f.FullName $f.LastWriteTime
            }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- 5. Temp / staging locations
function Invoke-StagingScan {
    param($Ctx)
    Write-Section 'Temp and staging locations'
    $nameRules = @(
        @{ R = '^o_[a-z0-9]{6}\.txt$';   S = 'High';     N = 'Exploit command-output file (o_xxxxxx.txt)' }
        @{ R = '^nmx_[0-9a-f]{8}\.txt$'; S = 'High';     N = 'Exploit output file (nmx_*.txt)' }
        @{ R = '^nem_[0-9a-f]{8}\.txt$'; S = 'High';     N = 'GodPotato output file (nem_*.txt)' }
        @{ R = '^KB\d+\.tmp$';           S = 'Medium';   N = 'whoami output staging (KB<digits>.tmp)' }
        @{ R = '^[0-9a-f]{8}_svc\.cmd$'; S = 'High';     N = 'Persistence script (<8hex>_svc.cmd)' }
        @{ R = '^hdbnljaf';              S = 'High';     N = 'Observed staging file (hdbnljaf*)' }
        @{ R = '^(s\.b64|ncl\.b64|s\.tar|p\.ps1|rb\.ps1|z\.txt|t\d*\.vbs)$'; S = 'High'; N = 'Observed staging/loader file' }
        @{ R = '^(gp|grs|svc|cve|iis2|nw|netsrv|netsvc|nm-helper|winsvc|v8agent|FinalNimAgent|AGHelper_x64)\.exe$'; S = 'Critical'; N = 'Observed NemesIIS payload filename' }
        @{ R = '^GodPotato.*\.exe$';     S = 'Critical'; N = 'GodPotato privilege escalation tool' }
        @{ R = '^svchost\d?\.exe$';      S = 'Critical'; N = 'svchost.exe outside System32 (masquerading miner/RAT)' }
        @{ R = '^(install\.ps1|Invoke-ConPtyShell\.ps1|EfsRuntime\.cs\.gz|recovery-stage\.ps1|Administrator_svc\.ps1|tesst\.json|avkiller_2d\.zip|config_oegzvp\.tmp|m15\.dll)$'; S = 'Critical'; N = 'Observed NemesIIS tool/script filename' }
        @{ R = '^(MicrosoftEdgeUpdate\.cmd|WinComponent\.lnk)$'; S = 'Critical'; N = 'Observed persistence artefact' }
    )
    $textExt = '','.txt','.tmp','.ps1','.bat','.cmd','.vbs','.js','.b64','.log','.json','.hta','.cs','.py'

    $roots = New-Object System.Collections.Generic.List[object]
    foreach ($t in $Ctx.TempDirs) { $roots.Add(@{ P = $t; D = 4 }) }
    $roots.Add(@{ P = "$env:ProgramData"; D = 1 })
    $roots.Add(@{ P = "$env:SystemDrive\Users\Public"; D = 3 })
    $roots.Add(@{ P = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"; D = 1 })
    Get-ChildItem -LiteralPath "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $roots.Add(@{ P = (Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'); D = 1 })
    }

    foreach ($r in $roots) {
        foreach ($f in (Get-FilesSafe -Path $r.P -Depth $r.D)) {
            $n = $f.Name; $hit = $false
            foreach ($rule in $nameRules) {
                if ($n -match $rule.R) {
                    $sev = $rule.S
                    if ($n -match '^KB\d+\.tmp$' -and $f.DirectoryName -notmatch '\\Windows\\Temp$') { continue }
                    if ($n -match '^svchost' -and $f.DirectoryName -match '\\Windows\\(System32|SysWOW64|WinSxS)') { continue }
                    Add-Finding $sev 'Staging' $rule.N "Created $($f.CreationTime) Modified $($f.LastWriteTime) Size $($f.Length)" $f.FullName $f.CreationTime
                    $hit = $true
                }
            }
            if ($f.DirectoryName -match '\\(Start Menu\\Programs\\StartUp|Startup)$' -and ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since) -and $n -ne 'desktop.ini') {
                Add-Finding High 'Persistence' 'Startup-folder item created/modified since look-back start' "Created $($f.CreationTime)" $f.FullName $f.CreationTime
            }
            if (($n -in 'o','e') -and $f.Length -lt 5MB -and $f.LastWriteTime -ge $Since) {
                Add-Finding Medium 'Staging' "Extension-less '$n' file in temp (observed %TEMP%\o / %TEMP%\e output capture)" $null $f.FullName $f.LastWriteTime
            }
            # Content markers in small recent text files
            if ($f.Extension.ToLowerInvariant() -in $textExt -and $f.Length -lt 3MB -and ($f.LastWriteTime -ge $Since -or $hit)) {
                $t = Read-TextSafe $f.FullName -Max 3MB
                if ($t) {
                    $m = $script:MarkerRx.Match($t)
                    if ($m.Success) { Add-Finding High 'Staging' "Dropped file contains NemesIIS/tooling marker '$($m.Value)'" $null $f.FullName $f.LastWriteTime }
                    elseif ($IocIpRxText -and $t -match "(?<![\d.])(?:$IocIpRxText)(?![\d.])") { Add-Finding High 'Staging' "Dropped file references IOC IP $($Matches[0])" $null $f.FullName $f.LastWriteTime }
                    else {
                        $s = $script:SecretHuntRx.Match($t)
                        if ($s.Success) { Add-Finding Medium 'Staging' "Dropped file shows recon/secret-hunting command '$($s.Value)'" $null $f.FullName $f.LastWriteTime }
                    }
                }
            }
        }
    }

    # Directory-level indicators
    foreach ($d in @("$env:ProgramData\netsvc")) {
        if (Test-Path -LiteralPath $d) { Add-Finding Critical 'Staging' 'Monero miner payload folder (ProgramData\netsvc)' $null $d $null }
    }
    foreach ($t in $Ctx.TempDirs) {
        foreach ($d in (Get-FilesSafe -Path $t -Depth 2 -Directory)) {
            if ($d.Name -eq 'EdgeComponentStaging') { Add-Finding Critical 'Staging' 'Embedded Python staging folder (EdgeComponentStaging)' $null $d.FullName $d.CreationTime }
            if ($d.Name -match '^W\d+$' -and (Test-Path -LiteralPath (Join-Path $d.FullName 'WINMM.dll'))) {
                Add-Finding Critical 'Staging' 'Zoom/WINMM.dll side-loading folder (W<number>)' $null $d.FullName $d.CreationTime
            }
        }
    }
    # Side-loading pattern anywhere zoom.exe sits next to WINMM.dll outside a Zoom install
    foreach ($base in @("$env:SystemDrive\Users", "$env:ProgramData", "$env:windir\Temp")) {
        foreach ($z in (Get-FilesSafe -Path $base -Depth 6 -Filter 'zoom.exe')) {
            if ($z.DirectoryName -match '\\Zoom\\bin' ) { continue }
            if (Test-Path -LiteralPath (Join-Path $z.DirectoryName 'WINMM.dll')) {
                Add-Finding Critical 'Staging' 'zoom.exe with adjacent WINMM.dll outside a Zoom install (DLL side-loading)' $null $z.DirectoryName $z.CreationTime
            }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- 6. Hashes
function Invoke-HashScan {
    param($Ctx)
    if ($SkipHashing) { return }
    Write-Section 'Known-bad SHA-256 hash sweep'
    $exts = '.exe','.dll','.ps1','.bat','.cmd','.vbs','.js','.hta','.aspx','.ashx','.json','.gz','.zip','.tmp','.cs','.bin','.dat',''
    $targets = New-Object System.Collections.Generic.List[string]
    foreach ($t in $Ctx.TempDirs) { Get-FilesSafe -Path $t -Depth 4 | ForEach-Object { $targets.Add($_.FullName) } }
    Get-FilesSafe -Path $env:ProgramData -Depth 2 | ForEach-Object { $targets.Add($_.FullName) }
    Get-FilesSafe -Path "$env:SystemDrive\Users\Public" -Depth 3 | ForEach-Object { $targets.Add($_.FullName) }
    foreach ($root in $Ctx.PhysicalPaths) {
        Get-FilesSafe -Path $root -Depth 25 | Where-Object { $_.LastWriteTime -ge $Since -or $_.CreationTime -ge $Since } | ForEach-Object { $targets.Add($_.FullName) }
    }
    $n = 0
    foreach ($p in ($targets | Sort-Object -Unique)) {
        if ([IO.Path]::GetExtension($p).ToLowerInvariant() -notin $exts) { continue }
        $h = Get-Sha256 $p; if (-not $h) { continue }; $n++
        if ($script:IocHashes.ContainsKey($h))     { Add-Finding Critical 'Hash' "SHA-256 matches $($script:IocHashes[$h])" $h $p $null }
        elseif ($script:ContextHashes.ContainsKey($h) -and $p -notmatch '\\Zoom\\bin\\') { Add-Finding High 'Hash' "SHA-256 matches $($script:ContextHashes[$h]) outside Zoom install" $h $p $null }
    }
    Add-Finding Info 'Hash' "Hashed $n files against $($script:IocHashes.Count) IOC hashes" $null $null $null
}
#endregion

#region ---------------------------------------------------------------- 7. Processes
function Test-W3wpChild {
    param([string]$Image, [string]$CommandLine, $Time, [string]$Source)
    $exe = [IO.Path]::GetFileName("$Image").ToLowerInvariant()
    $cl = "$CommandLine"
    if ($exe -eq 'vbc.exe') { return 'vbc' }
    if ($AllowedW3wpChildren -contains $exe) { return }
    $sev = 'High'
    if ($script:MarkerRx.IsMatch($cl) -or $cl -match 'o_[a-z0-9]{6}\.txt|\\Windows\\TEMP\\o_|-EncodedCommand|DownloadString|iex\s*\(|irm\s*\(|urlcache|certutil.{0,20}-decode|schtasks\s+/create|net\s+user\s+\S+\s+\S+\s+/add|localgroup\s+administrators') { $sev = 'Critical' }
    Add-Finding $sev 'Process' "w3wp.exe spawned $exe ($Source) - command execution from IIS worker = treat as compromise" $cl $Image $Time
}

function Invoke-ProcessScan {
    Write-Section 'Running processes'
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $byPid = @{}; foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
    $iocNames = 'gp.exe','grs.exe','svc.exe','cve.exe','iis2.exe','nw.exe','netsrv.exe','netsvc.exe','nm-helper.exe','winsvc.exe','v8agent.exe','finalnimagent.exe','aghelper_x64.exe','xmrig.exe','godpotato-net4.exe','godpotato-net2.exe'
    foreach ($p in $procs) {
        $name = "$($p.Name)".ToLowerInvariant(); $path = "$($p.ExecutablePath)"; $cl = "$($p.CommandLine)"
        $parent = $byPid[[int]$p.ParentProcessId]
        if ($parent -and "$($parent.Name)" -ieq 'w3wp.exe') {
            [void](Test-W3wpChild -Image ($(if ($path) { $path } else { $name })) -CommandLine $cl -Time $p.CreationDate -Source 'live process')
        }
        if ($name -eq 'svchost.exe' -and $path -and $path -notmatch '\\Windows\\(System32|SysWOW64)\\svchost\.exe$') {
            Add-Finding Critical 'Process' 'svchost.exe running from non-system path' "PID $($p.ProcessId) $cl" $path $p.CreationDate
        }
        if ($iocNames -contains $name) { Add-Finding Critical 'Process' "Running process with NemesIIS payload name ($name)" "PID $($p.ProcessId) $cl" $path $p.CreationDate }
        if ($path -match '\\(Windows\\Temp|AppData\\Local\\Temp|ServiceProfiles\\[^\\]+\\AppData\\Local\\Temp|Users\\Public)\\' ) {
            Add-Finding High 'Process' 'Process executing from a temp/public folder' "PID $($p.ProcessId) $cl" $path $p.CreationDate
        }
        if ($path -match '^[A-Za-z]:\\ProgramData\\[^\\]+\.exe$') {
            Add-Finding High 'Process' 'Process executing directly from ProgramData root' "PID $($p.ProcessId) $cl" $path $p.CreationDate
        }
        if ($name -eq 'zoom.exe' -and $path -notmatch '\\Zoom\\bin\\') {
            Add-Finding High 'Process' 'zoom.exe running outside a Zoom install (WINMM.dll side-loading pattern)' "PID $($p.ProcessId)" $path $p.CreationDate
        }
        if ($name -match '^pythonw?\.exe$' -and $path -match 'EdgeComponentStaging|\\Temp\\') {
            Add-Finding Critical 'Process' 'Python running from temp staging (EdgeComponentStaging persistence)' "PID $($p.ProcessId) $cl" $path $p.CreationDate
        }
        if ($cl) {
            $m = $script:MarkerRx.Match($cl)
            if ($m.Success) { Add-Finding Critical 'Process' "Command line contains NemesIIS/tooling marker '$($m.Value)'" "PID $($p.ProcessId) $cl" $path $p.CreationDate }
            elseif ($cl -match '--bypass|--nosb|stratum\+|donate-level|-o\s+\S+:\d+\s+-u\s') { Add-Finding High 'Process' 'Miner-style command line' "PID $($p.ProcessId) $cl" $path $p.CreationDate }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- 8. Network
function Invoke-NetworkScan {
    Write-Section 'Network connections and DNS cache'
    $procNames = @{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procNames[$_.Id] = $_.ProcessName }
    $conns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.State -in 'Established','SynSent','CloseWait','TimeWait' })
    foreach ($c in $conns) {
        if ($script:IocIPs.Contains("$($c.RemoteAddress)")) {
            Add-Finding Critical 'Network' "Connection to NemesIIS IOC IP $($c.RemoteAddress):$($c.RemotePort)" "State $($c.State) PID $($c.OwningProcess) ($($procNames[[int]$c.OwningProcess]))" $null $null
        }
        if ($procNames[[int]$c.OwningProcess] -eq 'w3wp' -and $c.State -eq 'Established' -and $c.RemoteAddress -eq '169.254.169.254') {
            Add-Finding High 'Network' 'w3wp.exe connected to cloud metadata endpoint (credential theft)' "PID $($c.OwningProcess)" $null $null
        }
    }
    $dns = @(Get-DnsClientCache -ErrorAction SilentlyContinue)
    foreach ($d in $dns) {
        $e = "$($d.Entry)".TrimEnd('.')
        if ($script:IocDomains.Contains($e) -or ($script:IocDomains | Where-Object { $e.EndsWith('.' + $_, [StringComparison]::OrdinalIgnoreCase) })) {
            Add-Finding Critical 'Network' "DNS cache contains NemesIIS IOC domain $e" "$($d.Data)" $null $null
        } elseif ($script:SuspiciousDomainRx.IsMatch($e)) {
            Add-Finding Medium 'Network' "DNS cache contains infrastructure abused in NemesIIS campaigns ($e)" "$($d.Data)" $null $null
        }
        if ($script:IocIPs.Contains("$($d.Data)")) { Add-Finding Critical 'Network' "DNS cache resolves to IOC IP $($d.Data)" $e $null $null }
    }
}
#endregion

#region ---------------------------------------------------------------- 9. Persistence
function Invoke-PersistenceScan {
    param($Ctx)
    Write-Section 'Persistence (tasks, Run keys, services, accounts, WMI, IIS modules)'
    $badAction = [regex]::new('\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.(exe|cmd|bat|ps1)|pythonw|EdgeComponentStaging|-enc(odedcommand)?\s|DownloadString|iex|irm\s|mshta|certutil|_svc\.cmd|winsvc\.exe|netsvc', $RxOpt)

    # Scheduled tasks
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $acts = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' ;; '
        $full = "$($t.TaskPath)$($t.TaskName)"
        $reg = $null; try { if ($t.Date) { $reg = [datetime]$t.Date } } catch { }
        if ($t.TaskName -match '^(WinComponent|WinUpdate|WinWatchdog)$') {
            Add-Finding Critical 'Persistence' "Scheduled task name used by NemesIIS operators ($($t.TaskName))" $acts $full $reg
        } elseif ($t.TaskName -match '^MicrosoftEdgeUpdateTask[0-9A-Fa-f]{4}$') {
            Add-Finding Critical 'Persistence' 'Fake Edge update task (MicrosoftEdgeUpdateTask<4hex>)' $acts $full $reg
        } elseif ($script:MarkerRx.IsMatch($acts)) {
            Add-Finding Critical 'Persistence' 'Scheduled task action contains NemesIIS/tooling marker' $acts $full $reg
        } elseif ($badAction.IsMatch($acts)) {
            $sev = 'Medium'; if ($reg -and $reg -ge $Since) { $sev = 'High' }
            Add-Finding $sev 'Persistence' 'Scheduled task with suspicious action (temp/ProgramData path, encoded/download cradle, LOLBin)' $acts $full $reg
        } elseif ($reg -and $reg -ge $Since -and $t.TaskPath -notmatch '^\\Microsoft\\') {
            Add-Finding Low 'Persistence' 'Non-Microsoft scheduled task registered since look-back start' $acts $full $reg
        }
    }

    # Run / RunOnce keys (HKLM, Wow6432Node and every loaded user hive)
    $runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                 'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '_Classes$' } | ForEach-Object {
        $runKeys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
        $runKeys += "Registry::HKEY_USERS\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($k in $runKeys) {
        $props = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($pp in $props.PSObject.Properties) {
            if ($pp.Name -like 'PS*') { continue }
            $v = "$($pp.Value)"
            if ($pp.Name -eq 'WinComponent' -or $v -match 'winsvc\.exe') { Add-Finding Critical 'Persistence' "Run key '$($pp.Name)' (WinComponent/winsvc.exe persistence)" $v $k $null }
            elseif ($script:MarkerRx.IsMatch($v) -or $badAction.IsMatch($v)) { Add-Finding High 'Persistence' "Suspicious Run key value '$($pp.Name)'" $v $k $null }
        }
    }

    # Services
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        $pn = "$($s.PathName)"
        if ($badAction.IsMatch($pn) -or $script:MarkerRx.IsMatch($pn) -or ($pn -match '\\svchost\.exe' -and $pn -notmatch '\\Windows\\System32\\svchost\.exe')) {
            Add-Finding High 'Persistence' "Service '$($s.Name)' with suspicious binary path" $pn $s.Name $null
        }
    }

    # Local accounts
    try {
        foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
            if ($u.Name -match '^svc_iis') { Add-Finding Critical 'Persistence' "Backdoor-pattern local account '$($u.Name)' (svc_iis*)" "Enabled=$($u.Enabled) PasswordExpires=$($u.PasswordExpires) LastLogon=$($u.LastLogon)" $u.Name $u.PasswordLastSet }
            elseif ($u.Enabled -and $u.PasswordLastSet -and $u.PasswordLastSet -ge $Since) { Add-Finding Medium 'Persistence' "Enabled local account with password set since look-back start ($($u.Name))" "PasswordLastSet=$($u.PasswordLastSet)" $u.Name $u.PasswordLastSet }
        }
        foreach ($g in 'Administrators','Remote Desktop Users') {
            $m = @(Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue)
            Add-Finding Info 'Context' "Members of local '$g'" (($m.Name) -join '; ') $null $null
            foreach ($x in $m) { if ($x.Name -match 'svc_iis') { Add-Finding Critical 'Persistence' "svc_iis* account in local $g" $x.Name $null $null } }
        }
    } catch { Add-Finding Info 'Context' 'Get-LocalUser unavailable (domain controller or older OS) - review accounts manually' $null $null $null }

    # WMI event subscriptions
    try {
        $cons = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop)
        foreach ($c in $cons) {
            $body = "$($c.CommandLineTemplate) $($c.ScriptText)"
            $sev = 'Medium'; if ($badAction.IsMatch($body) -or $script:MarkerRx.IsMatch($body)) { $sev = 'High' }
            if ($c.Name -notin 'SCM Event Log Consumer','BVTConsumer') { Add-Finding $sev 'Persistence' "WMI event consumer '$($c.Name)' ($($c.CimClass.CimClassName))" $body $null $null }
        }
    } catch { }

    # Non-standard IIS native modules (common IIS backdoor technique)
    foreach ($m in $Ctx.GlobalModules) {
        if ($m.Image -and $m.Image -notmatch '\\Windows\\(System32|SysWOW64)\\inetsrv\\' -and $m.Image -notmatch '\\Microsoft\.NET\\Framework(64)?\\|\\IIS\\|\\Program Files( \(x86\))?\\(IIS|Microsoft|Common Files)') {
            Add-Finding High 'Persistence' "IIS global native module loaded from unusual path ($($m.Name))" $m.Image $m.Image $null
        } elseif ($m.Image -and (Test-Path -LiteralPath $m.Image)) {
            $fi = Get-Item -LiteralPath $m.Image -ErrorAction SilentlyContinue
            if ($fi -and $fi.LastWriteTime -ge $Since) { Add-Finding High 'Persistence' "IIS native module DLL modified since look-back start ($($m.Name))" "Modified $($fi.LastWriteTime)" $m.Image $fi.LastWriteTime }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- 10. Defender
function Invoke-DefenderScan {
    Write-Section 'Microsoft Defender state'
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        foreach ($x in @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension)) {
            if (-not $x) { continue }
            if ($x -match 'netsvc') { Add-Finding Critical 'Defender' 'Defender exclusion for netsvc miner folder' $x $null $null }
            elseif ($x -match '\\Temp|\\ProgramData|\\inetpub|\\Users\\Public|^[A-Za-z]:\\?$|\.exe$|^\.?(exe|dll|ps1)$') { Add-Finding High 'Defender' 'Broad or attacker-typical Defender exclusion' $x $null $null }
            else { Add-Finding Low 'Defender' 'Defender exclusion (review)' $x $null $null }
        }
        if ($pref.DisableRealtimeMonitoring) { Add-Finding High 'Defender' 'Real-time monitoring disabled' $null $null $null }
        if ($pref.DisableBehaviorMonitoring) { Add-Finding High 'Defender' 'Behavior monitoring disabled' $null $null $null }
        if ($pref.DisableScriptScanning)     { Add-Finding Medium 'Defender' 'Script scanning disabled' $null $null $null }
    } catch { Add-Finding Info 'Defender' 'Get-MpPreference unavailable (Defender not primary AV?) - check your EDR console for w3wp activity and telemetry gaps' $null $null $null }
    try {
        foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Since })) {
            $th = Get-MpThreat -ThreatID $d.ThreatID -ErrorAction SilentlyContinue
            Add-Finding High 'Defender' "Defender detection: $($th.ThreatName)" (($d.Resources) -join '; ') $d.ProcessName $d.InitialDetectionTime
        }
    } catch { }
}
#endregion

#region ---------------------------------------------------------------- 11. Event logs
function Invoke-EventLogScan {
    Write-Section 'Event logs'
    $ms = [int64]((Get-Date) - $Since).TotalMilliseconds
    $tx = "TimeCreated[timediff(@SystemTime) <= $ms]"
    $w3 = @("$env:windir\System32\inetsrv\w3wp.exe", "$env:windir\SysWOW64\inetsrv\w3wp.exe") |
          ForEach-Object { $_; $_.ToLowerInvariant() } | Sort-Object -Unique

    # --- Sysmon
    $sys = 'Microsoft-Windows-Sysmon/Operational'
    if (Get-WinEvent -ListLog $sys -ErrorAction SilentlyContinue) {
        $parentX = ($w3 | ForEach-Object { "Data[@Name='ParentImage']='$_'" }) -join ' or '
        $vbc = New-Object System.Collections.Generic.List[datetime]
        foreach ($e in (Get-EventsXPath $sys "*[System[EventID=1 and $tx]] and *[EventData[$parentX]]")) {
            $d = Get-EventDataMap $e
            if ((Test-W3wpChild -Image $d.Image -CommandLine $d.CommandLine -Time $e.TimeCreated -Source 'Sysmon 1') -eq 'vbc') { $vbc.Add($e.TimeCreated) }
        }
        if ($vbc.Count) { $s = $vbc | Sort-Object; Add-Finding Medium 'EventLog' "w3wp.exe -> vbc.exe compilations: $($vbc.Count) (2 per compile; legit only for VB apps/deployments)" "first $($s[0]) last $($s[-1])" $null $s[0] }

        foreach ($e in (Get-EventsSafe @{ LogName = $sys; Id = 11, 23, 26; StartTime = $Since })) {
            $d = Get-EventDataMap $e; $tf = "$($d.TargetFilename)"
            if ($tf -match '\\o_[a-z0-9]{6}\.txt$|\\nmx_[0-9a-f]{8}\.txt$|\\nem_[0-9a-f]{8}\.txt$|zz_probe\.txt$|\\(s\.b64|p\.ps1|rb\.ps1|gp\.exe|grs\.exe|svc\.exe|cve\.exe|v8agent\.exe|nw\.exe|netsrv\.exe|winsvc\.exe|AGHelper_x64\.exe)$|\\w[0-9a-f]{8}\.aspx$|\\nxw3b\.aspx$|\\_vti_[0-9a-f]{6}\.aspx$|\\Temp\\svchost\d?\.exe$|EdgeComponentStaging|WinComponent\.lnk$|MicrosoftEdgeUpdate\.cmd$') {
                $act = @{ 11 = 'created'; 23 = 'deleted (archived by Sysmon if configured)'; 26 = 'deleted' }[$e.Id]
                Add-Finding High 'EventLog' "Sysmon $($e.Id): NemesIIS artefact $act by $([IO.Path]::GetFileName($d.Image))" $tf $d.Image $e.TimeCreated
            } elseif ($e.Id -eq 11 -and $d.Image -match '\\(w3wp|vbc)\.exe$' -and $tf -match '\.(aspx|ashx|asmx|exe|ps1|bat|cmd)$' -and $tf -notmatch 'Temporary ASP\.NET Files') {
                Add-Finding High 'EventLog' "Sysmon 11: $([IO.Path]::GetFileName($d.Image)) wrote executable/server-side file" $tf $d.Image $e.TimeCreated
            }
        }
        foreach ($e in (Get-EventsSafe @{ LogName = $sys; Id = 3; StartTime = $Since })) {
            $d = Get-EventDataMap $e
            if ($script:IocIPs.Contains("$($d.DestinationIp)")) { Add-Finding Critical 'EventLog' "Sysmon 3: connection to IOC IP $($d.DestinationIp):$($d.DestinationPort)" $d.Image $d.Image $e.TimeCreated }
            elseif ($d.Image -match '\\w3wp\.exe$' -and $d.DestinationIp -eq '169.254.169.254') { Add-Finding High 'EventLog' 'Sysmon 3: w3wp.exe contacted cloud metadata service' $null $d.Image $e.TimeCreated }
        }
        foreach ($e in (Get-EventsSafe @{ LogName = $sys; Id = 22; StartTime = $Since })) {
            $d = Get-EventDataMap $e; $q = "$($d.QueryName)".TrimEnd('.')
            if ($script:IocDomains.Contains($q)) { Add-Finding Critical 'EventLog' "Sysmon 22: DNS query for IOC domain $q" $d.Image $d.Image $e.TimeCreated }
            elseif ($script:SuspiciousDomainRx.IsMatch($q)) { Add-Finding Medium 'EventLog' "Sysmon 22: DNS query for campaign-associated infrastructure $q" $d.Image $d.Image $e.TimeCreated }
        }
    } else { Add-Finding Info 'EventLog' 'Sysmon not installed - process/file telemetry limited to Security 4688 and live state' $null $null $null }

    # --- Security
    $parentX = ($w3 | ForEach-Object { "Data[@Name='ParentProcessName']='$_'" }) -join ' or '
    $sec4688 = Get-EventsXPath 'Security' "*[System[EventID=4688 and $tx]] and *[EventData[$parentX]]"
    $vbc = 0
    foreach ($e in $sec4688) {
        $d = Get-EventDataMap $e
        if ((Test-W3wpChild -Image $d.NewProcessName -CommandLine $d.CommandLine -Time $e.TimeCreated -Source 'Security 4688') -eq 'vbc') { $vbc++ }
    }
    if ($vbc) { Add-Finding Medium 'EventLog' "Security 4688: w3wp.exe -> vbc.exe x$vbc (baseline against normal VB compilation)" $null $null $null }
    if (-not (Get-EventsSafe @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -Max 1)) {
        Add-Finding Info 'EventLog' 'No Security 4688 events in window - process creation auditing likely disabled' $null $null $null
    }

    $procX = ($w3 | ForEach-Object { "Data[@Name='ProcessName']='$_'" }) -join ' or '
    foreach ($e in (Get-EventsXPath 'Security' "*[System[EventID=4663 and $tx]] and *[EventData[$procX]]")) {
        $d = Get-EventDataMap $e
        if ("$($d.ObjectName)" -match 'aspnet_webadmin.*default\.aspx' -and "$($d.AccessList)" -match '%%4416') {
            Add-Finding Critical 'EventLog' 'Security 4663: w3wp.exe read WinSxS aspnet_webadmin default.aspx (NemesIIS carrier read)' $d.ObjectName $d.ProcessName $e.TimeCreated
        }
    }

    foreach ($e in (Get-EventsSafe @{ LogName = 'Security'; Id = 4720, 4732, 4698, 1102; StartTime = $Since })) {
        $d = Get-EventDataMap $e
        switch ($e.Id) {
            4720 { $sev = 'High'; if ("$($d.TargetUserName)" -match '^svc_iis') { $sev = 'Critical' }
                   Add-Finding $sev 'EventLog' "Security 4720: local account created '$($d.TargetUserName)' by $($d.SubjectUserName)" $null $null $e.TimeCreated }
            4732 { if ("$($d.TargetUserName)" -match 'Administrators|Remote Desktop Users') {
                   Add-Finding High 'EventLog' "Security 4732: member added to $($d.TargetUserName) by $($d.SubjectUserName)" "$($d.MemberSid) $($d.MemberName)" $null $e.TimeCreated } }
            4698 { $sev = 'Medium'; if ($script:MarkerRx.IsMatch("$($d.TaskContent)") -or "$($d.TaskName)" -match 'WinComponent|WinUpdate|WinWatchdog|MicrosoftEdgeUpdateTask[0-9A-Fa-f]{4}$') { $sev = 'Critical' }
                   Add-Finding $sev 'EventLog' "Security 4698: scheduled task created $($d.TaskName) by $($d.SubjectUserName)" $null $null $e.TimeCreated }
            1102 { Add-Finding High 'EventLog' "Security log cleared by $($d.SubjectUserName)" $null $null $e.TimeCreated }
        }
    }

    # --- System
    foreach ($e in (Get-EventsSafe @{ LogName = 'System'; Id = 7045, 104; StartTime = $Since })) {
        if ($e.Id -eq 104) { Add-Finding High 'EventLog' 'System 104: an event log was cleared' $e.Message $null $e.TimeCreated; continue }
        $d = Get-EventDataMap $e; $ip = "$($d.ImagePath)"
        $sev = 'Medium'; if ($ip -match '\\Temp\\|\\ProgramData\\|\\Users\\Public|powershell|cmd\.exe|%COMSPEC%') { $sev = 'High' }
        Add-Finding $sev 'EventLog' "System 7045: service installed '$($d.ServiceName)'" $ip $null $e.TimeCreated
    }

    # --- PowerShell
    foreach ($e in (Get-EventsSafe @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $Since })) {
        $sb = "$($e.Properties[2].Value)"
        $m = $script:MarkerRx.Match($sb)
        if ($m.Success) { Add-Finding High 'EventLog' "PowerShell 4104: script block contains '$($m.Value)'" $sb.Substring(0, [Math]::Min(1500, $sb.Length)) "$($e.Properties[4].Value)" $e.TimeCreated; continue }
        if ($IocIpRxText -and $sb -match "(?<![\d.])(?:$IocIpRxText)(?![\d.])") { Add-Finding Critical 'EventLog' "PowerShell 4104: script block references IOC IP $($Matches[0])" $sb.Substring(0, [Math]::Min(1500, $sb.Length)) $null $e.TimeCreated; continue }
        if ($sb -match 'ScriptBlock\]::Create|\$_\s*-\s*\d{2,3}\s*\}|Net\.WebClient.{0,40}download|Reflection\.Assembly\]::Load\(|AddExclusion|Add-MpPreference') {
            $s = $script:SecretHuntRx.Match($sb)
            Add-Finding Medium 'EventLog' 'PowerShell 4104: loader-style script block (reflection/obfuscation/download/Defender change)' $sb.Substring(0, [Math]::Min(1500, $sb.Length)) $null $e.TimeCreated
        }
    }
    foreach ($e in (Get-EventsSafe @{ LogName = 'Windows PowerShell'; Id = 400, 800; StartTime = $Since })) {
        $msg = "$($e.Message)"
        if ($msg -match 'HostApplication=.*(-enc|-EncodedCommand|DownloadString|iex|irm\s)' -and ($script:MarkerRx.IsMatch($msg) -or $msg -match 'NoP.{0,20}NonI.{0,20}Exec\s+Bypass')) {
            $h = [regex]::Match($msg, 'HostApplication=[^\r\n]+').Value
            Add-Finding High 'EventLog' "Windows PowerShell $($e.Id): encoded/download-cradle host application" $h $null $e.TimeCreated
        }
    }

    # --- ASP.NET application events (failed/500 exploit attempts often leave compile errors here)
    foreach ($e in (Get-EventsSafe @{ LogName = 'Application'; Id = 1309, 1310, 1325; StartTime = $Since })) {
        $msg = "$($e.Message)"
        if ($msg -match 'aspnet_webadmin|WinSxS|__ctrl|NEMESIIS|#ExternalSource|/\.\.\./') {
            Add-Finding High 'EventLog' "ASP.NET $($e.Id): event references NemesIIS carrier/injection" ([regex]::Match($msg, '(?s).{0,700}(aspnet_webadmin|WinSxS|__ctrl|NEMESIIS|ExternalSource).{0,300}').Value) $null $e.TimeCreated
        } elseif ($msg -match 'BC\d{5}' -and $msg -match '\.aspx') {
            Add-Finding Low 'EventLog' "ASP.NET $($e.Id): VB compilation error (review for injected-code attempts)" ([regex]::Match($msg, '(?s).{0,500}BC\d{5}.{0,200}').Value) $null $e.TimeCreated
        }
    }

    # --- Task Scheduler operational
    foreach ($e in (Get-EventsSafe @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106; StartTime = $Since })) {
        $tn = "$($e.Properties[0].Value)"
        if ($tn -notmatch '^\\Microsoft\\') {
            $sev = 'Low'; if ($tn -match 'WinComponent|WinUpdate|WinWatchdog|MicrosoftEdgeUpdateTask[0-9A-Fa-f]{4}$') { $sev = 'Critical' }
            Add-Finding $sev 'EventLog' "TaskScheduler 106: task registered $tn" "$($e.Properties[1].Value)" $null $e.TimeCreated
        }
    }

    # --- Defender operational
    foreach ($e in (Get-EventsSafe @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 5001, 5007, 5010, 5012; StartTime = $Since })) {
        $msg = "$($e.Message)"
        switch ($e.Id) {
            { $_ -in 1116, 1117 } { Add-Finding High 'EventLog' "Defender $($e.Id): malware detected/actioned" ([regex]::Match($msg, '(?s)Name:.{0,400}').Value) $null $e.TimeCreated }
            5001 { Add-Finding High 'EventLog' 'Defender 5001: real-time protection disabled' $null $null $e.TimeCreated }
            { $_ -in 5010, 5012 } { Add-Finding High 'EventLog' "Defender $($e.Id): scanning disabled" $null $null $e.TimeCreated }
            5007 { if ($msg -match 'Exclusions') { $sev = 'Medium'; if ($msg -match 'netsvc|\\Temp|ProgramData|inetpub') { $sev = 'High' }
                   Add-Finding $sev 'EventLog' 'Defender 5007: exclusion configuration changed' ([regex]::Match($msg, '(?s)New value:.{0,400}').Value) $null $e.TimeCreated } }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- Main
$hostName = $env:COMPUTERNAME
if (-not $OutputDir) { $OutputDir = Join-Path $env:SystemDrive ("NemesIIS_Triage_{0}_{1:yyyyMMdd_HHmmss}" -f $hostName, $script:StartTime) }
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

Write-Host "NemesIIS (CVE-2026-142748) hunt - $hostName - looking back to $($Since.ToString('yyyy-MM-dd'))" -ForegroundColor Cyan
Write-Host "Output: $OutputDir" -ForegroundColor Cyan
if (-not (Test-IsAdmin)) { Write-Warning 'Not running elevated: Security log, other profiles, applicationHost.config and many files will be unreadable.' }
if ($IocFile) { Import-IocFile -Path $IocFile; $IocIpRxText = (($script:IocIPs | ForEach-Object { [regex]::Escape($_) }) -join '|') }

$ctx = Get-IisContext
Add-Finding Info 'Context' 'Web roots scanned' ($ctx.PhysicalPaths -join '; ') $null $null
Add-Finding Info 'Context' 'IIS log directories' ($ctx.LogDirs -join '; ') $null $null

Invoke-ExposureCheck   -Ctx $ctx
if (-not $SkipWebLogs)    { Invoke-WebLogScan -Ctx $ctx }
if (-not $SkipFileSystem) {
    Invoke-TempAspNetScan -Ctx $ctx
    Invoke-WebRootScan    -Ctx $ctx
    Invoke-StagingScan    -Ctx $ctx
    Invoke-HashScan       -Ctx $ctx
}
Invoke-ProcessScan
Invoke-NetworkScan
Invoke-PersistenceScan -Ctx $ctx
Invoke-DefenderScan
if (-not $SkipEventLogs)  { Invoke-EventLogScan }

# ---- Output
$sorted = $script:Findings | Sort-Object @{ e = { $script:SevRank[$_.Severity] }; Descending = $true }, Category, Time
$sorted | Export-Csv -Path (Join-Path $OutputDir 'Findings.csv') -NoTypeInformation -Encoding UTF8
$sorted | ConvertTo-Json -Depth 4 | Out-File -FilePath (Join-Path $OutputDir 'Findings.json') -Encoding UTF8
if ($script:WebHits.Count) {
    $script:WebHits | Sort-Object Time | Export-Csv -Path (Join-Path $OutputDir 'WebLogHits.csv') -NoTypeInformation -Encoding UTF8
}

$counts = [ordered]@{}
foreach ($s in 'Critical','High','Medium','Low','Info') { $counts[$s] = @($script:Findings | Where-Object Severity -eq $s).Count }
$verdict = if ($counts.Critical) { 'COMPROMISE INDICATED' } elseif ($counts.High) { 'LIKELY EXPLOITED OR EXPOSED - INVESTIGATE' } elseif ($counts.Medium) { 'SUSPICIOUS - REVIEW' } else { 'NO STRONG INDICATORS FOUND (not proof of absence)' }

$summary = @"
NemesIIS (CVE-2026-142748) triage summary
Host       : $hostName
Run        : $($script:StartTime) -> $(Get-Date)
Look-back  : $($Since.ToString('yyyy-MM-dd'))
Verdict    : $verdict
Findings   : Critical=$($counts.Critical) High=$($counts.High) Medium=$($counts.Medium) Low=$($counts.Low) Info=$($counts.Info)
Web hits   : $($script:WebHits.Count) suspicious log lines (WebLogHits.csv)

Top findings:
$(($sorted | Where-Object { $script:SevRank[$_.Severity] -ge 3 } | Select-Object -First 40 | ForEach-Object { "  [$($_.Severity)] $($_.Category): $($_.Indicator)  $($_.Path)" }) -join "`r`n")

If any Critical/High finding is confirmed:
  - Isolate the server; preserve memory, IIS/HTTPERR logs, Temporary ASP.NET Files and the web roots BEFORE cleanup.
  - Patch (December 2026 .NET/Windows updates) and reboot - but patching does NOT evict the attacker.
  - Rotate ALL ASP.NET machineKeys (explicit and AutoGenKeys) on every server sharing them; invalidate sessions.
  - Rotate secrets in web.config / connection strings, and cloud instance-role / managed-identity credentials.
  - Remove web shells, persistence (tasks, Run keys, Startup, svc_iis* accounts), Defender exclusions; hunt laterally
    (GodPotato -> SYSTEM, domain/subnet enumeration and reverse shells to DCs were observed).
"@
$summary | Out-File -FilePath (Join-Path $OutputDir 'Summary.txt') -Encoding UTF8

Write-Host "`n$summary" -ForegroundColor $(if ($counts.Critical -or $counts.High) { 'Red' } elseif ($counts.Medium) { 'Yellow' } else { 'Green' })
Write-Host "Reports written to $OutputDir" -ForegroundColor Cyan

if ($counts.Critical) { exit 3 } elseif ($counts.High) { exit 2 } elseif ($counts.Medium) { exit 1 } else { exit 0 }
#endregion