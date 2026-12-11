## What it checks

* Patch status and exposure: whether the fix updates are installed, the .NET release, Server 2012 hosts (which have no fix), UseLegacyPathHandling, an old or missing targetFramework, and whether machine keys are exposed. Microsoft's guide has no entry for Server 2012 or 2012 R2, so those servers should be treated as vulnerable and unpatchable. 
socradar
* IIS and HTTPERR logs: the /:",1) path start, /.../ traversal, the WinSxS aspnet_webadmin page used as the carrier, the /(X(A))/ token, Unicode quotes and line separators (raw and encoded), injected VB code, PoC markers, reads of o_xxxxxx.txt output files, known web shell names, and IP addresses from the IOC list. It also flags very long paths, because a path over 259 characters skips the suspicious-path check. It ignores status codes when deciding what's suspicious, since exploit requests came back with both 500 and 200. 
huntress
* Temporary ASP.NET Files: generated .vb source and App_Web_*.dll files that contain the breakout code or PoC strings. DLLs are checked for both ASCII and UTF-16 strings.
Web roots: w<8hex>.aspx, nxw3b.aspx and _vti_<6hex>.aspx shells, zz_probe.txt, a staged c.exe, plus a content score for generic web shells.
Temp and staging folders, including the NetworkService temp folder: output files, miners, GodPotato, .b64 staging files, Zoom/WINMM.dll side-loading, and marker strings inside dropped files.
* SHA-256 sweep against about 20 published hashes.
* Running processes and network: unexpected children of w3wp, svchost.exe running outside System32, live connections and DNS cache entries matching the IOCs.
* Persistence: the WinComponent, WinUpdate and WinWatchdog tasks, fake MicrosoftEdgeUpdateTask<4hex> tasks, Run keys, Startup folders, svc_iis* accounts, WMI subscriptions, and IIS native modules loaded from odd paths.
* Defender and event logs: exclusions, Sysmon 1/3/11/22/23/26, Security 4688/4663/4720/4732/4698/1102, System 7045, PowerShell 4104, ASP.NET 1309, and Task Scheduler and Defender events.

## How to run it

Run it elevated in 64-bit PowerShell:
```
powershell
.\Invoke-NemesIISHunt.ps1 -Since 2026-12-01 -IocFile .\20261210_IoC_NemesIIS.csv