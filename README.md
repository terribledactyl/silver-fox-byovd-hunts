# Silver Fox BYOVD Detection Hunts (Microsoft 365 Defender KQL)

## Overview

This repository provides **Microsoft 365 Defender Advanced Hunting (KQL) queries** designed to detect activity consistent with **Silver Fox** (a.k.a. SwimSnake, Valley Thief, Void Arachne, UTG-Q-1000) campaigns.

**Technique:** Silver Fox leverages a **Bring Your Own Vulnerable Driver (BYOVD)** approach using a **Microsoft‑signed but vulnerable WatchDog driver** (`amsdk.sys`, version 1.0.600). Once loaded, the driver can:
- **Terminate or impede endpoint security processes** (including some Protected/Protected Light processes).
- **Aid local privilege escalation** via weak device ACLs.
- Facilitate loaders that **deploy ValleyRAT (Winos 4.0)**, often with anti‑analysis checks.

A later driver build (`wamsdk.sys`) exists, but adversaries have been observed modifying non‑authenticated certificate metadata to **retain a valid signature while changing the file hash**, evading simple hash‑based blocks. Accordingly, these hunts emphasize **behavioral signals** over static IOCs.

Further reading: [Silver Fox Exploits Microsoft-Signed WatchDog Driver](https://thehackernews.com/2025/09/silver-fox-exploits-microsoft-signed.html?&web_view=true)

---

## What These Hunts Provide

The queries enable you to:
1. **Detect kernel driver service creation** attempted from user‑writable or transient paths.
2. **Identify non‑standard driver loads** (e.g., `\Users\`, `\Temp\`, `\ProgramData\`).
3. **Correlate the full BYOVD chain**: service creation → file drop → driver load → EDR‑kill attempts.
4. **Spot privileged OpenProcess access** against security tools (terminate intent).
5. **Find freshly created `.sys` files** that are immediately loaded as drivers.

> **Scope:** Five hunts are provided below. Tweak lookbacks and allowlists for your environment.

---

## KQL Hunts

### 1) Driver Service Creation From Suspicious Paths
Detects service creation commands that point to a kernel driver (`.sys`) located in user‑writable or transient directories.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("sc.exe","powershell.exe","pwsh.exe","cmd.exe","rundll32.exe")
| where ProcessCommandLine has_any ("create","type=","KernelDriver","New-Service","Add-Service")
| extend binpath = iff(ProcessCommandLine has "binPath=", extract(@"binPath=(""[^""]+""|\S+)", 1, ProcessCommandLine), "")
| extend hasSys = ProcessCommandLine has ".sys" or binpath endswith ".sys"
| where hasSys
| where ProcessCommandLine has_any ("\\Users\\","\\AppData\\","\\Windows\\Temp\\","\\ProgramData\\","\\Public\\")
   or binpath has_any ("\\Users\\","\\AppData\\","\\Windows\\Temp\\","\\ProgramData\\","\\Public\\")
| project Timestamp, DeviceName, InitiatingProcessAccountName, FileName, ProcessCommandLine, binpath
| order by Timestamp desc
```

---

### 2) Non‑Standard Driver Load With Publisher Filtering
Flags driver loads from atypical folders and highlights publisher allowlist status.
```kql
DeviceDriverEvents
| where Timestamp > ago(7d)
| where FileName endswith ".sys"
| where FolderPath has_any ("\\Users\\","\\AppData\\","\\Windows\\Temp\\","\\ProgramData\\","\\Public\\")
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp), dcount(DeviceName) by FileName, FolderPath, Signed, Signer, Issuer
| extend AllowedPublisher = iff(Signer in~ ("Microsoft Windows","Microsoft Windows Hardware Compatibility Publisher",
                                            "VMware, Inc.","Intel(R) Corporation","NVIDIA Corporation","Advanced Micro Devices, Inc."), "Yes", "No")
| order by AllowedPublisher asc, LastSeen desc
```

---

### 3) WatchDog/AMSDK Name Heuristics (Load/Drop/Service Mentions)
Heuristic names for quick discovery across driver loads, file drops, and service creation commands.
```kql
let Loads = DeviceDriverEvents
| where Timestamp > ago(7d)
| where tolower(FileName) has_any ("amsdk.sys","wamsdk.sys","watchdog","zemana","zam64.sys","zam32.sys")
  or tolower(FolderPath) has_any ("amsdk","wamsdk","watchdog","zemana","zam");
let ServiceCreates = DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("sc.exe","powershell.exe","pwsh.exe")
| where tolower(ProcessCommandLine) has_any ("amsdk","wamsdk","watchdog","zemana","zam");
let Drops = DeviceFileEvents
| where Timestamp > ago(7d)
| where tolower(FileName) has_any ("amsdk","wamsdk","watchdog","zemana","zam")
  and ActionType in~ ("FileCreated","FileRenamed");
Loads | union ServiceCreates | union Drops | order by Timestamp desc
```

---

### 4) EDR‑Kill Attempt Via Privileged OpenProcess
Looks for high‑privilege OpenProcess/ProcessTampering events targeting common EDR/AV processes.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ActionType in~ ("ProcessTampering","OpenProcess")
| where AdditionalFields has_any ("0x00100000","0x1fffff","PROCESS_TERMINATE")
| where TargetProcessName has_any ("MsMpEng.exe","SenseIR.exe","SenseNdr.exe","SentinelAgent.exe","elastic-endpoint.exe","Sophos*","CySrv*","bdagent.exe","kavsvc.exe","TRUFOS.exe","xagt.exe")
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine,
         TargetProcessName, TargetProcessId, AdditionalFields
| order by Timestamp desc
```

---

### 5) Full Attack Chain Correlation (Service → Drop → Load → EDR‑Kill)
Correlates the expected BYOVD sequence within tight time windows for high‑confidence findings.
```kql
let ServiceInstalls = DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("sc.exe","powershell.exe","pwsh.exe")
| where ProcessCommandLine has_any ("create","type= kernel","KernelDriver","New-Service")
| extend DriverPath = extract(@"(binPath=)?(\"([^\"]+\.sys)\"|(\S+\.sys))", 3, ProcessCommandLine)
| project SI_Time=Timestamp, DeviceId, DeviceName, SI_Cmd=ProcessCommandLine, SI_Image=FileName, DriverPath;
let FileDrops = DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName endswith ".sys" and ActionType in~ ("FileCreated","FileRenamed")
| project FD_Time=Timestamp, DeviceId, DeviceName, FD_Path=FolderPath, FD_File=FileName, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine;
let DriverLoads = DeviceDriverEvents
| where Timestamp > ago(7d)
| where FileName endswith ".sys"
| project DL_Time=Timestamp, DeviceId, DeviceName, DL_Path=FolderPath, DL_File=FileName, Signed, Signer, Issuer, InitiatingProcessFileName, InitiatingProcessCommandLine;
let EDRKill = DeviceProcessEvents
| where Timestamp > ago(7d)
| where ActionType in~ ("ProcessTampering","OpenProcess")
| where AdditionalFields has_any ("0x00100000","0x1fffff")
| where TargetProcessName has_any ("MsMpEng.exe","SenseIR.exe","SenseNdr.exe","SentinelAgent.exe","elastic-endpoint.exe","Sophos*","CySrv*","bdagent.exe","kavsvc.exe","TRUFOS.exe","xagt.exe")
| project EK_Time=Timestamp, DeviceId, DeviceName, TargetProcessName, InitiatingProcessFileName, InitiatingProcessCommandLine, AdditionalFields;
ServiceInstalls
| join kind=leftouter FileDrops on DeviceId
| where isnull(DriverPath) or (isnotempty(DriverPath) and (FD_Path has DriverPath or strcat(FD_Path,"\\",FD_File) has DriverPath))
| where isnull(FD_Time) or (FD_Time between (SI_Time - 10m .. SI_Time + 10m))
| join kind=leftouter DriverLoads on DeviceId
| where (DL_Time between (coalesce(FD_Time, SI_Time) .. coalesce(FD_Time, SI_Time) + 10m))
| join kind=leftouter EDRKill on DeviceId
| where (EK_Time between (DL_Time .. DL_Time + 10m))
| project DeviceName, SI_Time, SI_Image, SI_Cmd, DriverPath, FD_Time, FD_Path, FD_File, SHA1,
          DL_Time, DL_Path, DL_File, Signed, Signer, Issuer, EK_Time, TargetProcessName,
          KillSrc=InitiatingProcessFileName1, KillCmd=InitiatingProcessCommandLine1
| order by SI_Time desc
```

---

## Usage Notes

- Convert **Hunt #5** to a **Custom Detection Rule** (short suppression to prevent alert storms).
- Maintain allowlists for known OEM driver updaters, EDR deployment tools, and driver‑test machines.
- Enforce Microsoft Vulnerable Driver Blocklist (Core Isolation → Memory Integrity / HVCI) and consider WDAC.
- Use these hunts as building blocks for MDE Workbooks and dashboards tracking BYOVD activity.
