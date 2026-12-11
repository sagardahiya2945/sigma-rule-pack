# MITRE ATT&CK Coverage

This pack contains **18 Sigma rules** covering **19 ATT&CK techniques**
across **11 tactics**, all for Windows endpoints (Sysmon process
creation / process access / registry / DNS telemetry, plus the Windows
Security event log).

| Tactic | Technique | Rule(s) |
|---|---|---|
| Initial Access | T1566.001 Spearphishing Attachment | Office Application Spawning Suspicious Child Process |
| Execution | T1059.001 PowerShell | PowerShell Execution With Encoded Command |
| Execution | T1047 Windows Management Instrumentation | Suspicious Process Spawned by WMI Provider Host |
| Execution | T1053.005 Scheduled Task | Scheduled Task Created via Schtasks Command Line |
| Execution | T1569.002 Service Execution | Service Created on Remote Host via Sc.exe |
| Persistence | T1547.001 Registry Run Keys / Startup Folder | Registry Run Key Persistence |
| Persistence | T1053.005 Scheduled Task | Scheduled Task Created via Schtasks Command Line |
| Persistence | T1136.001 Create Local Account | Local User Account Created via Net Command |
| Persistence | T1197 BITS Jobs | BITS Abuse for Remote File Download |
| Privilege Escalation | T1548.002 Bypass User Account Control | UAC Bypass via Ms-Settings Registry Hijack |
| Defense Evasion | T1070.001 Clear Windows Event Logs | Windows Security Event Log Cleared |
| Defense Evasion | T1562.001 Impair Defenses: Disable or Modify Tools | Windows Defender Tampering via PowerShell |
| Defense Evasion | T1548.002 Bypass User Account Control | UAC Bypass via Ms-Settings Registry Hijack |
| Defense Evasion | T1105 Ingress Tool Transfer (LOLBin cradle) | Certutil Downloading Remote File |
| Defense Evasion | T1059.001 PowerShell (encoded/obfuscated) | PowerShell Execution With Encoded Command |
| Defense Evasion | T1197 BITS Jobs | BITS Abuse for Remote File Download |
| Credential Access | T1003.001 OS Credential Dumping: LSASS Memory | Suspicious Access to LSASS Process Memory |
| Credential Access | T1003.001 OS Credential Dumping: LSASS Memory | Mimikatz Credential Dumping Command Line Patterns |
| Discovery | T1018 Remote System Discovery | Suspicious System and Domain Discovery Commands |
| Discovery | T1087.002 Domain Account Discovery | Suspicious System and Domain Discovery Commands |
| Discovery | T1033 System Owner/User Discovery | Suspicious System and Domain Discovery Commands |
| Lateral Movement | T1021.002 SMB/Windows Admin Shares | PsExec Remote Execution Tool Activity |
| Lateral Movement | T1021.002 SMB/Windows Admin Shares | Service Created on Remote Host via Sc.exe |
| Command and Control | T1105 Ingress Tool Transfer | Certutil Downloading Remote File |
| Command and Control | T1071.004 Application Layer Protocol: DNS | Possible DNS Tunnelling - Long Encoded Subdomain Queries |
| Exfiltration | T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (DNS) | Possible DNS Tunnelling - Long Encoded Subdomain Queries |
| Impact | T1490 Inhibit System Recovery | System Recovery Inhibited via Built-in Tools |

## Coverage by tactic (rule count)

| Tactic | Rules |
|---|---|
| Defense Evasion | 6 |
| Execution | 6 |
| Persistence | 4 |
| Command and Control | 2 |
| Credential Access | 2 |
| Lateral Movement | 2 |
| Initial Access | 1 |
| Privilege Escalation | 1 |
| Discovery | 1 |
| Exfiltration | 1 |
| Impact | 1 |

The pack is deliberately weighted towards the middle of the kill chain —
execution, persistence and defense evasion are where endpoint telemetry
is richest and where a SOC gets the most chances to interrupt an
intrusion before impact. Reconnaissance and Resource Development are
out of scope by design: they happen outside the victim network and
produce no Windows endpoint telemetry to detect.
