# Detection Rule: Credential Access (LSASS)

## Overview
- **Rule Name:** LSASS Memory Dump Attempt
- **Severity:** Critical
- **Risk Score:** 95/100
- **MITRE Technique:** [T1003.001](https://attack.mitre.org/techniques/T1003/001/) (OS Credential Dumping: LSASS Memory)

## Objective
Detect attempts by unauthorized processes to read or dump the memory of the Local Security Authority Subsystem Service (`lsass.exe`). Attackers use tools like Mimikatz or ProcDump to extract NTLM hashes and Kerberos tickets from this process.

## Log Sources & Event IDs
- **Log Provider:** Sysmon
- **Event IDs Required:** 
  - `10` (ProcessAccess)

## Detection Logic (Elastic Query DSL)
```kql
winlog.event_id: 10 
AND winlog.event_data.TargetImage: "*\\lsass.exe" 
AND winlog.event_data.GrantedAccess: ("0x1010" OR "0x1410" OR "0x143a" OR "0x1f0fff")
AND NOT winlog.event_data.SourceImage: (
    "*\\System32\\svchost.exe" OR 
    "*\\System32\\taskeng.exe" OR 
    "*\\Program Files\\Windows Defender\\MsMpEng.exe"
)
```
*Logic Explanation:* Triggers when a process requests specific access rights (`GrantedAccess` codes commonly used by dumping tools) to `lsass.exe`, while filtering out known good system processes and antivirus engines that legitimately inspect LSASS.

## Alert Output
When triggered, the SIEM will output the following fields to the dashboard:
- `host.name`
- `winlog.event_data.SourceImage` (The suspected malicious executable)
- `winlog.event_data.GrantedAccess`

## Analyst Notes
- **False Positives:** Antivirus software, EDR agents, or legitimate debugging tools. These must be tuned out by adding them to the exclusions list in the query.
- **Triage Action:** Identify the `SourceImage`. If it is an unknown executable running from a user directory (e.g., `AppData` or `Downloads`), treat as an immediate critical incident. Initiate endpoint isolation.
