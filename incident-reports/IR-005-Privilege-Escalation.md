# Incident Report: IR-005

| Incident Details | |
| :--- | :--- |
| **Incident ID** | IR-005 |
| **Incident Name** | Unauthorized Privilege Escalation (Local Admin Group) |
| **Date/Time** | 2023-11-20 16:30:00 UTC |
| **Severity** | Critical |
| **Status** | Closed - Remediated |

## Executive Summary
A critical alert was triggered when a standard user account (`b.smith`) was added to the Local Administrators group on `Win-Endpoint-02`. Investigation revealed the user executed a known UAC bypass tool to elevate privileges, followed by the execution of a reverse shell. The endpoint was rapidly isolated.

## Initial Alert
- **Rule Triggered:** `Privilege Escalation: User Added to Local Admin Group`
- **Alert ID:** `ALT-10702`
- **Event IDs involved:** `4732` (Member Added to Security-Enabled Local Group)

## Investigation Process
1. **Log Analysis:** Reviewed Event ID 4732. Subject `b.smith` added Target `b.smith` to the `Administrators` group.
2. **Timeline Reconstruction:** Queried Event ID 4688 (Process Creation) for the preceding 10 minutes.
3. **Execution Chain Identified:** `b.smith` executed a file named `fodhelper_bypass.exe`, which spawned a high-integrity `cmd.exe` bypassing User Account Control (UAC). The elevated command prompt was then used to run `net localgroup administrators b.smith /add`.
4. **Post-Exploitation Pivot:** Checked for network connections (Sysmon Event ID 3) stemming from the elevated `cmd.exe`. Found a connection to a suspicious external IP over port 4444.

## Timeline of Events
- **16:25:00 UTC:** `b.smith` downloads `fodhelper_bypass.exe`.
- **16:29:45 UTC:** UAC Bypass executed. High-integrity shell spawned.
- **16:30:00 UTC:** Account added to Administrators group. Alert triggered.
- **16:31:00 UTC:** Reverse shell initiated.
- **16:35:00 UTC:** Analyst isolates endpoint via EDR console.

## Evidence Collected

### Log Analysis (Event 4732)
```json
{
  "winlog": {
    "event_id": 4732,
    "event_data": {
      "TargetUserName": "b.smith",
      "TargetSid": "S-1-5-21-...",
      "SubjectUserName": "b.smith",
      "GroupName": "Administrators"
    }
  }
}
```

### Indicators of Compromise (IOCs)
- **Malicious Executable:** `fodhelper_bypass.exe`
- **Command Line:** `net localgroup administrators b.smith /add`
- **C2 IP:** `198.51.100.99:4444`

## Root Cause Analysis
The user fell victim to a drive-by download. Because the endpoint lacked strict Application Control (AppLocker) policies, the user was able to execute an unsigned binary that successfully exploited a known Windows UAC bypass technique.

## MITRE ATT&CK Mapping
- **Tactic:** Privilege Escalation
- **Technique:** [T1548.002](https://attack.mitre.org/techniques/T1548/002/) - Bypass User Account Control
- **Technique:** [T1078.003](https://attack.mitre.org/techniques/T1078/003/) - Valid Accounts: Local Accounts

## Containment & Remediation
- **Containment:** Endpoint network isolation.
- **Remediation:** Removed `b.smith` from the Administrators group. Deleted the malicious executable. Rotated credentials for `b.smith`. Pushed an emergency GPO to enforce AppLocker rules preventing execution of unsigned binaries in user directories.

## Final Resolution
Endpoint cleaned and restored to the network. Incident closed.
