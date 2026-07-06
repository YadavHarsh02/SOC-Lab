# Detection Rule: Suspicious Persistence (Windows Service)

## Overview
- **Rule Name:** Unauthorized Windows Service Creation
- **Severity:** Medium
- **Risk Score:** 60/100
- **MITRE Technique:** [T1543.003](https://attack.mitre.org/techniques/T1543/003/) (Create or Modify System Process: Windows Service)

## Objective
Detect when a new Windows service is created and configured to execute a binary from a suspicious or non-standard directory. Attackers often install services to ensure their malware runs automatically upon system reboot.

## Log Sources & Event IDs
- **Log Provider:** Windows System Event Log, Security Event Log
- **Event IDs Required:** 
  - `7045` (A new service was installed in the system)
  - `4697` (A service was installed in the system)

## Detection Logic (Elastic Query DSL)
```kql
winlog.event_id: (7045 OR 4697) AND NOT winlog.event_data.ImagePath: (
    "*\\Windows\\System32\\*" OR 
    "*\\Program Files\\*" OR 
    "*\\Program Files (x86)\\*"
)
```
*Logic Explanation:* This is a negative-logic rule. It looks for any service installation where the executable path (`ImagePath`) is NOT located in the standard Windows installation directories. This catches services running from `C:\Users\`, `C:\ProgramData\`, or `C:\Temp\`.

## Alert Output
When triggered, the SIEM will output the following fields to the dashboard:
- `host.name`
- `winlog.event_data.ServiceName`
- `winlog.event_data.ImagePath`
- `winlog.event_data.AccountName`

## Analyst Notes
- **False Positives:** Some poorly designed third-party applications or custom internal scripts may install services in non-standard directories like the root of `C:\`.
- **Triage Action:** Inspect the `ImagePath` and grab the hash of the executable. Check the hash against threat intelligence feeds. Review the `ServiceName` to see if it is attempting to masquerade as a legitimate Windows service (e.g., `WinDefenderSvc`).
