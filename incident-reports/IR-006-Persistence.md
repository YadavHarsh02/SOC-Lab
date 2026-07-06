# Incident Report: IR-006

| Incident Details | |
| :--- | :--- |
| **Incident ID** | IR-006 |
| **Incident Name** | Malicious Windows Service Creation |
| **Date/Time** | 2023-11-25 02:00:00 UTC |
| **Severity** | High |
| **Status** | Closed - Remediated |

## Executive Summary
During a routine proactive threat hunt, an anomalous Windows Service was discovered on the primary domain controller (`DC-01`). The Nexora detection rule for "Suspicious Service Creation" was bypassed by the attacker naming the service identically to a legitimate Windows service, but executing from an abnormal path.

## Initial Alert
- **Rule Triggered:** None (Discovered via Proactive Threat Hunting).
- **Event IDs involved:** `4697` (Service Installed), `7045` (Service Created)

## Investigation Process
1. **Hunt Execution:** While executing Hunt Playbook #1 (Dormant Persistence), queried for all Event ID 4697 logs where the executable path was outside of `C:\Windows\System32\`.
2. **Anomaly Detection:** Found a service named `WinDefendSvc` (mimicking Windows Defender), but pointing to `C:\ProgramData\WinDefend\svchost.exe`.
3. **Execution Analysis:** Queried Sysmon Event ID 1 for the execution of `C:\ProgramData\WinDefend\svchost.exe`.
4. **Behavioral Analysis:** Sysmon Event ID 3 showed this rogue `svchost.exe` making beaconing connections to a known malicious IP address over HTTPS every 5 minutes.

## Timeline of Events
- **Nov 23, 2023 18:00 UTC:** Service created by compromised `SYSTEM` account.
- **Nov 25, 2023 02:00 UTC:** SOC Analyst runs Threat Hunt query and identifies the anomaly.
- **Nov 25, 2023 02:30 UTC:** Analyst determines it is a persistent C2 beacon.
- **Nov 25, 2023 03:00 UTC:** Service stopped and disabled.

## Evidence Collected

### Log Analysis (Event 7045)
```xml
<EventData>
  <Data Name="ServiceName">WinDefendSvc</Data>
  <Data Name="ImagePath">C:\ProgramData\WinDefend\svchost.exe</Data>
  <Data Name="ServiceType">user mode service</Data>
  <Data Name="StartType">auto start</Data>
  <Data Name="AccountName">LocalSystem</Data>
</EventData>
```

### Indicators of Compromise (IOCs)
- **Service Name:** `WinDefendSvc`
- **File Path:** `C:\ProgramData\WinDefend\svchost.exe`
- **C2 IP:** `104.21.XX.XX`

## Root Cause Analysis
A prior incident involving credential theft resulted in an attacker gaining temporary access. While the initial vector was closed, the SOC failed to identify the persistence mechanism left behind. The attacker used standard command-line tools (`sc.exe`) to create a disguised service.

## MITRE ATT&CK Mapping
- **Tactic:** Persistence
- **Technique:** [T1543.003](https://attack.mitre.org/techniques/T1543/003/) - Create or Modify System Process: Windows Service
- **Technique:** [T1036.005](https://attack.mitre.org/techniques/T1036/005/) - Masquerading: Match Legitimate Name or Location

## Containment & Remediation
- **Containment:** Blocked the C2 IP at the firewall. Stopped the `WinDefendSvc` service using `sc stop`.
- **Remediation:** Deleted the service using `sc delete`. Removed the malicious `svchost.exe` binary. Conducted a full memory dump analysis of the server to ensure no other hooks were present.
- **Process Improvement:** Updated Nexora detection rules to explicitly flag any service binary path executing out of `C:\ProgramData\`.

## Final Resolution
Persistence removed. Detection coverage expanded. Incident closed.
