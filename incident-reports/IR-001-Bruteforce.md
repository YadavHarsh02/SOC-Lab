# Incident Report: IR-001

| Incident Details | |
| :--- | :--- |
| **Incident ID** | IR-001 |
| **Incident Name** | High-Volume RDP Brute Force Authentication |
| **Date/Time** | 2023-10-24 14:30:00 UTC |
| **Severity** | High |
| **Status** | Closed - Remediated |

## Executive Summary
At 14:30 UTC, the Nexora SIEM triggered a High-Severity alert for suspected brute-force authentication against the main Windows 11 endpoint (`Win-Endpoint-01`). The attack was sourced from an external IP address and targeted the local `Administrator` account. The attack was successfully contained after 10 minutes, though the attacker managed to successfully authenticate once.

## Initial Alert
- **Rule Triggered:** `Brute Force: Multiple Failed Logins Followed by Success`
- **Alert ID:** `ALT-10492`
- **Event IDs involved:** `4625` (Failed Logon), `4624` (Successful Logon)

## Investigation Process
1. **Alert Triage:** Acknowledged the alert in the Nexora Dashboard.
2. **Log Analysis:** Queried Elasticsearch for all Event ID `4625` matching `source.ip: 198.51.100.42` over the past hour.
3. **Timeline Reconstruction:** Discovered 450 failed login attempts over 4 minutes, followed by a successful Logon Type 10 (Remote Interactive) at 14:34 UTC.
4. **Impact Assessment:** Queried Event ID `4688` (Process Creation) for the `Administrator` user post-login to determine what the attacker executed.

## Timeline of Events
- **14:30:10 UTC:** First Event ID 4625 logged.
- **14:34:05 UTC:** Event ID 4624 logged (Successful authentication).
- **14:34:12 UTC:** Alert `ALT-10492` fires in Nexora.
- **14:35:00 UTC:** SOC Analyst begins triage.
- **14:38:00 UTC:** Analyst determines True Positive.
- **14:40:00 UTC:** Attacker IP is blocked at the firewall, and the Administrator session is terminated.

## Evidence Collected

### Sample Log Analysis (Elasticsearch)
```json
{
  "winlog": {
    "event_id": 4625,
    "event_data": {
      "TargetUserName": "Administrator",
      "IpAddress": "198.51.100.42",
      "LogonType": 3
    }
  }
}
```

### Indicators of Compromise (IOCs)
- **Source IP:** `198.51.100.42`
- **Targeted Account:** `Administrator`

## Root Cause Analysis
The endpoint was temporarily exposed to the internet with RDP (Port 3389) open during a lab configuration change. The `Administrator` account was using a weak password (`Admin123!`), which was quickly cracked by the attacker's dictionary attack.

## MITRE ATT&CK Mapping
- **Tactic:** Credential Access
- **Technique:** [T1110.001](https://attack.mitre.org/techniques/T1110/001/) - Brute Force: Password Guessing

## Containment & Remediation
- **Containment:** Terminated the active RDP session. Added a drop rule on the edge firewall for `198.51.100.42`.
- **Remediation:** Enforced a complex password policy (16 characters minimum). Disabled external access to Port 3389.

## Final Resolution
The threat was neutralized before any lateral movement or data exfiltration occurred. The incident is considered closed.
