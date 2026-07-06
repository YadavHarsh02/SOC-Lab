# Incident Report: IR-002

| Incident Details | |
| :--- | :--- |
| **Incident ID** | IR-002 |
| **Incident Name** | Suspicious LSASS Memory Access |
| **Date/Time** | 2023-11-02 09:15:00 UTC |
| **Severity** | Critical |
| **Status** | Closed - Remediated |

## Executive Summary
A critical alert fired in Nexora indicating potential credential dumping on `Win-Endpoint-01`. Sysmon telemetry revealed an unknown executable requesting specific access rights to the Local Security Authority Subsystem Service (`lsass.exe`). Investigation confirmed an attacker executed a customized version of Mimikatz to dump credentials from memory.

## Initial Alert
- **Rule Triggered:** `Credential Access: LSASS Memory Dumping`
- **Alert ID:** `ALT-10505`
- **Event IDs involved:** Sysmon `10` (ProcessAccess)

## Investigation Process
1. **Alert Verification:** Reviewed the Sysmon Event ID 10 in Elasticsearch.
2. **Process Analysis:** Identified the SourceImage as `C:\Users\Public\Downloads\update_tool.exe` and the TargetImage as `C:\Windows\System32\lsass.exe`.
3. **Access Rights Check:** Noted the GrantedAccess was `0x1010` and `0x143a`, commonly associated with Mimikatz and procdump.
4. **Historical Pivot:** Queried Sysmon Event ID 1 to determine how `update_tool.exe` arrived on the system. Found it was downloaded via PowerShell an hour prior.

## Timeline of Events
- **08:15:00 UTC:** Payload downloaded via PowerShell.
- **09:14:45 UTC:** `update_tool.exe` executed by user `jdoe`.
- **09:15:00 UTC:** Sysmon logs Event ID 10 (LSASS access).
- **09:15:05 UTC:** Alert fires in Nexora.
- **09:20:00 UTC:** Analyst isolates endpoint.

## Evidence Collected

### Log Analysis
```xml
<EventData>
  <Data Name="SourceImage">C:\Users\Public\Downloads\update_tool.exe</Data>
  <Data Name="TargetImage">C:\Windows\System32\lsass.exe</Data>
  <Data Name="GrantedAccess">0x1010</Data>
  <Data Name="CallTrace">C:\Windows\SYSTEM32\ntdll.dll+9d5c4...</Data>
</EventData>
```

### Indicators of Compromise (IOCs)
- **File Name:** `update_tool.exe`
- **File Path:** `C:\Users\Public\Downloads\`
- **SHA256:** `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (Mimikatz variant)

## Root Cause Analysis
User `jdoe` was tricked via a phishing simulation into executing a malicious PowerShell script, which subsequently downloaded and executed the credential dumping tool in an attempt to steal plaintext passwords and NTLM hashes.

## MITRE ATT&CK Mapping
- **Tactic:** Credential Access
- **Technique:** [T1003.001](https://attack.mitre.org/techniques/T1003/001/) - OS Credential Dumping: LSASS Memory

## Containment & Remediation
- **Containment:** Host isolated from the network to prevent lateral movement using compromised hashes.
- **Remediation:** Forced password reset for user `jdoe`. Executable deleted. Windows Defender signatures updated. Configured LSA Protection (RunAsPPL) in the registry to prevent unauthorized LSASS access.

## Final Resolution
No further lateral movement was detected post-isolation. LSA Protection was verified as active. Incident closed.
