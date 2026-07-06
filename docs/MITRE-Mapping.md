# MITRE ATT&CK Coverage Matrix

This matrix outlines the specific MITRE ATT&CK tactics and techniques that are actively monitored and detected within the Home SOC Lab environment. The detection rules engineered in the Nexora SIEM provide coverage for these critical attack vectors.

## Coverage Matrix

| Tactic | Technique ID | Technique Name | Detection Rule / Logic | Log Source |
| :--- | :--- | :--- | :--- | :--- |
| **Initial Access** | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | SQL Injection payload detection via web server logs (Simulated) | IIS / Apache Logs |
| **Execution** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Command and Scripting Interpreter: PowerShell | Detection of `Invoke-WebRequest`, `IEX`, and encoded commands in script blocks. | WinEventLog: 4104, 4688 |
| **Execution** | [T1059.003](https://attack.mitre.org/techniques/T1059/003/) | Command and Scripting Interpreter: Windows Command Shell | Anomalous `cmd.exe` execution spawning from web server processes or Office apps. | Sysmon: 1 |
| **Persistence** | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Create or Modify System Process: Windows Service | Alert on unexpected service creation or modification. | WinEventLog: 4697, 7045 |
| **Persistence** | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Create Account: Local Account | Monitoring for unauthorized creation of local user accounts. | WinEventLog: 4720 |
| **Privilege Escalation**| [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | Bypass User Account Control | Detection of known UAC bypass executables or registry modifications. | Sysmon: 1, 13 |
| **Privilege Escalation**| [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Valid Accounts: Local Accounts | Alert on addition of users to the local Administrators group. | WinEventLog: 4732 |
| **Defense Evasion** | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | Indicator Removal: Clear Windows Event Logs | High severity alert triggered when Security or System logs are cleared. | WinEventLog: 1102, 104 |
| **Credential Access** | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | OS Credential Dumping: LSASS Memory | Detection of anomalous processes requesting specific access rights to `lsass.exe`. | Sysmon: 10 |
| **Credential Access** | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | Volume-based threshold alerting on failed logins followed by success. | WinEventLog: 4625, 4624 |
| **Lateral Movement** | [T1563.002](https://attack.mitre.org/techniques/T1563/002/) | Remote Service Session Hijacking: RDP | Detection of multiple RDP connections or RDP tunneling. | WinEventLog: 4624 (Type 10) |

## Coverage Analysis
The current detection posture provides strong visibility into the **Execution**, **Credential Access**, and **Persistence** phases of the attack lifecycle. Future iterations of the lab will focus on expanding coverage into **Discovery** and **Exfiltration** techniques, requiring deeper integration of network flow logs (e.g., Zeek/Suricata).
