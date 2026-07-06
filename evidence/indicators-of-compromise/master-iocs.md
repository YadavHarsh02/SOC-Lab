# Indicators of Compromise (IOCs) Master List

Below is a consolidated list of Indicators of Compromise extracted during the various incident investigations within the SOC Lab. These IOCs are formatted for easy ingestion into threat intelligence platforms (TIPs) or firewall blocklists.

## Network Indicators (IPs and Domains)

| Indicator | Type | Incident Reference | Context |
| :--- | :--- | :--- | :--- |
| `198.51.100.42` | IPv4 | IR-001 (Brute Force) | Source IP performing high-volume RDP brute-force attacks. |
| `evil-c2.com` | Domain | IR-003 (PowerShell Abuse) | Identified in base64 encoded PowerShell download cradle. |
| `203.0.113.10` | IPv4 | IR-004 (SQL Injection) | Source IP executing blind SQL injection payloads against web server. |
| `198.51.100.99` | IPv4 | IR-005 (PrivEsc) | Destination IP for reverse TCP shell communication over port 4444. |
| `104.21.XX.XX` | IPv4 | IR-006 (Persistence) | C2 beaconing destination for rogue `WinDefendSvc` service. |

## Host Indicators (Files and Hashes)

| Indicator (SHA-256) | File Name | Incident Reference | Context |
| :--- | :--- | :--- | :--- |
| `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `update_tool.exe` | IR-002 (Cred Access) | Custom compiled variant of Mimikatz used for LSASS dumping. |
| `8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92` | `fodhelper_bypass.exe` | IR-005 (PrivEsc) | Executable designed to bypass UAC via registry hijacking. |
| `9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08` | `svchost.exe` | IR-006 (Persistence) | Malicious binary masquerading as a Windows service executable. Found in `C:\ProgramData\WinDefend\`. |

## Behavioral Indicators (TTPs)

- **Registry Key:** Modification of `HKCU\Software\Classes\ms-settings\Shell\Open\command`
- **Command Line:** Execution of `powershell.exe` with arguments `-nop -w hidden -enc`
- **Service Creation:** Installation of a service running from `C:\ProgramData\` or `C:\Users\Public\`.
