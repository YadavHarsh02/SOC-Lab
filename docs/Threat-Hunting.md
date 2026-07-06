# Threat Hunting Case Studies

Proactive threat hunting assumes the environment is already compromised and seeks to find anomalous behavior that evaded the automated detection rules. Below are three threat hunting exercises conducted in the Home SOC Lab.

---

## Hunt 1: Discovering Dormant Persistence Mechanisms

### Hypothesis
An attacker may have gained temporary access and installed a persistent backdoor via a suspicious Windows Service, evading initial alerting.

### Investigation Plan
1. Query Elasticsearch for all service creation events (Event ID 4697, 7045) over the past 30 days.
2. Filter out known good services (e.g., Windows Updates, authorized third-party software).
3. Analyze the remaining service executables for unsigned binaries or unusual file paths (e.g., `C:\Users\Public\`, `C:\Windows\Temp\`).

### Queries Used (Elasticsearch KQL)
```kql
winlog.event_id: (4697 OR 7045) AND NOT winlog.event_data.ServiceFileName: (*System32* OR *Program Files*)
```

### Analysis Process
The query returned 4 results. Three were legitimate updaters running from `AppData`. One service, named `WinSysHelper`, was pointing to `C:\Windows\Temp\syshelp.exe`. I pivoted to Sysmon Event ID 1 (Process Creation) and found `syshelp.exe` was spawned by `powershell.exe` two weeks ago.

### Findings
- **Malicious Service Identified:** `WinSysHelper`
- **Binary Path:** `C:\Windows\Temp\syshelp.exe`
- **Hash:** `a1b2c3d4e5f6...` (Found in VirusTotal with 45/70 detections).

### Conclusion & Recommendations
The hypothesis was proven true. A persistence mechanism was identified.
**Recommendation:** Add a specific detection rule in Nexora alerting on any service binary executing from `C:\Windows\Temp\`.

---

## Hunt 2: Identifying Lateral Movement via RDP

### Hypothesis
An adversary who compromised a low-level endpoint might be attempting to move laterally across the network using compromised credentials over RDP.

### Investigation Plan
1. Search for successful Network Logons (Event ID 4624, Logon Type 10 or 3).
2. Look for one source IP authenticating to multiple destination hosts within a short time frame.
3. Review the accounts being used.

### Queries Used (Elasticsearch KQL)
```kql
winlog.event_id: 4624 AND winlog.event_data.LogonType: 10
```
*Aggregated by `source.ip` over 15-minute buckets.*

### Analysis Process
By aggregating the data, a spike was noticed from `192.168.1.105`. Within a 10-minute window, this single IP successfully authenticated via RDP to three different machines using the `Administrator` account.

### Findings
- Anomalous RDP behavior confirming lateral movement.
- Source Host: `192.168.1.105` (Compromised Patient Zero).
- Compromised Account: `Administrator`.

### Conclusion & Recommendations
The attacker obtained the Administrator password and is traversing the network.
**Recommendation:** Implement immediate password rotation for the Admin account, isolate `192.168.1.105`, and create an alert for > 2 unique RDP destinations from a single source within 15 minutes.

---

## Hunt 3: Suspicious Outbound Network Connections

### Hypothesis
Malware or a reverse shell may be communicating with a Command and Control (C2) server over non-standard ports, or standard ports with unusual processes.

### Investigation Plan
1. Use Sysmon Event ID 3 (Network Connection).
2. Filter out common web browsers (`chrome.exe`, `edge.exe`, `firefox.exe`).
3. Look for system processes (e.g., `cmd.exe`, `powershell.exe`, `rundll32.exe`) making outbound connections.

### Queries Used (Elasticsearch KQL)
```kql
winlog.event_id: 3 AND NOT process.name: ("chrome.exe" OR "msedge.exe") AND destination.port: (4444 OR 8080 OR 443)
```

### Analysis Process
The query revealed `powershell.exe` communicating with an external IP on port 4444. Pivoting to the process execution logs (Event ID 1), the command line revealed an encoded payload (`-enc`) which, when decoded, was a classic reverse TCP shell.

### Findings
- **Process:** `powershell.exe`
- **Destination IP:** `203.0.113.55:4444`
- **Behavior:** Reverse Shell (C2 Communication).

### Conclusion & Recommendations
Active C2 communication was discovered.
**Recommendation:** Blacklist the destination IP at the firewall, isolate the endpoint, and tune the PowerShell detection rules to immediately flag outbound network connections from `powershell.exe` on non-standard ports.
