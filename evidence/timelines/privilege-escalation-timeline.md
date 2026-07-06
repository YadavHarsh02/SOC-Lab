# Investigation Timeline: IR-005 (Privilege Escalation)

This timeline was reconstructed using correlated logs in the Nexora SIEM to track the adversary's actions during the IR-005 incident.

| Timestamp (UTC) | Event | Log Source / Event ID | Details |
| :--- | :--- | :--- | :--- |
| **2023-11-20 16:25:02** | File Downloaded | Sysmon (ID 11) | `chrome.exe` dropped `fodhelper_bypass.exe` into `C:\Users\b.smith\Downloads\`. |
| **2023-11-20 16:29:45** | Process Created | Sysmon (ID 1) | `b.smith` executed `fodhelper_bypass.exe`. |
| **2023-11-20 16:29:46** | Registry Modification | Sysmon (ID 13) | `fodhelper_bypass.exe` modified `HKCU\Software\Classes\ms-settings\Shell\Open\command` to hijack UAC execution flow. |
| **2023-11-20 16:29:47** | High Integrity Shell | WinEventLog (ID 4688) | `fodhelper.exe` auto-elevated and spawned `cmd.exe` with High Integrity (Administrator privileges). |
| **2023-11-20 16:30:00** | Group Modification | WinEventLog (ID 4732) | `cmd.exe` executed `net localgroup administrators b.smith /add`. |
| **2023-11-20 16:30:02** | Alert Generated | Nexora SIEM | Alert `ALT-10702` triggered due to unauthorized addition to Local Admin group. |
| **2023-11-20 16:31:00** | Network Connection | Sysmon (ID 3) | `cmd.exe` initiated an outbound TCP connection to `198.51.100.99` on port `4444` (Reverse Shell). |
| **2023-11-20 16:35:12** | Containment | EDR Agent | SOC Analyst initiated network isolation command on `Win-Endpoint-02`. |
