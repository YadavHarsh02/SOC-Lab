# Detection Rule: Suspicious PowerShell Abuse

## Overview
- **Rule Name:** PowerShell Execution with Suspicious Arguments
- **Severity:** High
- **Risk Score:** 75/100
- **MITRE Technique:** [T1059.001](https://attack.mitre.org/techniques/T1059/001/) (Command and Scripting Interpreter: PowerShell)

## Objective
Identify the execution of PowerShell commands that utilize parameters commonly used by malware and attackers to evade detection (e.g., hidden windows, bypassed execution policies, and base64 encoded payloads).

## Log Sources & Event IDs
- **Log Provider:** Windows Security Event Log, Sysmon
- **Event IDs Required:** 
  - `4688` (A new process has been created - Requires Command Line auditing enabled)
  - `Sysmon ID 1` (Process creation)

## Detection Logic (Elastic Query DSL)
```kql
winlog.event_id: (4688 OR 1) AND process.name: ("powershell.exe" OR "pwsh.exe") AND process.command_line: (
    "* -enc*" OR 
    "* -EncodedCommand*" OR 
    "* -w hidden*" OR 
    "* -WindowStyle hidden*" OR 
    "* -ep bypass*" OR 
    "* -ExecutionPolicy bypass*" OR 
    "* -nop*" OR 
    "* -NoProfile*" OR
    "*IEX*" OR
    "*Invoke-Expression*" OR
    "*DownloadString*"
)
```

## Alert Output
When triggered, the SIEM will output the following fields to the dashboard:
- `host.name`
- `user.name`
- `process.command_line`
- `process.parent.name`

## Analyst Notes
- **False Positives:** Legitimate administration tools (like RMM agents or SCCM) frequently use `-ExecutionPolicy bypass` or `-WindowStyle hidden` to install software silently.
- **Triage Action:** Review the full command line. If it is an encoded command, decode it using CyberChef to reveal the true payload. Check the parent process (`process.parent.name`); if a macro-enabled Word document (`winword.exe`) spawned the PowerShell, it is highly likely malicious.
