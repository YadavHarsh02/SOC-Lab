# Detection Rule: Privilege Escalation (Local Admin Group)

## Overview
- **Rule Name:** Account Added to Local Administrators Group
- **Severity:** High
- **Risk Score:** 80/100
- **MITRE Technique:** [T1078.003](https://attack.mitre.org/techniques/T1078/003/) (Valid Accounts: Local Accounts)

## Objective
Detect when a user account is added to the Local `Administrators` security group. Attackers often attempt to elevate the privileges of a compromised standard user account to gain full control over the endpoint.

## Log Sources & Event IDs
- **Log Provider:** Windows Security Event Log
- **Event IDs Required:** 
  - `4732` (A member was added to a security-enabled local group)

## Detection Logic (Elastic Query DSL)
```kql
winlog.event_id: 4732 
AND winlog.event_data.TargetSid: "S-1-5-32-544" 
```
*Logic Explanation:* Trigger whenever an account is added to a group containing the well-known Security Identifier (SID) `S-1-5-32-544`, which corresponds to the built-in Administrators group across all Windows systems, regardless of localization or renaming.

## Alert Output
When triggered, the SIEM will output the following fields to the dashboard:
- `host.name`
- `winlog.event_data.SubjectUserName` (The user who performed the action)
- `winlog.event_data.TargetUserName` (The user who was granted admin rights)

## Analyst Notes
- **False Positives:** IT support staff legitimately granting local admin rights to a user for troubleshooting or software installation.
- **Triage Action:** Verify if the `SubjectUserName` is an authorized IT administrator. If it is not (e.g., a standard user added themselves, or an unknown script performed the action), treat it as a confirmed privilege escalation attack. Look at surrounding Event ID 4688 logs to see what the user executed immediately after gaining admin rights.
