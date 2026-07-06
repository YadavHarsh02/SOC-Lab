# Detection Rule: Brute Force Authentication

## Overview
- **Rule Name:** Potential Brute Force Followed by Success
- **Severity:** High
- **Risk Score:** 85/100
- **MITRE Technique:** [T1110.001](https://attack.mitre.org/techniques/T1110/001/) (Brute Force: Password Guessing)

## Objective
Detect an attacker attempting to guess an account password by repeatedly trying different passwords, followed by a successful authentication event. This indicates the brute force attack was successful and the account is compromised.

## Log Sources & Event IDs
- **Log Provider:** Windows Security Event Log
- **Event IDs Required:** 
  - `4625` (An account failed to log on)
  - `4624` (An account was successfully logged on)

## Detection Logic (Nexora Correlation Engine)
```json
{
  "name": "brute_force_success",
  "type": "frequency",
  "index": "winlogbeat-*",
  "timeframe": "15m",
  "threshold": 10,
  "filter_1": {
    "query": "winlog.event_id: 4625",
    "group_by": ["source.ip", "user.name"]
  },
  "correlation_trigger": {
    "query": "winlog.event_id: 4624 AND user.name: {{matched_user.name}}",
    "timeframe": "5m_after_threshold"
  }
}
```
*Logic Explanation:* Trigger if there are more than 10 failed logins (4625) from the same IP address for the same user within 15 minutes, AND there is a subsequent successful login (4624) for that same user within 5 minutes of the threshold being met.

## Alert Output
When triggered, the SIEM will output the following fields to the dashboard:
- `source.ip`
- `user.name`
- `failed_attempts_count`
- `timestamp_of_success`

## Analyst Notes
- **False Positives:** Legitimate users forgetting their passwords followed by remembering them. Automated IT scripts running with expired credentials that are suddenly updated.
- **Triage Action:** Verify the `source.ip`. If internal, contact the user. If external, immediately disable the user account and terminate active sessions.
