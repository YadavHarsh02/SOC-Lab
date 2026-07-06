# Incident Report: IR-004

| Incident Details | |
| :--- | :--- |
| **Incident ID** | IR-004 |
| **Incident Name** | SQL Injection via Public Facing Application |
| **Date/Time** | 2023-11-15 20:00:00 UTC |
| **Severity** | High |
| **Status** | Closed - Remediated |

## Executive Summary
Nexora detected multiple anomalous web requests targeting the custom web application hosted on `Web-Srv-01`. The logs indicated successful exploitation of a blind SQL injection vulnerability, allowing the attacker to dump partial user database tables. The attack was halted when the WAF (Web Application Firewall) was updated with a custom blocking rule.

## Initial Alert
- **Rule Triggered:** `Initial Access: Web Exploit - SQL Injection Pattern`
- **Alert ID:** `ALT-10650`
- **Event IDs involved:** IIS Web Logs (Ingested via Filebeat)

## Investigation Process
1. **Alert Verification:** Reviewed the raw IIS logs in Elasticsearch.
2. **Payload Analysis:** Identified the payload in the URI query string: `?id=1%27%20OR%201=1--`. Several follow-up requests utilized `UNION SELECT` statements.
3. **Impact Assessment:** Checked the HTTP response codes. Several requests returned a `200 OK` with unusually large response byte sizes, confirming data exfiltration occurred.
4. **Database Audit Pivot:** Checked the backend SQL Server logs to see the executed queries. Found unauthorized access to the `dbo.Users` table.

## Timeline of Events
- **20:00:00 UTC:** Initial reconnaissance probes hit the web application.
- **20:05:00 UTC:** First successful SQLi payload executed.
- **20:05:30 UTC:** Nexora SIEM generates alert based on regex matching common SQLi patterns in the URI.
- **20:10:00 UTC:** SOC Analyst identifies the active exfiltration.
- **20:15:00 UTC:** IP blocked at WAF layer.

## Evidence Collected

### Sample Log Analysis (IIS Logs)
```text
2023-11-15 20:05:00 W3SVC1 192.168.1.50 GET /api/users id=1'+UNION+SELECT+username,password+FROM+Users-- 80 - 203.0.113.10 Mozilla/5.0... 200 0 0 4500
```

### Indicators of Compromise (IOCs)
- **Source IP:** `203.0.113.10`
- **Vulnerable Parameter:** `id` on endpoint `/api/users`

## Root Cause Analysis
The custom web application lacked proper input sanitization and parameterized queries on the `/api/users` endpoint, allowing arbitrary SQL execution.

## MITRE ATT&CK Mapping
- **Tactic:** Initial Access
- **Technique:** [T1190](https://attack.mitre.org/techniques/T1190/) - Exploit Public-Facing Application

## Containment & Remediation
- **Containment:** Blocked the attacking IP at the WAF. Placed the web application in maintenance mode.
- **Remediation:** Application developers implemented parameterized SQL queries. Re-deployed application and conducted a dynamic application security test (DAST) to verify the fix.

## Final Resolution
Vulnerability patched. Passwords for all users in the `dbo.Users` table were force-reset as a precaution. Incident closed.
