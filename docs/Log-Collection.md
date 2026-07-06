# Log Collection and Ingestion Workflow

A robust SOC relies on high-fidelity telemetry. This section details how logs are generated, collected, and parsed within the lab environment.

## 1. Log Generation
The Windows 11 endpoint is the primary source of telemetry. To ensure deep visibility, the following configurations were applied:
- **Advanced Audit Policy Configuration:** Enabled auditing for Logon/Logoff, Process Creation (Event ID 4688 with Command Line auditing enabled), Object Access, and Privilege Use.
- **Sysmon:** Installed utilizing a custom configuration file tuned to catch advanced persistent threats (APT) behaviors, such as LSASS memory dumping (Event ID 10) and suspicious network connections (Event ID 3).
- **PowerShell Logging:** Enabled Script Block Logging (Event ID 4104) and Module Logging to capture de-obfuscated PowerShell payloads.

## 2. Log Collection & Forwarding
**Winlogbeat** is utilized as the lightweight log shipper.
- It is configured via `winlogbeat.yml` to monitor specific event channels: `Security`, `Application`, `System`, and `Microsoft-Windows-Sysmon/Operational`.
- It structures the raw XML event logs into standardized JSON format.
- It securely transmits the JSON payloads directly to the Elasticsearch cluster over port 9200.

### Sample `winlogbeat.yml` Snippet
```yaml
winlogbeat.event_logs:
  - name: Application
    ignore_older: 72h
  - name: Security
  - name: System
  - name: Microsoft-Windows-Sysmon/Operational

output.elasticsearch:
  hosts: ["localhost:9200"]
  # Optional: Authentication and TLS
```

## 3. Parsing and Normalization
Once the logs reach Elasticsearch, they adhere to the **Elastic Common Schema (ECS)**. This normalization is critical because it ensures that fields are consistent across different log sources.
- `winlog.event_data.TargetUserName` maps to `user.name`
- `winlog.event_data.CommandLine` maps to `process.command_line`
- `winlog.event_data.IpAddress` maps to `source.ip`

This uniformity allows the Nexora SIEM to write universal detection rules regardless of the specific underlying log provider.

## 4. Correlation and Alert Generation
The Nexora backend continuously polls Elasticsearch using complex query DSL.

**Example Correlation Scenario: Brute Force**
1. Nexora queries for Event ID `4625` (Failed Logon).
2. The Correlation Engine aggregates these events by `source.ip` and `user.name` over a 5-minute rolling window.
3. If the count exceeds the threshold (e.g., > 10), Nexora checks for a subsequent Event ID `4624` (Successful Logon) for the same user.
4. If found, a high-severity alert is generated, enriched with the attacker's IP and the compromised username, and pushed to the SOC Dashboard.
