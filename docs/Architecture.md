# Lab Architecture

The Home SOC Lab architecture is designed to reflect a modern, scalable enterprise Security Operations Center. It consists of endpoint log generation, telemetry shipping, centralized indexing, and correlation via custom-built platforms.

## High-Level Architecture Diagram

```mermaid
graph TD
    subgraph "Target Environment (Victim)"
        WE[Windows 11 Endpoint]
        Sysmon[Sysmon]
        SecLogs[Windows Security Logs]
        AppLogs[Windows App Logs]
        WE --> Sysmon
        WE --> SecLogs
        WE --> AppLogs
    end

    subgraph "Attack Simulation"
        SH[ShadowHunt Platform]
        SH -->|Executes Payloads| WE
        SH -->|Brute Force| WE
    end

    subgraph "Log Shipper"
        WLB[Winlogbeat Agent]
        Sysmon --> WLB
        SecLogs --> WLB
        AppLogs --> WLB
    end

    subgraph "Data Storage & Indexing"
        ES[(Elasticsearch Cluster)]
        WLB -->|Ships JSON via Port 9200| ES
    end

    subgraph "Nexora SIEM (Custom)"
        API[FastAPI Backend]
        DE[Detection Engine]
        CE[Correlation Engine]
        DB[Next.js Dashboard]
        
        ES -->|Queries Logs| API
        API --> DE
        DE --> CE
        CE --> DB
    end
    
    subgraph "SOC Operations"
        SA((SOC Analyst))
        DB -->|Triage Alerts| SA
        SA -->|Hunting Queries| ES
    end
```

## Data Flow Explanation

1. **Log Generation:** The Windows 11 endpoint is configured to generate detailed telemetry. Sysmon is installed with a customized SwiftOnSecurity configuration to monitor process creation, network connections, and file modifications. Native Windows Security logs audit logon events and privilege use.
2. **Log Collection (Winlogbeat):** Winlogbeat is installed as a service on the endpoint. It reads the local event channels, formats the events into structured JSON, and forwards them to Elasticsearch.
3. **Data Indexing (Elasticsearch):** Elasticsearch receives the JSON payloads and indexes them. Data streams and index lifecycle management (ILM) policies ensure data is stored efficiently and is highly searchable.
4. **Detection & Correlation (Nexora SIEM):** The custom Nexora SIEM backend periodically queries Elasticsearch for specific event patterns. 
   - The **Detection Engine** applies single-event rules (e.g., "Suspicious PowerShell command").
   - The **Correlation Engine** connects multiple events over time (e.g., "5 failed logins followed by 1 successful login within 2 minutes").
5. **Alerting & Triage (Nexora Dashboard):** When a detection rule is triggered, an alert is generated and assigned a risk score. The Next.js frontend displays these alerts to the SOC Analyst for triage, investigation, and incident response.
6. **Attack Execution (ShadowHunt):** ShadowHunt acts as the Red Team, executing scripted attacks against the Windows endpoint to generate the malicious telemetry needed to trigger the detection rules, ensuring the entire pipeline functions correctly.
