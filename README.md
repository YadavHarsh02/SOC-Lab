# 🛡️ Home SOC Lab Portfolio

![SOC Analyst](https://img.shields.io/badge/Role-SOC%20Analyst-blue?style=for-the-badge)
![SIEM](https://img.shields.io/badge/SIEM-Nexora-red?style=for-the-badge)
![Elasticsearch](https://img.shields.io/badge/Elasticsearch-8.x-yellow?style=for-the-badge)
![Winlogbeat](https://img.shields.io/badge/Agent-Winlogbeat-brightgreen?style=for-the-badge)
![Threat Hunting](https://img.shields.io/badge/Skill-Threat%20Hunting-orange?style=for-the-badge)
![Incident Response](https://img.shields.io/badge/Skill-Incident%20Response-red?style=for-the-badge)
![Detection Engineering](https://img.shields.io/badge/Skill-Detection%20Engineering-purple?style=for-the-badge)
![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-blueviolet?style=for-the-badge)

## 📌 Project Introduction

Welcome to my Home Security Operations Center (SOC) Portfolio. This repository serves as verifiable proof of my hands-on cybersecurity experience. I independently designed, built, operated, monitored, and investigated a complete home SOC environment using a custom-built SIEM (**Nexora**) and an attack simulation platform (**ShadowHunt**). 

This project demonstrates my proficiency in Blue Team Operations, Detection Engineering, Incident Response, Log Analysis, and Threat Hunting.

## 🏢 Executive Summary

The objective of this lab was to simulate a real-world enterprise environment to gain practical experience in identifying and responding to advanced cyber threats. By deploying Nexora and ShadowHunt, I successfully created a closed-loop environment where I could safely generate malicious activity, ingest the resulting telemetry, and engineer high-fidelity detection rules. 

**Key Outcomes:**
- Deployed a custom SIEM processing over 50,000+ logs per simulation cycle.
- Engineered 15+ custom detection rules mapped to the MITRE ATT&CK framework.
- Executed 6 complex attack campaigns including lateral movement and privilege escalation.
- Conducted full incident response lifecycles, documenting findings in professional SOC reports.

## 🛠️ Skills Demonstrated

- **SIEM Engineering:** Configuration, log collection (Winlogbeat), parsing, normalization, and alert correlation using Elasticsearch.
- **SOC Operations:** Dashboard creation, alert triage, log analysis, and continuous security monitoring.
- **Detection Engineering:** Creating custom detection logic, tuning for false positives, and assigning risk scores based on event IDs and behavioral anomalies.
- **Incident Response (IR):** Incident handling, timeline reconstruction, root cause analysis, and containment/remediation planning.
- **Threat Hunting:** Proactive querying, hypothesis generation, and discovering indicators of compromise (IOCs) before alerts trigger.

## 🏗️ Architecture Diagram

```mermaid
graph TD
    subgraph "Endpoints"
        WE[Windows 10/11 Endpoint]
        WLB[Winlogbeat Agent]
        WE --> WLB
    end

    subgraph "ShadowHunt (Attack Simulator)"
        SH[ShadowHunt Platform]
        SH -->|Executes Attacks| WE
    end

    subgraph "Data Pipeline"
        ES[(Elasticsearch)]
        WLB -->|Ships JSON Logs| ES
    end

    subgraph "Nexora SIEM"
        DE[Detection Engine]
        CE[Correlation Engine]
        DB[Dashboards & Alerting]
        ES --> DE
        DE --> CE
        CE --> DB
    end
    
    subgraph "SOC Analyst"
        SA((Analyst))
        DB -->|Alerts| SA
        SA -->|Hunts/Investigates| ES
    end
```

## ⚙️ Technologies Used
- **Nexora:** Custom SIEM platform developed from scratch, featuring a risk scoring engine and web-based dashboard.
- **ShadowHunt:** Custom attack simulation platform used for red team exercises.
- **Elasticsearch:** Core logging database for indexing and querying large volumes of telemetry.
- **Winlogbeat:** Lightweight shipper for Windows Event Logs.
- **Windows Event Logs:** Sysmon, Security, Application, and System logs.

## ⚔️ Attack Simulations Performed
Using ShadowHunt, I simulated the following attack vectors:
1. **Brute Force Authentication** (T1110)
2. **Credential Access (OS Credential Dumping)** (T1003)
3. **PowerShell Abuse** (T1059.001)
4. **SQL Injection** (T1190)
5. **Privilege Escalation** (T1548)
6. **Persistence Creation** (T1543)

## 🛡️ Detection Rules Developed
Engineered robust detection rules for high-fidelity alerting. Example coverage:
- Suspicious PowerShell Download Cradles
- Multiple Failed Logins Followed by Success
- Creation of Local Admin Accounts
- Suspicious Service Installation
- LSASS Memory Dumping

*See the `detection-rules/` directory for full logic.*

## 🗺️ MITRE ATT&CK Coverage
This project extensively utilizes the MITRE ATT&CK framework for mapping detection coverage across:
- **Initial Access:** Valid Accounts
- **Execution:** Command and Scripting Interpreter (PowerShell, CMD)
- **Persistence:** Create or Modify System Process (Windows Service)
- **Privilege Escalation:** Valid Accounts (Local Admin)
- **Credential Access:** OS Credential Dumping (LSASS)
- **Defense Evasion:** Clear Windows Event Logs

*See `docs/MITRE-Mapping.md` for the full matrix.*

## 🔍 Threat Hunting & Investigations
- **Threat Hunting:** Proactively searched for dormant persistence mechanisms and anomalous outbound network connections.
- **Incident Investigations:** Fully documented end-to-end investigations detailing initial alerting, log analysis, timeline reconstruction, and resolution. 

*See `incident-reports/` and `docs/Threat-Hunting.md` for full case studies.*

## 📸 Dashboards and Visuals

### Nexora SIEM - SOC Dashboard
![Nexora SIEM Overview](screenshots/dashboard/nexora-overview.png)
*Custom-built Nexora SIEM dashboard displaying active alerts, threat assessments, and severity distributions.*

### Data Ingestion - Elasticsearch
![Elasticsearch Discover](screenshots/dashboard/elastic-discover.png)
*Raw telemetry being ingested from Winlogbeat into Elasticsearch, showing normalized ECS fields.*

---
*Disclaimer: This repository is a portfolio piece designed to demonstrate cybersecurity skills. All attacks were simulated in a safe, controlled home lab environment.*
