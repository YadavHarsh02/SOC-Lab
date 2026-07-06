# Executive Summary

## Purpose of the SOC Lab
The primary purpose of this Home Security Operations Center (SOC) Lab was to construct a highly realistic, enterprise-grade environment to simulate the entire lifecycle of cyber threats and security operations. By engineering a custom SIEM (**Nexora**) and an attack simulator (**ShadowHunt**), I created a closed-loop ecosystem to practice Red Team attacks, Blue Team defense, and continuous Security Monitoring without the constraints of pre-configured commercial solutions.

This project serves as tangible proof of my ability to build infrastructure from the ground up, develop complex detection logic, and perform in-depth log analysis and incident response.

## Business Value
In a corporate environment, a well-tuned SOC is the frontline of defense against threat actors. The methodologies practiced in this lab directly translate to business value by:
- **Reducing Mean Time to Detect (MTTD):** By building high-fidelity detection rules targeting specific MITRE ATT&CK techniques, I demonstrated how to minimize the time adversaries remain undetected.
- **Minimizing False Positives:** Through rigorous tuning and risk-scoring algorithms within Nexora, I demonstrated how to reduce alert fatigue, allowing analysts to focus on genuine threats.
- **Standardizing Incident Response:** By adhering to structured incident reporting, I showcased how to provide clear, actionable intelligence to stakeholders during a crisis, reducing business downtime.

## Security Monitoring Goals
The core monitoring objectives of this lab were:
1. **Visibility:** Ensure 100% telemetry collection from critical Windows endpoints, capturing Security, Sysmon, and Application logs via Winlogbeat.
2. **Correlation:** Centralize logs in Elasticsearch and utilize Nexora's Correlation Engine to connect disparate events (e.g., failed logins followed by a successful login).
3. **Detection Engineering:** Move beyond signature-based detection to behavioral-based detection, focusing on *how* an attacker operates rather than *what* tools they use.

## Key Achievements
- **End-to-End Infrastructure:** Successfully deployed a custom, multi-component architecture handling log ingestion, indexing, and visualization.
- **Comprehensive Attack Simulation:** Executed 6 targeted attack campaigns using ShadowHunt, verifying the efficacy of the detection pipeline.
- **Enterprise-Grade Documentation:** Authored 6 detailed Incident Response reports, 5 detection rules, and 3 Threat Hunting playbooks mapping directly to the MITRE ATT&CK framework.
- **Advanced Log Analytics:** Mastered querying Elasticsearch indices to reconstruct attacker timelines and extract critical Indicators of Compromise (IOCs).

## Outcomes and Career Readiness
This lab proves my readiness for a professional Cybersecurity Analyst or SOC Analyst role. It highlights my deep technical understanding of log analysis, SIEM engineering, and the incident response lifecycle. The ability to design, attack, and defend this environment demonstrates a well-rounded, proactive approach to cybersecurity that goes beyond theoretical knowledge.
