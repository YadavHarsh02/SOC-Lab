# Lessons Learned & Future Improvements

Building and operating a complete Home SOC Lab from scratch provided immense practical experience. However, the process also highlighted several challenges and areas for growth. This document outlines the key takeaways and the roadmap for future lab iterations.

## Key Takeaways

1. **Rule Tuning is Continuous:** Initial detection rules generated an overwhelming number of false positives (alert fatigue). I learned that writing the logic is only 20% of Detection Engineering; 80% of the work is continuously tuning the rule against baseline environmental noise to ensure high fidelity.
2. **Log Normalization is Critical:** Before utilizing the Elastic Common Schema (ECS), correlating events between Sysmon and standard Windows Event Logs was difficult. Normalizing fields early in the ingestion pipeline (e.g., standardizing `user.name`) drastically simplified the correlation queries in the Nexora backend.
3. **Behavior Over Signatures:** Relying on file names or hashes for detection proved brittle during Red Team simulations. Attackers easily bypassed these by renaming payloads. Shifting to behavioral detections (e.g., *any* process spawning from an Office application) proved far more resilient.
4. **The Value of Threat Hunting:** Automated rules will miss novel attacks. The proactive threat hunting exercises demonstrated the necessity of having a human analyst query the raw telemetry with creative hypotheses.

## Challenges Encountered
- **Resource Constraints:** Running Elasticsearch, Kibana, the Nexora API, and multiple Windows VMs locally consumed significant RAM. I had to optimize Elasticsearch heap sizes and implement aggressive index lifecycle management (ILM) to drop logs older than 7 days.
- **Log Volume Spikes:** During brute-force simulations, the sheer volume of Event ID 4625 logs caused processing delays in the SIEM pipeline. This highlighted the need for message queuing (e.g., Kafka or Redis) in an enterprise environment.

## Roadmap for Future Improvements

### 1. Integrate Network Telemetry
Currently, the lab relies heavily on endpoint telemetry (Sysmon/Windows Logs). Future iterations will introduce **Zeek** or **Suricata** to capture network flow data, enabling detections for data exfiltration (T1048) and beaconing (T1132).

### 2. Automated Response (SOAR)
I plan to integrate automated containment actions into Nexora. For example, if a high-fidelity ransomware alert fires, Nexora should automatically execute a script via an agent to isolate the infected endpoint from the network.

### 3. Linux Endpoint Coverage
The current architecture is Windows-centric. Adding Ubuntu/CentOS endpoints and configuring `auditd` and Filebeat will provide cross-platform detection engineering experience.

### 4. Cloud Integration
Migrating the Elasticsearch cluster to AWS or Azure to practice monitoring cloud-infrastructure logs (e.g., CloudTrail, Azure AD Sign-in logs) alongside on-premise endpoints.
