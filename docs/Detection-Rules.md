# Detection Engineering Strategy

Detection Engineering is the proactive process of designing, implementing, and tuning rules to identify malicious activity. In this lab, the detection strategy shifts away from fragile, signature-based rules (like file hashes) toward robust, behavioral-based rules mapped to the MITRE ATT&CK framework.

## Detection Lifecycle
1. **Threat Modeling:** Identify potential threats (e.g., How would an attacker dump credentials?).
2. **Data Identification:** Determine which logs provide visibility into that behavior (e.g., Sysmon Event ID 10, Security Event ID 4656).
3. **Rule Creation:** Write the logic using Elasticsearch Query DSL or Nexora's custom syntax.
4. **Validation:** Use ShadowHunt to simulate the attack and verify the alert triggers.
5. **Tuning:** Analyze false positives and refine the rule logic to increase fidelity.

## Rule Structure
Every rule in the `detection-rules/` directory follows a standardized schema:
- **Rule Name:** Descriptive title of the detection.
- **Objective:** What the rule aims to detect.
- **MITRE Technique:** The specific ATT&CK ID and Name.
- **Log Source / Event IDs:** Required telemetry (e.g., WinEventLog: Security, Sysmon).
- **Detection Logic:** The pseudocode or query logic.
- **Severity / Risk Score:** Critical, High, Medium, Low based on potential impact.
- **Analyst Notes:** Guidance for the SOC analyst during triage.

## Example Detection Categories Developed

| Category | Example Rule | Relevant Event IDs |
| :--- | :--- | :--- |
| **Authentication** | Brute Force Authentication (Success after failures) | 4624, 4625 |
| **Execution** | Suspicious PowerShell Download Cradle | 4104 (Script Block), 4688 |
| **Credential Access** | LSASS Memory Access (Credential Dumping) | Sysmon 10 |
| **Persistence** | Creation of Suspicious Windows Service | 4697, Sysmon 11 |
| **Privilege Escalation** | Local Admin Group Modification | 4732 |

> [!TIP]
> **Reducing False Positives:** A key focus during the engineering phase was tuning out benign administrative activity. For example, filtering out legitimate vulnerability scanners from brute-force alerts, or whitelisting approved IT management scripts from PowerShell abuse alerts.

*Detailed logic for each rule can be found in the `detection-rules/` folder.*
