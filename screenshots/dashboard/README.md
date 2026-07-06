# Dashboard Screenshots

*Note: This file serves as a placeholder and descriptor for the dashboard screenshots generated during the SOC Lab operation.*

## 1. Nexora Overview Dashboard
**File:** `nexora-overview.png`

**Description:** This screenshot captures the main landing page of the custom Nexora SIEM. It features a dark-themed, glassmorphism UI. The top section displays high-level metric cards: Total Logs Processed (1.2M), Active Alerts (12), and Current Threat Level (Elevated). Below the metrics is a live geographic map visualizing the source IPs of incoming attacks. To the right, a donut chart breaks down alerts by severity (Critical, High, Medium, Low). The bottom section features a live-scrolling event ticker showing the most recent normalized ECS logs being ingested from Elasticsearch in real-time.

## 2. Risk Scoring Dashboard
**File:** `risk-scoring-matrix.png`

**Description:** This screenshot shows the dedicated Risk Analytics view. It displays a scatter plot where the X-axis is Time and the Y-axis is Risk Score (0-100). Hovering over a data point (an alert) reveals the contributing factors to its score (e.g., +50 for Event ID 4625, +30 for known malicious IP, -10 for standard user account). A side panel lists the "Top 5 Riskiest Assets," highlighting `Win-Endpoint-01` in red due to the recent simulated brute-force campaigns.
