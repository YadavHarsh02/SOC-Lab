# Alerts Screenshots

*Note: This file serves as a placeholder and descriptor for the alert screenshots generated during the SOC Lab operation.*

## 1. Brute Force Alert Details
**File:** `bruteforce-alert.png`

**Description:** This screenshot shows the detailed view of Alert ID `ALT-10492` (Brute Force Followed by Success). The UI presents a clean, split-pane layout. The left pane shows the alert metadata (Severity: High, Status: Open, Assigned To: Unassigned). The right pane displays a dynamic visualization: a timeline graph showing a massive spike of red bars (failed logins - Event ID 4625) immediately followed by a single green bar (successful login - Event ID 4624). Below the graph, the raw JSON payload from Elasticsearch is neatly formatted and syntax-highlighted, clearly showing the attacking IP `198.51.100.42` and the target user `Administrator`. Action buttons for "Isolate Host" and "Block IP" are visible at the top right.
