# Sample Log: Brute Force Attempt (Event ID 4625)

Below is a sanitized, realistic JSON log representing a single failed authentication attempt, as formatted by Winlogbeat and ingested into Elasticsearch during the Brute Force simulation campaign.

```json
{
  "@timestamp": "2023-10-24T14:32:15.123Z",
  "log": {
    "level": "information"
  },
  "host": {
    "name": "Win-Endpoint-01",
    "os": {
      "family": "windows",
      "version": "11"
    }
  },
  "event": {
    "action": "Logon",
    "category": ["authentication"],
    "code": "4625",
    "kind": "event",
    "outcome": "failure",
    "provider": "Microsoft-Windows-Security-Auditing",
    "type": ["start"]
  },
  "winlog": {
    "channel": "Security",
    "computer_name": "Win-Endpoint-01.home.local",
    "event_data": {
      "AuthenticationPackageName": "NTLM",
      "FailureReason": "%%2313",
      "IpAddress": "198.51.100.42",
      "IpPort": "53491",
      "LogonProcessName": "NtLmSsp",
      "LogonType": "3",
      "Status": "0xc000006d",
      "SubStatus": "0xc000006a",
      "TargetDomainName": "HOME",
      "TargetUserName": "Administrator",
      "WorkstationName": "Kali-Attacker"
    },
    "event_id": 4625,
    "opcode": "Info",
    "process": {
      "pid": 648,
      "thread": {
        "id": 5112
      }
    },
    "record_id": 194852
  },
  "source": {
    "ip": "198.51.100.42",
    "port": 53491
  },
  "user": {
    "domain": "HOME",
    "name": "Administrator"
  }
}
```
