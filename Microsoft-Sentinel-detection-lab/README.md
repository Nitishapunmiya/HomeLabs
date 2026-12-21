# Microsoft Sentinel Detection Lab (Windows Honeypot)

## Goal
Expose a Windows VM to the internet as a honeypot, watch real attacks, and turn suspicious activity into Sentinel incidents.

## Setup
`Windows 10 VM (Azure) → Azure Monitor Agent → Windows Security Events connector → Log Analytics Workspace → Microsoft Sentinel`

For this lab only, the VM was deliberately exposed: all ports allowed in the network rule and Windows Firewall turned off. Never do this on a real system.

## Steps
1. Created a resource group, Log Analytics Workspace and Sentinel.
2. Created the VM and connected to it using RDP.
3. Connected its logs using the Windows Security Events connector.
4. Entered wrong passwords on purpose to test logging.
5. Searched events 4624, 4625 and 4720 manually.
6. Wrote 4 scheduled analytics rules.

## Observation: real attacks
The exposed VM received real login attempts from the internet. Event 4625 (failed logon) appeared in large numbers from several public IP addresses, against usernames such as Administrator, it.admin, admin and accounts. Some IP and username pairs had more than 100 failed attempts within 24 hours.

A check for successful network and remote logons (Event 4624, logon types 3 and 10) showed only my own `azureuser` account at that time.

![Failed logons](screenshots/4-failed-logons.png)

```kql
SecurityEvent
| where EventID == 4625
| summarize Attempts = count() by IpAddress, TargetUserName
| order by Attempts desc
```

## Detection rules
| Rule | Event ID | Severity | MITRE ATT&CK |
|---|---|---|---|
| DET-001 New user account | 4720 | Medium | T1136.001 |
| DET-002 Added to Administrators group | 4732 | High | T1098.007 |
| DET-003 Scheduled task created | 4698 | Medium | T1053.005 |
| DET-004 Brute force | 4625 | Medium | T1110 |

Technique IDs above are my mapping; not all of them were tagged inside the rules.

![Active rules](screenshots/1-rules.png)

### DET-001: New user account
```kql
SecurityEvent
| where EventID == 4720
| where TimeGenerated > ago(5m)
| project TimeGenerated, Computer, Account, TargetAccount, EventID, Activity
```
Runs every 5 minutes.

### DET-002: Added to Administrators group
```kql
SecurityEvent
| where EventID == 4732
| where TimeGenerated > ago(5m)
| where EventData contains "S-1-5-32-544"
| project TimeGenerated, Computer, Account, EventID, Activity, EventData
```

### DET-003: Scheduled task created
```kql
SecurityEvent
| where EventID == 4698
| where TimeGenerated > ago(5m)
| project TimeGenerated, Computer, Account, EventID, Activity, EventData
```

### DET-004: Brute force (5 or more failures in 5 minutes)
```kql
SecurityEvent
| where EventID == 4625
| where TimeGenerated > ago(5m)
| extend FailedAccount = tostring(TargetAccount)
| extend SourceIP = tostring(IpAddress)
| summarize FailedAttempts = count(), SourceIPs = make_set(SourceIP, 10) by Computer, FailedAccount, bin(TimeGenerated, 5m)
| where FailedAttempts >= 5
| project TimeGenerated, Computer, FailedAccount, FailedAttempts, SourceIPs
```
![Brute force rule](screenshots/2-brute-force-rule.png)

## Results
The rules generated incidents in Microsoft Defender.

![Incidents](screenshots/3-incidents.png)
![New test user](screenshots/5-new-user.png)
![Test scheduled task](screenshots/6-scheduled-task.png)

## What I learned
- A query finds activity only when I run it; a rule keeps checking on a schedule.
- A public machine attracts real login attempts.
- Logs are noise until you query them.

## Next steps
Investigate the incidents and tune the rules to reduce repeat and false alerts.
