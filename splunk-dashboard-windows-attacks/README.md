# Splunk Dashboard: Windows Attack Overview

The dataset is synthetic practice data, not a real incident.

Tool: Splunk Enterprise | Data: windows_attack_logs.csv (index `windows_logs`) from [Lab 1](../windows-attack-chain-splunk/)

## Goal

Lab 1 was done with one search at a time. This dashboard puts the main findings on one page, so an analyst can see the whole attack quickly. It refreshes every 5 minutes.

## Panels

| Panel | Type | What it shows |
|-------|------|---------------|
| Failed Logins by IP | Bar chart | Failed logons (4625) per source IP |
| Failed Logins Over Time | Table (per hour) | Failed logons per hour, to see when a spike happens |
| Successful Logins from External IPs | Table | Successful logons (4624) from non-192.168.* IPs |
| Top Event IDs | Pie chart | The 10 most common event codes |
| Suspicious Commands | Table | Process creation (4688) with `-enc`, `certutil`, `lsass`, `psexec` or `sekurlsa` |
| Persistence | Table | New user, admin group change, scheduled task, new service (4720, 4732, 4698, 7045) |
| Audit Log Cleared | Table | Event 1102 per host |

## Screenshots

![Failed logins by IP](images/01-failed-logins-by-ip.png)

![Failed logins over time and external logins](images/02-failed-over-time-and-external-logins.png)

![Suspicious commands](images/03-suspicious-commands.png)

![Persistence, log cleared and top event IDs](images/04-persistence-log-cleared-top-events.png)

## What the dashboard shows

- 185.220.101.45 has 120 failed logons and 45.155.205.233 has 30. The internal IPs have 5 or fewer each.
- Two external IPs logged on successfully: Administrator from 185.220.101.45 (logon type 10) and svc_backup from 45.155.205.233 (logon type 3).
- Suspicious commands include `certutil` downloading `m.exe`, `sekurlsa::logonpasswords`, a `procdump` of lsass, and PsExec to three hosts.
- Persistence: helpdesk01 account, admin group change, task UpdateCheck, service WinUpdateSvc.
- Event 1102 on FILE01 and WIN-DC01.

The same story as Lab 1, visible in one page.

## Queries

The full XML with all queries is in [dashboard.xml](dashboard.xml). Example (panel 1):

```
index=windows_logs EventCode=4625
| stats count by src_ip
| sort -count
```

## How to import

1. Upload the CSV into an index named `windows_logs`.
2. Dashboards > Create New Dashboard > Classic Dashboards.
3. Edit > Source, replace all with the content of `dashboard.xml`, then Save.
4. Set the time range to All time.

## Limitations

- The time range is fixed to all time because the data is from one day in the past.
- Panels use `drilldown=none`, so clicking does not open a search.
- It is a view of past data. It does not alert. A real SOC would add alerts, for example on event 1102.
