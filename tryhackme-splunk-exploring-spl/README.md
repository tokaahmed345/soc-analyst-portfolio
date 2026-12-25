# TryHackMe – Splunk: Exploring SPL

**Room:** [Splunk: Exploring SPL](https://tryhackme.com/room/splunkexploringspl)
**Tool:** Splunk (Search Processing Language)
**Data:** `windowslogs` index (Windows Security and Sysmon events)
**Status:** Completed

## Objective
Use SPL to search, filter, structure and summarize Windows logs during an investigation.

## Skills practiced

| Area | Commands / operators |
|---|---|
| Searching | free text, `=`, `!=`, `AND`, `OR`, `NOT`, `IN`, wildcards, CIDR |
| Filtering | `fields`, `dedup`, `rename`, `regex` |
| Structuring | `table`, `head`, `tail`, `sort`, `reverse` |
| Summarizing | `top`, `rare`, `stats`, `chart`, `timechart` |
| Enrichment | `iplocation`, `lookup`, `eval` |

## Walkthrough

### Task 2: Search & Reporting

**Total events (All time)**
```spl
index=windowslogs
```
Answer: `12256`

**SourceIp with the most events (check the Fields sidebar)**
```spl
index=windowslogs | top SourceIp
```
Answer: `172.90.12.11`

**Events on 04/15/2022 from 08:05 to 08:06**
```spl
index=windowslogs earliest="04/15/2022:08:05:00" latest="04/15/2022:08:06:00"
```
Answer: `134`

### Task 3: Search Operators

**Events with EventID 4624**
```spl
index=windowslogs EventID=4624
```
Answer: `26`

**Events with DestinationIp 172.18.39.6 and DestinationPort 135**
```spl
index=windowslogs DestinationIp=172.18.39.6 DestinationPort=135
```
Answer: `4`

**Top SourceIp for Salena.Adam**
```spl
index=windowslogs Hostname=Salena.Adam DestinationIp=172.18.38.5 | top SourceIp
```
Answer: `172.90.12.11`

**Events matching cyber***
```spl
index=windowslogs cyber*
```
Answer: `12256`

**Lowest priority operator:** `AND`

### Task 4: Filtering Results

**Highest SourceProcessId**
```spl
index=windowslogs | fields Domain SourceProcessId TargetProcessId | sort - num(SourceProcessId)
```
Answer: `9496`

**Most common TargetObject ending in Manager**
```spl
index=windowslogs | regex TargetObject="Manager$" | top TargetObject
```
Answer: `HKLM\SOFTWARE\Microsoft\SecurityManager`

### Task 5: Structuring Results

**First AccountName in the table**
```spl
index=windowslogs | table EventID AccountName AccountType
```
Answer: `SYSTEM`

**First EventID after reverse**
```spl
index=windowslogs | table EventID AccountName AccountType | reverse
```
Answer: `800`

**Password given to user A1berto**
```spl
index=windowslogs EventID=1
| table _time ParentProcessId ProcessId ParentCommandLine CommandLine
| reverse
```
Answer: `paw0rd1`

### Task 6: Transforming Commands

**Most frequent Image**
```spl
index=windowslogs | top Image
```
Answer: `C:\windows\system32\svchost.exe`

**Region of the source IPs**
```spl
index=windowslogs | iplocation SourceIp | stats count by Region
```
Answer: `California`

**Image with the highest RiskScore**
```spl
index=windowslogs
| lookup image_riskscore Image OUTPUT RiskScore
| stats count by Image RiskScore
| sort - RiskScore
```
Answer: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

## Key takeaways
- `OR` is evaluated before `AND`, so parentheses matter.
- Sorting events into a timeline makes the sequence of actions much easier to follow.
