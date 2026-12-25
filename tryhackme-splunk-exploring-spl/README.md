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
| Structuring | `table`, `head`, `tail`, `sort`, `reverse`, `join` (subsearch) |
| Summarizing | `top`, `rare`, `stats`, `chart`, `timechart` |
| Enrichment | `iplocation`, `lookup`, `eval` |

## Example queries

**Build a process execution timeline (Sysmon Event ID 1)**
```spl
index=windowslogs EventID=1
| table _time ParentProcessId ProcessId ParentCommandLine CommandLine
| reverse
```
Useful for spotting suspicious command lines, such as account creation with a password in clear text.

**Add logon context to process events**
```spl
index=windowslogs EventID=1
| join LogonId
    [ search index=windowslogs EventID=4624
    | rename TargetLogonId as LogonId
    | fields LogonId LogonType IpAddress ]
| table _time Image User LogonType IpAddress
```

**Rank process images by risk score**
```spl
index=windowslogs
| lookup image_riskscore Image OUTPUT RiskScore
| stats count by Image RiskScore
| sort - RiskScore
```

## Key takeaways
- `OR` is evaluated before `AND`, so parentheses matter.
- Subsearches with `join` are handy for correlation but slow on large data sets.
- Sorting events into a timeline makes the sequence of actions much easier to follow.
