# Detecting Scheduled Task Persistence with Splunk

Hands-on detection lab on my own Windows machine. Goal: simulate the log footprint
a real attacker leaves when using a Scheduled Task for persistence, then find and
analyze it in Splunk — without running any actual malicious payload.

## Scenario

A common post-exploitation technique is to register a Scheduled Task that runs
at system startup (`BootTrigger`), often under `SYSTEM`, to survive reboots. On
Windows, creating a task generates **Event ID 4698** in the Security log.

To study this safely, I created a scheduled task with a harmless command
(`cmd.exe /c echo ... > demo.txt`) instead of a real payload, so the log
evidence (Event 4698, BootTrigger, task XML structure) matches a real attack
1:1 while nothing malicious ever executed.

## Steps

1. Enabled auditing for object access so task creation would be logged:
   ```cmd
   auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
   ```
2. Created a scheduled task that triggers at boot:
   ```cmd
   schtasks /create /tn "TestTask404" /tr "cmd.exe /c echo TestTask404 executed > C:\Temp\demo.txt" /sc onstart /ru SYSTEM /f
   ```
3. Ran it manually and confirmed execution:
   ```cmd
   schtasks /run /tn "TestTask404"
   schtasks /query /tn "TestTask404" /fo LIST /v
   ```
4. Verified Windows logged it locally first with `wevtutil`:
   ```cmd
   wevtutil qe Security /q:"*[System[(EventID=4698)]]" /c:5 /f:text /rd:true
   ```
5. Ingested the local Security log into Splunk (`WinEventLog://Security`
   input) and queried for the event.

## Splunk queries used

List every new scheduled task created on the host:
```spl
index=* sourcetype=WinEventLog:Security EventCode=4698
| table _time, ComputerName, Account_Name, TaskName, Task_Content
| sort -_time
```

Find tasks that persist via a startup/logon trigger (a classic persistence
red flag, regardless of what the task actually runs):
```spl
index=* sourcetype=WinEventLog:Security EventCode=4698
| search Task_Content="*BootTrigger*" OR Task_Content="*LogonTrigger*"
| table _time, ComputerName, Account_Name, TaskName
```

Combine every high-risk indicator at once (encoded PowerShell + startup
trigger + SYSTEM/HighestAvailable privileges) to flag a confirmed malicious
persistence mechanism:
```spl
index=* sourcetype=WinEventLog:Security EventCode=4698
| search (Task_Content="*-enc*" OR Task_Content="*-encodedcommand*")
         AND (Task_Content="*BootTrigger*" OR Task_Content="*LogonTrigger*")
         AND (Task_Content="*SYSTEM*" OR Task_Content="*HighestAvailable*")
| table _time, ComputerName, Account_Name, TaskName, Task_Content
```

## Findings

Event 4698 for `TestTask404` (`01-attack-chain-events.png`, `03-raw-event-detail.png`) showed:

| Field | Value | Why it matters |
|---|---|---|
| Task Name | `\TestTask404` | Custom/unrecognized name — in a real intrusion this is usually disguised as a legitimate process name |
| Trigger | `BootTrigger` | ⚠️ Persistence indicator — the task re-runs on every reboot |
| Command | `cmd.exe /c echo ...` | Benign in this lab; a real attacker typically uses encoded PowerShell (`-enc`) here |
| RunLevel | `LeastPrivilege` | Benign in this lab; a real attacker typically escalates to `SYSTEM`/`HighestAvailable` |

Querying for `BootTrigger` across the whole Security log (`02-all-scheduled-tasks-4698.png`)
surfaced 14 scheduled-task-creation events on the machine, a mix of legitimate
software (Avast, MiniTool, OneDrive, Edge updater) and the test task — a
reminder that real SOC triage means separating normal host noise from genuine
threats, not just matching on Event ID 4698 alone.

Running the combined "ultimate query" above against this data returns **zero
results**, confirming it doesn't false-positive on a benign task that only
partially matches the attacker pattern.

## Screenshots

- `01-attack-chain-events.png` — Sysmon/process-creation trail: `cmd.exe`
  executing the task action, followed by `schtasks /query` used to verify it.
- `02-all-scheduled-tasks-4698.png` — All Event 4698 entries on the host over
  24h, used to baseline normal vs. suspicious task creation.
- `03-raw-event-detail.png` — Full raw Event 4698 for `TestTask404`, showing
  Subject, Task Information, and the task's XML definition.

## Tools
Splunk Enterprise (local), Windows Event Viewer / `wevtutil`, `schtasks`

## Topics
Persistence, MITRE ATT&CK T1053.005 (Scheduled Task), Event ID 4698, SPL, log-based detection
