# Tracking a Session with Logon IDs in Windows Security Logs

Done on my own Windows machine with a test user and test objects. The test objects were removed at the end.

Tools: Event Viewer, PowerShell (`Get-WinEvent`) | Logs: Security

## Summary

A Logon ID is a number for one logon session. Every event in that session has the same number. I used it to group process events by session, find my own session, and link account creation to the session that did it.

## Fixed Logon IDs

| Logon ID | Account |
|----------|---------|
| 0x3E7 | SYSTEM |
| 0x3E5 | LOCAL SERVICE |
| 0x3E4 | NETWORK SERVICE |
| 0x3E6 | ANONYMOUS LOGON |
| 0x3E3 | IUSR |
| 0x0 | Not applicable |

Any other Logon ID is a normal logon session.

## Setup

A helper function that reads the event fields as a table:

```powershell
function Get-Evt($id,$n=100){
  Get-WinEvent -FilterHashtable @{LogName='Security';Id=$id} -MaxEvents $n | ForEach-Object {
    $x=[xml]$_.ToXml(); $h=[ordered]@{Time=$_.TimeCreated;Id=$_.Id}
    $x.Event.EventData.Data | ForEach-Object { $h[$_.Name]=$_.'#text' }
    [pscustomobject]$h }
}
```

## Investigation

### 1. Process creation by session

```powershell
Get-Evt 4688 500 | Group-Object SubjectLogonId | Sort Count -Desc | Select Count,Name
```

![Process creation by Logon ID](images/01-4688-by-logon-id.png)

Evidence:

| Logon ID | Events |
|----------|--------|
| 0x3e7 | 336 |
| 0x13a108df | 159 |
| 0x13a10804 | 3 |
| 0x3e5 | 2 |

Conclusion: Most processes run as SYSTEM (0x3e7), which is normal for Windows. 0x3e5 is LOCAL SERVICE. The other two are user sessions.

### 2. Find my own session

```
klist
```

![klist output](images/02-klist.png)

Evidence: `Current LogonId is 0:0x13a10804`, run in the PowerShell window opened as Administrator.

Conclusion: The Administrator window is session 0x13a10804. The session 0x13a108df is probably the normal (non-elevated) session of the same user, because UAC creates two sessions. This is an inference.

### 3. Link account creation to a session

Commands run in the Administrator window:

```
net user testbackdoor <test password> /add
net localgroup administrators testbackdoor /add
```

```powershell
Get-Evt 4720 3 | select Time,TargetUserName,SubjectLogonId
Get-Evt 4732 3 | select Time,SubjectLogonId
```

<!-- TODO: add screenshot images/03-4720-4732.png and the result here before publishing -->

Evidence: (add the SubjectLogonId of events 4720 and 4732 and compare it with the klist result)

Conclusion: (if both match 0x13a10804, the user creation and the admin group change came from one session)

## Why this matters in a SOC

- A Logon ID links separate events (logon, new user, group change) into one story.
- `cmd.exe` or encoded PowerShell under 0x3e7 is suspicious, because it can mean someone reached SYSTEM (for example `psexec -s`).
- Event 4624 starts a session (`TargetLogonId`). Later events use the same number in `SubjectLogonId`.

## What the evidence does not prove

- A Logon ID shows the same session, not which person. A stolen account has the same ID as the real user.
- That 0x13a108df is my normal session. I did not check it with klist in a non-elevated window.
- This is one test machine, not a network.

## Cleanup

```
net user testbackdoor /delete
```
