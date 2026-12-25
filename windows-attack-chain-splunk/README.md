# Windows Attack Chain Investigation with Splunk

> The dataset is synthetic practice data, not a real incident.

**Tool:** Splunk Enterprise | **Data:** [windows_attack_logs.csv](windows_attack_logs.csv), 612 events

## Summary

An external IP brute-forced the Administrator account. The same account was then used for discovery, credential dumping, persistence, lateral movement and log clearing. A second external IP sprayed 15 accounts and logged on as `svc_backup`.

## Timeline (2026-12-18)

| Time | Activity |
|---|---|
| 02:10 - 02:21 | 120 failed logons for Administrator from 185.220.101.45 |
| 02:21 | Successful logon to WIN-DC01 with special privileges |
| 02:25 - 02:27 | Discovery commands on WS-HR02 |
| 02:27 - 02:29 | Encoded PowerShell, tool download, credential dumping |
| 02:30 - 02:31 | New admin account, scheduled task, service |
| 03:05 - 03:08 | PsExec to FILE01, WS-DEV03 and WIN-DC01 |
| 03:11 - 03:12 | Audit logs cleared on FILE01 and WIN-DC01 |
| 14:00 - 14:55 | Password spraying, then a successful logon as svc_backup |

## Investigation

### 1. Failed logons by source

    index=windows_logs EventCode=4625
    | stats count by src_ip
    | sort -count

![1. Failed logons by source](images/01-failed-logons-by-ip.png)

**Evidence:** 165 failed logons. 120 came from 185.220.101.45 and 30 from 45.155.205.233.

**Conclusion:** Two external IPs stand out from the internal ones (5 or fewer each).

### 2. Brute force

    index=windows_logs src_ip="185.220.101.45" (EventCode="4625" OR EventCode="4672")
    | table _time, EventCode, Account_Name, Logon_Type, ComputerName

![2. Brute force](images/02-brute-force.png)

**Evidence:** Repeated failures for Administrator on WIN-DC01, logon type 10 (remote interactive, e.g. RDP).

**Conclusion:** Brute force against one account.

### 3. Successful logon

    index=windows_logs src_ip="185.220.101.45" (EventCode="4624" OR EventCode="4672")
    | table _time, EventCode, Account_Name, Logon_Type, ComputerName

![3. Successful logon](images/03-successful-logon.png)

**Evidence:** 4624 at 02:21:05, followed by 4672 at 02:21:06.

**Conclusion:** The brute force succeeded and the session had admin privileges.

### 4. Discovery

    index=windows_logs EventCode=4688 Account_Name=Administrator
    | table _time, ComputerName, Process, CommandLine
    | sort _time

![4. Discovery](images/04-discovery.png)

**Evidence:** whoami, net user, net localgroup, ipconfig and systeminfo on WS-HR02.

**Conclusion:** The attacker was mapping the user, accounts and host.

### 5. Execution and credential access

    Same query as step 4

![5. Execution and credential access](images/05-execution-credentials.png)

**Evidence:** Hidden, encoded PowerShell; certutil downloading m.exe from the attacker IP; `sekurlsa::logonpasswords`; an LSASS dump with procdump. The Base64 decodes to `IEX (New-Object Net.WebClient)`.

**Conclusion:** Tool transfer and credential dumping. m.exe behaves like a renamed Mimikatz.

### 6. Persistence

    index=windows_logs (EventCode=4720 OR EventCode=4732 OR EventCode=4698 OR EventCode=7045)
    | table _time, EventCode, ComputerName, Message
    | sort _time

![6. Persistence](images/06-persistence.png)

**Evidence:** Account helpdesk01 created and added to Administrators; task UpdateCheck and service WinUpdateSvc both run m.exe.

**Conclusion:** Three ways to keep access: account, scheduled task, service.

### 7. Lateral movement

    index=windows_logs src_ip=192.168.1.50 Account_Name=Administrator
    | table _time, EventCode, ComputerName, Process, CommandLine
    | sort _time

![7. Lateral movement](images/07-lateral-movement.png)

**Evidence:** Logons followed by PsExec on FILE01, WS-DEV03 and WIN-DC01.

**Conclusion:** The Administrator account was used to move between hosts.

### 8. Log clearing

    index=windows_logs EventCode=1102
    | table _time, EventCode, Account_Name, src_ip, ComputerName, Message
    | sort _time

![8. Log clearing](images/08-log-clearing.png)

**Evidence:** Event 1102 on FILE01 and WIN-DC01, from 192.168.1.50.

**Conclusion:** An attempt to hide the activity.

### 9. Password spraying

    index=windows_logs EventCode=4625
    | stats count dc(Account_Name) as accounts by src_ip
    | where accounts > 10

**Evidence:** 45.155.205.233 made 30 attempts against 15 accounts.

**Conclusion:** Password spraying: many accounts, few attempts each.

### 10. Sprayed account compromised

    index=windows_logs EventCode=4624 src_ip=45.155.205.233
    | table _time, Account_Name, ComputerName, Logon_Type

**Evidence:** svc_backup logged on to WIN-DC01 at 14:55:30, logon type 3 (network).

**Conclusion:** The spraying succeeded against a service account.

## MITRE ATT&CK

| Technique | ID |
|---|---|
| Password Guessing / Password Spraying | T1110.001 / T1110.003 |
| Valid Accounts | T1078 |
| Account, System and Network Configuration Discovery | T1087, T1082, T1016 |
| PowerShell | T1059.001 |
| Ingress Tool Transfer | T1105 |
| LSASS Memory | T1003.001 |
| Create Local Account | T1136.001 |
| Scheduled Task / Windows Service | T1053.005 / T1543.003 |
| SMB Admin Shares / Service Execution | T1021.002 / T1569.002 |
| Clear Windows Event Logs | T1070.001 |

## Indicators of compromise

- IPs: 185.220.101.45, 45.155.205.233, 192.168.1.50 (internal source)
- Accounts: Administrator, svc_backup, helpdesk01
- File: C:\Users\Public\m.exe
- Persistence: task UpdateCheck, service WinUpdateSvc

## Recommendations

- Isolate affected hosts, block the external IPs and reset the compromised passwords.
- Remove helpdesk01, the scheduled task, the service and m.exe.
- Do not expose RDP to the internet; require MFA and account lockout.
- Forward logs to a central server and alert on 1102.

## What the evidence does not prove

- That 192.168.1.50 is WS-HR02. It is an inference from the timing.
- That the two external IPs belong to the same attacker.
- That the LSASS dump was taken off the host, or that any data was stolen.
