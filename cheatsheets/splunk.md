# Splunk cheat sheet

Failed logons per hour

    index=windows_logs EventCode=4625 | timechart span=1h count

Events per Event ID

    index=windows_logs | stats count by EventCode | sort -count

Successful logons from outside 192.168.*

    index=windows_logs EventCode=4624 NOT src_ip=192.168.* | stats count by src_ip

Encoded PowerShell

    index=windows_logs EventCode=4688 Process=powershell.exe CommandLine="*-enc*"
    | table _time, ComputerName, Process, CommandLine

IPs with more than 10 failed logons

    index=windows_logs EventCode=4625 | stats count by src_ip | where count > 10 | sort -count

Hosts where the audit log was cleared

    index=windows_logs EventCode=1102 | stats count by ComputerName
