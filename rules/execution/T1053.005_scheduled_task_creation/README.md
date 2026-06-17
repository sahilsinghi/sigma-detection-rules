# T1053.005 — Suspicious Scheduled Task Creation via schtasks.exe

| Field | Value |
|-------|-------|
| **Technique** | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) |
| **Tactic** | Execution / Persistence |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects the creation of scheduled tasks via `schtasks.exe` with the `/create`, `/sc`, and `/tr` arguments when the task action (`/tr`) references suspicious executables or paths (PowerShell, cmd.exe, wscript, paths in Temp or AppData). The combination of task creation with a scripting interpreter or non-standard path as the task action is a strong indicator of attacker persistence.

The rule requires all three base arguments (`/create`, `/sc`, `/tr`) to fire, plus at least one suspicious indicator in the command line. This reduces false positives from legitimate software task creation while catching malicious use.

## Attack Scenario

After establishing execution on an endpoint via a phishing payload, an attacker creates a scheduled task to maintain persistent access:
```
schtasks /create /sc ONLOGON /tn "WindowsUpdateHelper" /tr "powershell.exe -w hidden -c IEX(...)" /ru SYSTEM /f
```
This task runs at every user logon with SYSTEM privileges, executing a PowerShell download cradle to re-establish the C2 beacon if it is removed.

## False Positives

- **Legitimate software installers**: Browsers, antivirus software, and enterprise applications commonly create scheduled tasks for update checks. Whitelist by `ParentImage` pointing to `\Program Files\` or `\Program Files (x86)\`.
- **IT automation**: SCCM, PDQ Deploy, and similar tools create tasks during software deployment. Whitelist the management tool's process as parent.
- **Endpoint security software**: Some EDR/AV products create their own scheduled tasks. Identify and whitelist these during deployment.

## Response Actions

1. **List all scheduled tasks** on the endpoint: `schtasks /query /fo LIST /v`
2. **Delete the malicious task**: `schtasks /delete /tn "<task_name>" /f`
3. **Investigate the task action executable** — if it is a script or binary, collect it for malware analysis.
4. **Check if the task already executed** by reviewing task history: `Get-ScheduledTaskInfo -TaskName "<name>"`
5. **Search for the same task name** across all endpoints using SIEM or EDR telemetry.
6. **Identify the initial access vector** by tracing the parent process of schtasks.exe.

## References

- [MITRE ATT&CK T1053.005](https://attack.mitre.org/techniques/T1053/005/)
- [Microsoft: schtasks documentation](https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks)
- [SigmaHQ: Scheduled task creation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_schtasks_creation.yml)
