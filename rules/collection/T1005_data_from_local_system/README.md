# T1005 — Sensitive Data Staging from Local System

| Field | Value |
|-------|-------|
| **Technique** | [T1005](https://attack.mitre.org/techniques/T1005/) |
| **Tactic** | Collection |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects use of file copy utilities (`robocopy.exe`, `xcopy.exe`, `copy.exe`, or PowerShell `Copy-Item`) when the command line references sensitive directories or files: `\Documents`, `\Desktop`, `\Downloads`, `NTDS`, `SAM`, `ntds.dit`, or `\Passwords`. Attackers stage data locally before exfiltration, typically copying to temp directories or removable media, making this a reliable indicator of the collection phase.

## Attack Scenario

After gaining domain admin access, an attacker stages sensitive data for exfiltration from a file server:
```
robocopy.exe "C:\Users\alice.jones\Documents" "C:\Windows\Temp\staging\docs" /E /COPYALL
robocopy.exe "\\FILESERVER-01\Finance\Reports" "C:\Windows\Temp\staging\finance" /E
```
The data is then compressed with a password-protected archive (T1560.001) and exfiltrated via PowerShell (T1041). The robocopy command generates Sysmon EventID 1 with the sensitive path in the CommandLine.

## False Positives

- **Authorized data backup**: IT backup staff may use robocopy to create manual data backups. Verify with backup team and whitelist authorized backup service accounts.
- **User self-service backup**: Users may copy their own Documents folder to a USB drive or network share for backup. This generates FPs from legitimate user activity.
- **Data migration projects**: IT projects moving user data during system transitions (new PC deployment, office moves).

## Response Actions

1. **Identify the destination directory** where data was staged.
2. **Inventory what data was staged** — review the destination directory contents.
3. **Check for subsequent compression** (7-Zip, WinRAR with passwords) in the same timeframe.
4. **Check for outbound data transfer** from the same host following the staging.
5. **Preserve the staged data** as evidence before cleanup.
6. **Assess data sensitivity and breach notification requirements** if sensitive data was accessed by an unauthorized party.

## References

- [MITRE ATT&CK T1005](https://attack.mitre.org/techniques/T1005/)
- [Microsoft: robocopy documentation](https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/robocopy)
- [SigmaHQ: Suspicious data collection](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_data_collection.yml)
