# T1570 — Lateral Tool Transfer via SMB Share Copy

| Field | Value |
|-------|-------|
| **Technique** | [T1570](https://attack.mitre.org/techniques/T1570/) |
| **Tactic** | Lateral Movement |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects copying of files to or from remote UNC paths (`\\server\share`) using Windows built-in commands: `net use \\`, `copy \\`, `xcopy \\`, and `robocopy \\`. These commands are used by attackers to transfer exploitation tools, post-exploitation utilities, or collected data across the network. The rule monitors for these UNC path patterns in the CommandLine field of cmd.exe and PowerShell processes.

## Attack Scenario

After establishing a foothold on WORKSTATION-16, an attacker transfers additional tools to other systems using the admin shares they have access to with the compromised credential:
```
copy \\WORKSTATION-15\C$\Users\Public\tools\mimikatz.exe C:\Windows\Temp\
robocopy \\FILESERVER-01\C$\Sensitive C:\Windows\Temp\staging /E
```
The first command transfers the Mimikatz credential dumping tool to the local system. The second command stages sensitive file server data locally for exfiltration.

## False Positives

- **IT file copies**: Administrators routinely copy files to remote servers for deployment or maintenance. Whitelist specific admin workstation IPs or parent processes (management tools).
- **Backup solutions**: robocopy is commonly used by backup scripts. Whitelist backup service account names.
- **File synchronization**: Some organizations use robocopy-based sync scripts. Whitelist by parent process (scheduled task or specific agent) and known destination paths.

## Response Actions

1. **Identify what was copied** by reviewing the full command line arguments (source and destination paths).
2. **Check what files were transferred** and whether they are known-good or malicious.
3. **Review network traffic** between the source and destination hosts around the same timestamp.
4. **Block lateral movement** by restricting SMB (port 445) to authorized hosts only via host-based firewall.
5. **Check the destination host** for malware installation or execution from the transferred files.
6. **If data was staged for exfiltration**, check for subsequent archive or outbound transfer activity.

## References

- [MITRE ATT&CK T1570](https://attack.mitre.org/techniques/T1570/)
- [Microsoft: robocopy documentation](https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/robocopy)
- [SigmaHQ: Lateral movement via copy](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_copy_lateral_movement.yml)
