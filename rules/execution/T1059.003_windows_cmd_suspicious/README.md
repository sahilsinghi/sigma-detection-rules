# T1059.003 — Suspicious CMD Execution from Non-Standard Parent

| Field | Value |
|-------|-------|
| **Technique** | [T1059.003](https://attack.mitre.org/techniques/T1059/003/) |
| **Tactic** | Execution |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects `cmd.exe` being used to execute suspicious administrative commands (`reg add`, `net user`, `sc create`, `whoami /priv`, `wmic`) when launched by unexpected parent processes (i.e., not `explorer.exe` or another `cmd.exe` instance). The combination of an unusual parent and high-risk command arguments indicates that malware or a post-exploitation framework is using cmd.exe as a proxy to execute attacker commands.

The rule filters out legitimate parent processes (`explorer.exe`, `cmd.exe`, `conhost.exe`) to reduce false positives from interactive shell sessions. The focus is on cmd.exe spawned by processes that should not normally invoke it.

## Attack Scenario

An attacker achieves code execution via a malicious binary dropped to AppData. The malware spawns `cmd.exe /c net user backdoor P@ssw0rd /add` to create a backdoor local admin account. The parent process is the malware executable itself, not a legitimate system process, which triggers this detection.

## False Positives

- **Installer scripts**: Legitimate software installers may spawn cmd.exe from unusual parent processes to run post-installation configuration. Whitelist specific installer paths.
- **IT management tools**: Remote management platforms (Ansible, ConnectWise) may execute cmd.exe commands from agent processes.
- **Help desk software**: Remote support tools that proxy commands through cmd.exe from their own process.

## Response Actions

1. **Identify the parent process** and determine if it is legitimate or malicious.
2. **Check process lineage** to trace back to the original execution vector.
3. **Reverse any changes** made by the suspicious commands (delete created accounts, remove registry entries, etc.).
4. **Isolate the endpoint** if the parent process is confirmed malicious.
5. **Scan for additional malware** dropped by the parent process.

## References

- [MITRE ATT&CK T1059.003](https://attack.mitre.org/techniques/T1059/003/)
- [Microsoft: cmd.exe documentation](https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/cmd)
- [SigmaHQ: Suspicious CMD execution](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_cmd_susp_execution.yml)
