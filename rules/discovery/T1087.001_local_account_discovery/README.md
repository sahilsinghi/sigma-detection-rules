# T1087.001 — Local Account Enumeration via Net Commands

| Field | Value |
|-------|-------|
| **Technique** | [T1087.001](https://attack.mitre.org/techniques/T1087/001/) |
| **Tactic** | Discovery |
| **Severity** | Low |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects account enumeration using `net.exe` and `net1.exe` with account-discovery arguments (`user`, `localgroup`, `group`, `accounts`). The rule excludes `/add` from matches to avoid catching account creation events (covered by T1136). Net command enumeration is almost always one of the first post-exploitation steps an attacker takes to understand the account landscape of a compromised system.

The rule is low severity because individual net commands are common in legitimate admin contexts, but the same rule at medium severity works well when correlated with other discovery commands (systeminfo, ipconfig, whoami) in a burst from the same process.

## Attack Scenario

Immediately after compromising a workstation via a phishing payload, a Cobalt Strike beacon runs a series of discovery commands:
```
net user                          (list all local users)
net localgroup administrators     (check admin group members)
net user john.doe                 (get details on the compromised user)
```
This information helps the attacker understand privilege levels, identify additional targets, and plan the next steps of their attack.

## False Positives

- **IT helpdesk**: Support staff routinely use net commands to check user account status, group memberships, and verify account configurations.
- **Automated audit scripts**: IT audit tools that inventory local accounts and group memberships on a schedule.
- **System administrators**: Admins performing account management activities during maintenance windows.

**Tuning tip**: Correlate with unusual parent process (e.g., `beacon.exe` or `cmd.exe` spawned from a non-standard process) to dramatically increase detection fidelity.

## Response Actions

1. **Review the parent process** — if it is legitimate (explorer.exe, powershell.exe from an admin), it may be a false positive.
2. **Correlate with other discovery commands** in the same timeframe and from the same host.
3. **Check for subsequent lateral movement** commands (psexec, net use, wmic) following the enumeration.
4. **Interview the user** if the account is a real user to determine if they performed the commands.

## References

- [MITRE ATT&CK T1087.001](https://attack.mitre.org/techniques/T1087/001/)
- [Microsoft: net user command](https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/net-user)
- [SigmaHQ: Net user add](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_net_user_add.yml)
