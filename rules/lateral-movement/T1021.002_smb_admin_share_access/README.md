# T1021.002 — Administrative Share Access via SMB

| Field | Value |
|-------|-------|
| **Technique** | [T1021.002](https://attack.mitre.org/techniques/T1021/002/) |
| **Tactic** | Lateral Movement |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Windows Security EventID 5140 |

## Detection Logic

This rule detects network access to Windows administrative shares (`ADMIN$`, `C$`, `IPC$`) as logged by Security EventID 5140. Administrative shares provide full access to system directories and are a primary mechanism for lateral movement using tools like PsExec, remote service creation, and WMIC. Access to these shares from unexpected sources or at unusual hours warrants investigation.

Requires "Audit File Share" to be enabled (Success) in the domain audit policy. Note that `IPC$` access alone can be legitimate (many tools use it for RPC communication) — focus response effort on `C$` and `ADMIN$` access from non-admin workstations.

## Attack Scenario

An attacker with stolen administrative credentials uses PsExec for lateral movement:
```
psexec.exe \\WORKSTATION-15 -u CORP\john.doe -p P@ssw0rd cmd.exe
```
PsExec accesses `\\WORKSTATION-15\ADMIN$` to copy the PsExec service binary, then creates a service to execute the payload. This generates a 5140 event on the target system showing access to `ADMIN$` from the attacker's workstation.

## False Positives

- **Domain administrators**: Routine admin access to workstations using admin shares for management. Very common in unmanaged environments.
- **Backup software**: Backup agents (Veeam, Backup Exec) regularly access `C$` to back up all files. Whitelist backup server IP addresses.
- **Software deployment (SCCM/Intune)**: Deployment platforms access admin shares to install software. Whitelist SCCM primary site servers.

**Tuning tip**: Focus alerting on `C$` and `ADMIN$` access from workstation-class machines to workstation-class machines (peer-to-peer), which is unusual in most environments.

## Response Actions

1. **Identify the source system** (`IpAddress`) and the user account (`SubjectUserName`).
2. **Verify authorization** — check if the access was expected (backup window, admin task with ticket).
3. **Review subsequent activity** on the target system — what was accessed or written via the share?
4. **Check for service creation** (EventID 7045) on the target following the share access (PsExec pattern).
5. **Disable or restrict admin shares** if not required: `net share ADMIN$ /delete` (requires GPO to persist).
6. **Implement host-based firewall rules** restricting SMB (445) access to authorized management hosts only.

## References

- [MITRE ATT&CK T1021.002](https://attack.mitre.org/techniques/T1021/002/)
- [Microsoft: Event 5140 documentation](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5140)
- [Ultimate Windows Security: Event 5140](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventID=5140)
