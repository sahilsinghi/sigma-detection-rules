# T1136.001 — Local User Account Created

| Field | Value |
|-------|-------|
| **Technique** | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |
| **Tactic** | Persistence |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Windows Security EventID 4720 |

## Detection Logic

This rule triggers on Windows Security EventID 4720, which is generated whenever a new local user account is created. The rule filters out computer account creations (where `SubjectUserName` ends with `$`) to reduce noise from legitimate domain operations. Any other account creation event should be reviewed, particularly those occurring outside business hours, on servers, or created by non-IT personnel.

Requires Windows Security audit policy with "Audit Account Management" enabled (Success).

## Attack Scenario

An attacker with administrative access on a compromised system creates a hidden backdoor account to maintain persistent access even after the initial malware is removed:
```
net user support_temp P@ssw0rd123 /add
net localgroup administrators support_temp /add
```
The account is named to blend in with legitimate support accounts. The attacker can later log in via RDP or use the credentials for lateral movement.

## False Positives

- **IT onboarding**: Helpdesk staff creating accounts for new employees or contractors. These should follow a ticket-based workflow and occur during business hours.
- **Software installations**: Some applications create dedicated local user accounts during installation (e.g., SQL Server, IIS application pool accounts). Whitelist specific `SubjectUserName` values associated with known installers.
- **Automated provisioning**: Scripts or tools that create temporary accounts for specific purposes. Document and whitelist these by the creating process or user.

## Response Actions

1. **Verify with IT** whether the account creation was authorized and linked to a ticket.
2. **Disable the account immediately** if unauthorized: `net user <username> /active:no`
3. **Check group memberships**: `net user <username>` and `net localgroup administrators`
4. **Review all logon events** for the new account since creation.
5. **Delete the account** after forensic preservation: `net user <username> /delete`
6. **Identify who created the account** via `SubjectUserName` in the event and investigate that account for compromise.

## References

- [MITRE ATT&CK T1136.001](https://attack.mitre.org/techniques/T1136/001/)
- [Microsoft: Event 4720 documentation](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720)
- [Ultimate Windows Security: Event 4720](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventID=4720)
