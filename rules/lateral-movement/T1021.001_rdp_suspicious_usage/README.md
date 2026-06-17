# T1021.001 — Suspicious RDP Remote Interactive Logon

| Field | Value |
|-------|-------|
| **Technique** | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) |
| **Tactic** | Lateral Movement |
| **Severity** | Low |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Windows Security EventID 4624 |

## Detection Logic

This rule detects all Remote Desktop Protocol logons (EventID 4624, LogonType 10), filtering out computer account logons (machine accounts ending in `$`). While RDP is a common and legitimate administrative tool, unexpected RDP sessions — particularly those from unusual source machines, during off-hours, using service accounts, or to servers that are not normally accessed remotely — can indicate lateral movement by an attacker.

This is a low-severity baseline rule designed to be enhanced with contextual filtering in a SIEM. High-value targets: RDP to domain controllers, RDP from non-admin workstations, RDP using service accounts (`svc-` prefix, from the T1078 rule), and RDP sessions to multiple systems in short succession.

## Attack Scenario

After compromising `john.doe`'s credentials via Kerberoasting, an attacker establishes RDP sessions to multiple servers during off-hours (2:12 AM):
```
RDP: 192.168.1.103 (WORKSTATION-03) → SERVER-02.corp.local as bob.wilson
```
The attacker uses the server as a pivot point to access other internal resources, exfiltrate data, and install additional persistence mechanisms.

## False Positives

- **Administrators**: IT staff regularly use RDP for server management. This is the primary false positive source. Tune by adding a whitelist of admin-approved source workstations.
- **Help desk**: Support personnel use RDP for user assistance. Whitelist help desk workstation IP ranges.
- **Developers**: Developers may RDP to development servers. Identify dev server names and whitelist specific user-to-server combinations.

## Response Actions

1. **Verify the session** is authorized by checking with the account owner.
2. **Review what was done** during the session — check application event logs, process creation events, and file access on the target.
3. **Check for persistence** installed during the RDP session (new accounts, scheduled tasks, run keys).
4. **Review RDP connection history** on source and destination: `%AppData%\Microsoft\Terminal Server Client\Default`
5. **Implement MFA for RDP** using Azure AD Application Proxy, Duo, or Windows Hello for Business.

## References

- [MITRE ATT&CK T1021.001](https://attack.mitre.org/techniques/T1021/001/)
- [Microsoft: Event 4624 documentation](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Ultimate Windows Security: Event 4624](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventID=4624)
