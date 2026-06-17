# T1070.001 — Windows Security or System Event Log Cleared

| Field | Value |
|-------|-------|
| **Technique** | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) |
| **Tactic** | Defense Evasion |
| **Severity** | High |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Windows Security EventID 1102 / System EventID 104 |

## Detection Logic

This rule fires on two Windows events that record event log clearing:
- **EventID 1102** (Security channel): Generated when the Security audit log is cleared. Only accounts with `SeSecurityPrivilege` (typically Administrators) can clear the Security log.
- **EventID 104** (System channel): Generated when the System event log is cleared.

Importantly, these events are themselves written to the log before it is cleared, so they will appear as the last (or near-last) event in the cleared log. They can be forwarded to a SIEM before the local log is erased, which is why centralized log forwarding is critical for this detection to work.

## Attack Scenario

After completing a ransomware deployment or lateral movement operation, an attacker attempts to cover their tracks by clearing event logs:

```batch
wevtutil cl Security
wevtutil cl System
wevtutil cl "Microsoft-Windows-Sysmon/Operational"
```

Or via PowerShell:
```powershell
Clear-EventLog -LogName Security, System, Application
```

The act of clearing the log itself generates EventID 1102, which if forwarded to a SIEM, reveals the attacker's cleanup attempt even after the local log is erased.

## False Positives

- **Scheduled log archiving**: Scripts that clear logs after successfully archiving/forwarding them to a SIEM or log server. These should be rare and tied to documented maintenance windows.
- **Log management solutions**: Some log management platforms clear logs after forwarding to avoid disk pressure. Replace this practice with log rotation and retention policies.
- **IT administrators**: Manual log clearing during troubleshooting is occasionally legitimate but should require change management approval.

## Response Actions

1. **Immediately investigate** — log clearing is almost always a suspicious indicator warranting review.
2. **Check the `SubjectUserName`** in the event to identify who cleared the log.
3. **Review SIEM/log forwarder** for any events from the affected host in the window before clearing.
4. **Correlate with other alerts** — log clearing often co-occurs with ransomware, lateral movement, or data theft.
5. **Recover event logs** from the SIEM or Windows Event Forwarding (WEF) infrastructure.
6. **Check for other anti-forensic activity**: shadow copy deletion, USN journal clearing, prefetch deletion.

## References

- [MITRE ATT&CK T1070.001](https://attack.mitre.org/techniques/T1070/001/)
- [Microsoft: Event 1102 documentation](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102)
- [Ultimate Windows Security: Event 1102](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/event.aspx?eventID=1102)
