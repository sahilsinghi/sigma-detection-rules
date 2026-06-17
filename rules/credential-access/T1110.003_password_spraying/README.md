# T1110.003 — Password Spraying Detection

| Field | Value |
|-------|-------|
| **Technique** | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| **Tactic** | Credential Access |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Windows Security EventID 4625 |

## Detection Logic

This rule detects failed network logon attempts (EventID 4625, LogonType 3) with status codes indicating wrong password (`0xC000006A`) or unknown username (`0xC0000064`). While a single 4625 event is normal, password spraying produces many of these events in rapid succession targeting different accounts from a single source IP.

**Important**: This rule produces individual event alerts. For true spray detection, this rule should be correlated in a SIEM with a threshold query: `count(distinct TargetUserName) > 10 where SourceIp = same AND timeframe = 5 minutes`. The rule as written catches individual failures for baseline visibility and can feed threshold correlation.

## Attack Scenario

An attacker attempts to access the corporate environment by spraying a single common password (`Welcome2024!`) against hundreds of Active Directory accounts:

```
# Attacker using Spray tool or CrackMapExec
crackmapexec smb 192.168.1.0/24 -u users.txt -p 'Welcome2024!' --no-bruteforce
```

The attacker deliberately uses one password per account to stay below the 5-attempt lockout threshold. They generate EventID 4625 for each failed attempt, all with status `0xC000006A` and LogonType 3, from the same source IP.

## False Positives

- **Forgotten passwords**: Users who have forgotten their password will generate a handful of 4625 events before resetting. Volume and account diversity differentiate from spraying.
- **Misconfigured service accounts**: Service accounts with expired or incorrect passwords in their configuration repeatedly fail. These generate sustained 4625s for a single account, not many different accounts.
- **Load testing**: Performance testing tools targeting authentication APIs may generate bulk failures. Coordinate with DevOps on testing schedules.

## Response Actions

1. **Build a threshold alert** in your SIEM: alert when > 10 distinct `TargetUserName` fail from the same `IpAddress` within 5 minutes.
2. **Block the source IP** at the firewall or WAF immediately upon confirmed spray.
3. **Identify any successful logons** (`EventID 4624`) from the same source IP or with the same credential shortly after the spray.
4. **Review all accounts targeted** — those with recent password changes or weak passwords are at risk.
5. **Enable MFA** for all accounts to make credential spraying ineffective even if successful.
6. **Review account lockout policy** — consider lowering the observation window threshold.

## References

- [MITRE ATT&CK T1110.003](https://attack.mitre.org/techniques/T1110/003/)
- [Microsoft: Event 4625 documentation](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Microsoft: Protecting against password spray](https://www.microsoft.com/en-us/security/blog/2020/04/23/protecting-organization-password-spray-attacks/)
